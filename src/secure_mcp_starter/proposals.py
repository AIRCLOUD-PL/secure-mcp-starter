"""Propose -> approve. Agents create proposals; only a human identity can decide, outside the MCP channel.

A proposal is immutable; the decision is a single immutable row. Approval applies the change and writes the
audit entry in the same transaction, so there is no applied-but-unaudited state.

Who decided: the `human:<label>` given to the CLI is self-asserted, so every decision also records the real OS
account of the process (uid and user name). This is only as strong as OS account separation: the agent must
never run as the approver's OS user and must not be able to write the database file.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import sqlite3
from typing import Any

from . import audit, crm
from .fence import URL_RX, injection_markers
from .redact import EMAIL_RX, contains_pii
from .textsafety import has_hidden_chars

HUMAN_RX = re.compile(r"human:[a-z0-9._-]{1,40}")


class ProposalError(ValueError):
    pass


def normalize_user(name: str) -> str:
    """OS/IdP user name -> label part: lower case, [a-z0-9._-] only (DOMAIN\\Jan Nowak -> domain-jan-nowak)."""
    norm = re.sub(r"[^a-z0-9._-]+", "-", name.strip().lower()).strip("-.")
    return (norm or "unknown")[:40]


def os_identity() -> tuple[int | None, str]:
    """(uid, user name) of the current process, from the OS account database where available."""
    if hasattr(os, "getuid"):
        import pwd

        uid = os.getuid()
        try:
            return uid, pwd.getpwuid(uid).pw_name
        except KeyError:
            return uid, f"uid-{uid}"
    return None, getpass.getuser()  # pragma: no cover - non-POSIX


def review_flags(*texts: str) -> list[str]:
    """Red flags shown to the human reviewer. Heuristic: a flag means 'read carefully', not 'malicious'."""
    joined = "\n".join(texts)
    flags = []
    if has_hidden_chars(joined):
        flags.append("control_characters")
    if URL_RX.search(joined):
        flags.append("contains_url")
    if EMAIL_RX.search(joined):
        flags.append("contains_email")
    pii = [k for k in contains_pii(joined) if k != "email"]
    if pii:
        flags.append("contains_personal_data:" + ",".join(pii))
    if injection_markers(joined):
        flags.append("instruction_like_text")
    if len(joined) > 1000:
        flags.append("long_text")
    return flags


def _pending_count(con: sqlite3.Connection, principal: str) -> int:
    return con.execute(
        "SELECT COUNT(*) FROM proposal p WHERE p.proposed_by=? AND NOT EXISTS "
        "(SELECT 1 FROM proposal_decision d WHERE d.proposal_id=p.id)",
        (principal,),
    ).fetchone()[0]


def create(
    con: sqlite3.Connection,
    kind: str,
    payload: dict[str, Any],
    reason: str,
    principal: str,
    max_pending: int,
    on_behalf_of: str | None = None,
) -> dict[str, Any]:
    if not principal.startswith("agent:"):
        raise ProposalError("only agent identities create proposals")
    texts = [reason] + [v for v in payload.values() if isinstance(v, str)]
    flags = review_flags(*texts)
    con.execute("BEGIN IMMEDIATE")  # count + insert atomically: concurrent calls cannot overshoot the cap
    try:
        if _pending_count(con, principal) >= max_pending:
            raise ProposalError(f"too many pending proposals ({max_pending}); wait for a human to review the queue")
        cur = con.execute(
            "INSERT INTO proposal(kind, payload, reason, flags, proposed_by, on_behalf_of) VALUES (?,?,?,?,?,?)",
            (kind, json.dumps(payload, ensure_ascii=False), reason, json.dumps(flags), principal, on_behalf_of),
        )
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return {
        "proposal_id": cur.lastrowid,
        "status": "pending_human_approval",
        "review_flags": flags,
        "message": "Nothing was changed. A human must approve this proposal before it takes effect.",
    }


def _row_to_dict(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": r["id"],
        "kind": r["kind"],
        "payload": json.loads(r["payload"]),
        "reason": r["reason"],
        "flags": json.loads(r["flags"]),
        "proposed_by": r["proposed_by"],
        "on_behalf_of": r["on_behalf_of"],
        "created_at": r["created_at"],
        "status": r["decision"] or "pending",
        "decided_by": r["decided_by"],
        "decided_uid": r["decided_uid"],
        "decided_os_user": r["decided_os_user"],
        "decided_at": r["decided_at"],
        "decision_note": r["note"],
    }


_SELECT = (
    "SELECT p.*, d.decision, d.decided_by, d.decided_uid, d.decided_os_user, d.decided_at, d.note FROM proposal p "
    "LEFT JOIN proposal_decision d ON d.proposal_id = p.id"
)


def get(con: sqlite3.Connection, proposal_id: int, principal: str | None = None) -> dict[str, Any]:
    """With `principal` set (agent view) only the caller's own proposals are visible (object-level authz).
    In OAuth mode the principal includes the end user, so two users of one client cannot see each other's."""
    r = con.execute(_SELECT + " WHERE p.id=?", (proposal_id,)).fetchone()
    if r is None or (principal is not None and r["proposed_by"] != principal):
        raise ProposalError(f"proposal {proposal_id} not found")
    return _row_to_dict(r)


def list_proposals(con: sqlite3.Connection, status: str = "pending") -> list[dict[str, Any]]:
    rows = con.execute(_SELECT + " ORDER BY p.id").fetchall()
    out = [_row_to_dict(r) for r in rows]
    return out if status == "all" else [p for p in out if p["status"] == status]


def _check_human(approver: str) -> None:
    if not HUMAN_RX.fullmatch(approver or ""):
        raise ProposalError("decisions require a human identity 'human:<name>' ([a-z0-9._-]); agents cannot decide")


def _decide(con: sqlite3.Connection, proposal_id: int, approver: str, note: str | None, decision: str) -> str:
    _check_human(approver)
    uid, os_user = os_identity()
    con.execute("BEGIN IMMEDIATE")
    try:
        p = get(con, proposal_id)
        if p["status"] != "pending":
            raise ProposalError(f"proposal {proposal_id} is already {p['status']}")
        result = f"rejected proposal {proposal_id}"
        if decision == "approved":
            author = f"{p['proposed_by']} (approved by {approver})"
            if p["kind"] == "add_note":
                result = crm.apply_add_note(con, p["payload"], author)
            elif p["kind"] == "change_deal_stage":
                result = crm.apply_change_deal_stage(con, p["payload"])
            else:  # pragma: no cover - guarded by the CHECK constraint
                raise ProposalError(f"unknown kind {p['kind']}")
        con.execute(
            "INSERT INTO proposal_decision(proposal_id, decision, decided_by, decided_uid, decided_os_user, note)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (proposal_id, decision, approver, uid, os_user, note),
        )
        audit.write(
            con,
            principal=approver,
            event=f"proposal.{decision}",
            outcome="ok",
            tool=p["kind"],
            detail=f"proposal {proposal_id} by {p['proposed_by']} os_user={os_user} uid={uid}: {result}",
        )
        con.execute("COMMIT")
        return result
    except BaseException:
        con.execute("ROLLBACK")
        raise


def approve(con: sqlite3.Connection, proposal_id: int, approver: str, note: str | None = None) -> str:
    return _decide(con, proposal_id, approver, note, "approved")


def reject(con: sqlite3.Connection, proposal_id: int, approver: str, note: str | None = None) -> None:
    _decide(con, proposal_id, approver, note, "rejected")
