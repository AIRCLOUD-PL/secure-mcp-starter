"""`smcp` command: database, tokens, human review of proposals, audit, and running the server.

  smcp init | seed
  smcp token create <name> --scope crm:read [--scope crm:propose] [--ttl-days 30]   (stdout: the token, once)
  smcp token list | revoke <name>
  smcp proposals list [--all] | show <id> | approve <id> | reject <id>              (human only, needs a TTY)
  smcp audit verify [--expect-head <hash>] | head | tail [-n 20]
  smcp serve --transport stdio|http

Everything printed here may contain agent-controlled text, so every value goes through `term_escape()`:
control characters, terminal escape sequences, bidi overrides and zero-width characters are shown as visible
escapes and can never rewrite what the reviewer sees.

The approval label (`--as`, default `human:<normalized OS user>`) is self-asserted; each decision also records
the real OS uid and user name. This is only as strong as OS account separation: the agent must never run as the
approver's OS user and must not be able to write the database file.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys

from . import audit, proposals, tokens
from .config import ConfigError, Settings
from .db import connect, init_db
from .policy import KNOWN_SCOPES
from .textsafety import term_escape as esc


def out(*parts: object) -> None:
    print(" ".join(esc(p) for p in parts))


def _err(msg: object) -> int:
    print(f"error: {esc(msg)}", file=sys.stderr)
    return 2


def _confirm_human(action: str, proposal_id: int) -> bool:
    """Speed bump against an agent with shell access: needs an interactive terminal and a typed code.
    The real boundary is that the agent's OS user cannot run this command or write the database."""
    if not sys.stdin.isatty():
        print("refusing: decisions require an interactive terminal (a human)", file=sys.stderr)
        return False
    code = secrets.token_hex(2)
    answer = input(f"Type {code} to {action} proposal {proposal_id}: ").strip()
    return answer == code


def _show(p: dict) -> None:
    out(f"#{p['id']}", p["kind"], f"[{p['status']}]", "by", p["proposed_by"], "at", p["created_at"])
    if p.get("on_behalf_of"):
        out("  on behalf of (end user):", p["on_behalf_of"])
    out("  flags:", ", ".join(p["flags"]) or "-")
    out("  reason (agent-provided, untrusted):", p["reason"])
    out("  payload:")
    for k, v in p["payload"].items():
        out(f"    {esc(k)}:", v)
    if p["decided_by"]:
        out(
            "  decided by", p["decided_by"], f"(os_user={p['decided_os_user']} uid={p['decided_uid']})",
            "at", p["decided_at"], ":", p["decision_note"] or "",
        )  # fmt: skip


def default_approver() -> str:
    _, user = proposals.os_identity()
    return "human:" + proposals.normalize_user(user)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="smcp", description="secure-mcp-starter")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create the database schema")
    sub.add_parser("seed", help="generate fictional sample data")

    t = sub.add_parser("token").add_subparsers(dest="sub", required=True)
    tc = t.add_parser("create")
    tc.add_argument("name")
    tc.add_argument("--scope", action="append", choices=sorted(KNOWN_SCOPES), required=True)
    tc.add_argument("--ttl-days", type=int, default=tokens.DEFAULT_TTL_DAYS)
    t.add_parser("list")
    tr = t.add_parser("revoke")
    tr.add_argument("name")

    p = sub.add_parser("proposals").add_subparsers(dest="sub", required=True)
    pl = p.add_parser("list")
    pl.add_argument("--all", action="store_true")
    for name in ("show", "approve", "reject"):
        x = p.add_parser(name)
        x.add_argument("id", type=int)
        if name != "show":
            x.add_argument("--as", dest="who", default=None, help="label human:<name>; the OS user is recorded too")
            x.add_argument("--note", default=None)

    a = sub.add_parser("audit").add_subparsers(dest="sub", required=True)
    av = a.add_parser("verify")
    av.add_argument("--expect-head", default=None, help="anchored <hash> or <id>:<hash> from 'smcp audit head'")
    a.add_parser("head")
    at = a.add_parser("tail")
    at.add_argument("-n", type=int, default=20)

    s = sub.add_parser("serve")
    s.add_argument("--transport", choices=("stdio", "http"), default="stdio")

    args = ap.parse_args(argv)
    try:
        settings = Settings.from_env()
    except ConfigError as e:
        return _err(e)

    if args.cmd == "init":
        init_db(settings.db_path)
        print(f"initialized {esc(settings.db_path)}", file=sys.stderr)
        return 0
    if args.cmd == "serve":
        return _serve(settings, args.transport)

    init_db(settings.db_path)
    con = connect(settings.db_path)
    try:
        if args.cmd in ("token", "proposals"):  # commands that write audit entries
            try:
                audit.check_mode(con, audit.audit_key())
            except (audit.AuditKeyMismatch, ValueError) as e:
                return _err(e)
        if args.cmd == "seed":
            from .seed import seed

            try:
                info = seed(con)
            except RuntimeError as e:
                return _err(e)
            print(json.dumps(info), file=sys.stderr)
            return 0
        if args.cmd == "token":
            return _token(con, args)
        if args.cmd == "proposals":
            return _proposals(con, args)
        if args.cmd == "audit":
            return _audit(con, args)
    finally:
        con.close()
    return 0


def _token(con, args) -> int:
    by = default_approver()
    if args.sub == "create":
        try:
            tok = tokens.create_token(con, args.name, args.scope, args.ttl_days, by=by)
        except tokens.TokenError as e:
            return _err(e)
        print(tok)  # the only time the token is visible; redirect stdout to a 0600 file
        print(f"created token {args.name!r} scopes={args.scope}; it is not stored in plain text", file=sys.stderr)
        return 0
    if args.sub == "list":
        for r in tokens.list_tokens(con):
            state = f"revoked {r['revoked_at']}" if r["revoked_at"] else f"expires {r['expires_at']}"
            out(f"{r['name']:<24} {r['scopes']:<26} created {r['created_at']}  {state}")
        return 0
    if tokens.revoke(con, args.name, by=by):
        out("revoked", args.name)
        return 0
    return _err(f"no active token {args.name!r}")


def _proposals(con, args) -> int:
    if args.sub == "list":
        for prop in proposals.list_proposals(con, "all" if args.all else "pending"):
            _show(prop)
        return 0
    try:
        prop = proposals.get(con, args.id)
    except proposals.ProposalError as e:
        return _err(e)
    _show(prop)
    if args.sub == "show":
        return 0
    who = args.who or default_approver()
    action = "approve" if args.sub == "approve" else "reject"
    uid, os_user = proposals.os_identity()
    if not _confirm_human(action, args.id):
        audit.write(
            con, principal=who[:120], event=f"proposal.{action}_refused", outcome="denied",
            detail=f"proposal {args.id}: no interactive confirmation os_user={os_user} uid={uid}",
        )  # fmt: skip
        return 1
    try:
        if action == "approve":
            out(proposals.approve(con, args.id, who, args.note))
        else:
            proposals.reject(con, args.id, who, args.note)
            out("rejected proposal", args.id)
    except Exception as e:  # stale proposal, wrong identity, already decided
        audit.write(
            con, principal=who[:120], event=f"proposal.{action}_failed", outcome="error",
            detail=f"proposal {args.id}: {e} os_user={os_user} uid={uid}",
        )  # fmt: skip
        return _err(e)
    out("recorded as", who, f"(os_user={os_user} uid={uid})")
    return 0


def _audit(con, args) -> int:
    try:
        key = audit.audit_key()
    except ValueError as e:
        return _err(e)
    if args.sub == "verify":
        ok, n, msg = audit.verify(con, key=key, expect_head=args.expect_head)
        out(f"{msg} ({n} entries)")
        return 0 if ok else 1
    if args.sub == "head":
        entry_id, h = audit.head(con)
        print(f"{entry_id}:{h}")  # ship this to write-once storage; verify later with --expect-head
        return 0
    for row in audit.tail(con, args.n):
        out(
            f"{esc(row['at'])} {esc(row['principal']):<28} {esc(row['event']):<18} {esc(row['tool'] or '-'):<20} "
            f"{esc(row['outcome']):<12} {esc(row['detail'] or '')}"
        )
    return 0


def _serve(settings: Settings, transport: str) -> int:
    init_db(settings.db_path)
    con = connect(settings.db_path)
    try:
        audit.check_mode(con, audit.audit_key())
    except (audit.AuditKeyMismatch, ValueError) as e:
        return _err(e)
    finally:
        con.close()
    if transport == "stdio":
        from .server import build_server

        token = os.environ.get("SMCP_TOKEN", "")
        con = connect(settings.db_path)
        try:
            info = tokens.verify(con, token)
        finally:
            con.close()
        if info is None:
            return _err("stdio transport needs a valid, active token in SMCP_TOKEN (smcp token create ...)")
        print(f"serving stdio as {info.principal} scopes={sorted(info.scopes)}", file=sys.stderr)
        build_server(settings, stdio_token=token).run("stdio")
        return 0
    import uvicorn

    from .httpapp import build_http_app

    app = build_http_app(settings)
    print(f"serving Streamable HTTP on http://{settings.host}:{settings.port}/mcp", file=sys.stderr)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="warning", server_header=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
