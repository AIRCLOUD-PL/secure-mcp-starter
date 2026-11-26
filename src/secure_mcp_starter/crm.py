"""Fictional mini-CRM: read queries and the apply functions used after human approval.

Replace this module with your own system (ERP, ticketing, warehouse). Keep the contract:
- reads return plain JSON-like data; EVERY third-party text field (names, cities, titles, authors,
  free text) goes through `fence()`; enums, ids and numbers are returned as-is;
- reads never return more than a fixed page size;
- writes happen only in `apply_*`, called by `proposals.approve()` inside its transaction.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .fence import URL_RX, fence, injection_markers

STAGES = ("lead", "qualified", "proposal", "won", "lost")
MAX_NOTES = 20
MAX_NOTE_CHARS = 2000


class NotFound(LookupError):
    pass


class Conflict(RuntimeError):
    pass


def _like_escape(q: str) -> str:
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _pln(grosze: int) -> str:
    return f"{grosze // 100}.{grosze % 100:02d}"


def _flags(*texts: str) -> list[str]:
    joined = "\n".join(texts)
    flags = []
    if injection_markers(joined):
        flags.append("possible_prompt_injection")
    if URL_RX.search(joined):
        flags.append("contains_url")
    return flags


def _u(text: str, source: str, nonce: str) -> str:
    """Short third-party field (name, city, title, author): fenced on one line."""
    return fence(text, source, nonce, inline=True)


def search_customers(con: sqlite3.Connection, query: str, limit: int, nonce: str) -> list[dict[str, Any]]:
    """Name/city search. Wildcards in the query are literal, so `%` cannot enumerate the table."""
    pat = f"%{_like_escape(query.strip())}%"
    rows = con.execute(
        "SELECT id, display_name, kind, city, segment FROM customer "
        "WHERE display_name LIKE ? ESCAPE '\\' OR city LIKE ? ESCAPE '\\' ORDER BY id LIMIT ?",
        (pat, pat, limit),
    ).fetchall()
    return [
        {
            "id": r["id"],
            "display_name": _u(r["display_name"], f"customer:{r['id']}:name", nonce),
            "kind": r["kind"],
            "city": _u(r["city"], f"customer:{r['id']}:city", nonce),
            "segment": r["segment"],
            "flags": _flags(r["display_name"], r["city"]),
        }
        for r in rows
    ]


def get_customer(con: sqlite3.Connection, customer_id: int, nonce: str) -> dict[str, Any]:
    c = con.execute("SELECT * FROM customer WHERE id=?", (customer_id,)).fetchone()
    if c is None:
        raise NotFound(f"customer {customer_id} not found")
    deals = [
        {
            "id": d["id"],
            "title": _u(d["title"], f"deal:{d['id']}:title", nonce),
            "stage": d["stage"],
            "value_pln": _pln(d["value_grosze"]),
            "flags": _flags(d["title"]),
        }
        for d in con.execute("SELECT * FROM deal WHERE customer_id=? ORDER BY id", (customer_id,))
    ]
    notes = []
    for n in con.execute("SELECT * FROM note WHERE customer_id=? ORDER BY id DESC LIMIT ?", (customer_id, MAX_NOTES)):
        body = n["body"]
        if len(body) > MAX_NOTE_CHARS:
            body = body[:MAX_NOTE_CHARS] + " [truncated]"
        notes.append(
            {
                "id": n["id"],
                "source": n["source"],
                "author": _u(n["author"], f"note:{n['id']}:author", nonce),
                "created_at": n["created_at"],
                "body": fence(body, f"note:{n['id']}", nonce),
                "flags": _flags(body, n["author"]),
            }
        )
    # Contact fields are personal data: the guard masks them in every result (SMCP_REDACT_PII).
    return {
        "id": c["id"],
        "display_name": _u(c["display_name"], f"customer:{c['id']}:name", nonce),
        "kind": c["kind"],
        "city": _u(c["city"], f"customer:{c['id']}:city", nonce),
        "segment": c["segment"],
        "email": c["email"],
        "phone": c["phone"],
        "pesel": c["pesel"],
        "flags": _flags(c["display_name"], c["city"]),
        "deals": deals,
        "notes": notes,
    }


def list_deals(con: sqlite3.Connection, stage: str | None, limit: int, nonce: str) -> list[dict[str, Any]]:
    sql, params = "SELECT d.*, c.display_name FROM deal d JOIN customer c ON c.id = d.customer_id", []
    if stage:
        sql += " WHERE d.stage = ?"
        params.append(stage)
    sql += " ORDER BY d.id LIMIT ?"
    params.append(limit)
    return [
        {
            "id": r["id"],
            "customer_id": r["customer_id"],
            "customer": _u(r["display_name"], f"customer:{r['customer_id']}:name", nonce),
            "title": _u(r["title"], f"deal:{r['id']}:title", nonce),
            "stage": r["stage"],
            "value_pln": _pln(r["value_grosze"]),
            "flags": _flags(r["display_name"], r["title"]),
        }
        for r in con.execute(sql, params)
    ]


def get_deal(con: sqlite3.Connection, deal_id: int) -> sqlite3.Row:
    d = con.execute("SELECT * FROM deal WHERE id=?", (deal_id,)).fetchone()
    if d is None:
        raise NotFound(f"deal {deal_id} not found")
    return d


def customer_exists(con: sqlite3.Connection, customer_id: int) -> bool:
    return con.execute("SELECT 1 FROM customer WHERE id=?", (customer_id,)).fetchone() is not None


# ---- writes: only called by proposals.approve() inside its transaction ----


def apply_add_note(con: sqlite3.Connection, payload: dict[str, Any], author: str) -> str:
    if not customer_exists(con, payload["customer_id"]):
        raise Conflict("customer no longer exists")
    cur = con.execute(
        "INSERT INTO note(customer_id, author, source, body) VALUES (?,?, 'agent', ?)",
        (payload["customer_id"], author, payload["body"]),
    )
    return f"note {cur.lastrowid} added"


def apply_change_deal_stage(con: sqlite3.Connection, payload: dict[str, Any]) -> str:
    d = get_deal(con, payload["deal_id"])
    if d["stage"] != payload["from_stage"] or d["version"] != payload["from_version"]:
        raise Conflict(
            f"stale proposal: deal {d['id']} is now '{d['stage']}' v{d['version']}, "
            f"proposal was based on '{payload['from_stage']}' v{payload['from_version']}"
        )
    con.execute(
        "UPDATE deal SET stage=?, version=version+1 WHERE id=? AND version=?",
        (payload["to_stage"], d["id"], d["version"]),
    )
    return f"deal {d['id']}: {payload['from_stage']} -> {payload['to_stage']}"
