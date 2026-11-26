"""Append-only, hash-chained audit log.

entry_hash = sha256(prev_hash + canonical JSON of the entry), or HMAC-SHA256 with SMCP_AUDIT_KEY when that key
is set (keep the key outside the database, e.g. in a secret manager).

What it detects, honestly:
- Triggers block UPDATE and DELETE through SQLite.
- Without a key the chain is tamper-evident only against edits that do not recompute the chain: someone who
  can write the file can drop the triggers, edit or delete rows (including the newest ones) and recompute every
  hash. Anchor the head: ship `smcp audit head` to write-once storage (WORM bucket, SIEM, ticket) regularly
  and check with `smcp audit verify --expect-head <hash>`; a truncated or rewritten log no longer contains it.
- With SMCP_AUDIT_KEY a rewrite also needs the key. Set the key before the first entry: verification with a
  key requires every entry to be keyed. Truncation of the newest entries still needs the head anchor.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from datetime import UTC, datetime
from typing import Any

from .ratelimit import RateLimiter
from .redact import redact, redact_text

GENESIS = "0" * 64
KEY_ENV = "SMCP_AUDIT_KEY"
MIN_KEY_CHARS = 32
_LOCK = threading.Lock()
SENSITIVE_KEYS = ("token", "password", "secret", "authorization", "api_key", "apikey")
MAX_ARG_CHARS = 300


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sanitize_args(args: Any) -> Any:
    """Redact PII, drop secret-looking keys, truncate long strings. Never store raw arguments."""
    if isinstance(args, dict):
        out: dict[str, Any] = {}
        for k, v in list(args.items())[:50]:
            key = redact_text(str(k))[0][:60]  # keys are agent-controlled too
            if any(s in key.lower() for s in SENSITIVE_KEYS):
                out[key] = "[REDACTED]"
            else:
                out[key] = sanitize_args(v)
        return out
    if isinstance(args, list):
        return [sanitize_args(v) for v in args[:50]]
    if isinstance(args, str):
        text, _ = redact(args)
        return text if len(text) <= MAX_ARG_CHARS else text[:MAX_ARG_CHARS] + f"...[+{len(text) - MAX_ARG_CHARS}]"
    return args


def audit_key() -> bytes | None:
    raw = os.environ.get(KEY_ENV, "")
    if not raw:
        return None
    if len(raw) < MIN_KEY_CHARS:
        raise ValueError(f"{KEY_ENV} must be at least {MIN_KEY_CHARS} characters")
    return raw.encode()


def _digest(prev_hash: str, fields: dict[str, Any], key: bytes | None) -> str:
    canonical = json.dumps(fields, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    data = (prev_hash + canonical).encode()
    if key is None:
        return hashlib.sha256(data).hexdigest()
    return hmac.new(key, data, hashlib.sha256).hexdigest()


class AuditKeyMismatch(RuntimeError):
    """The process's SMCP_AUDIT_KEY setting does not match the keying mode of the existing chain."""


def chain_mode(con: sqlite3.Connection) -> str | None:
    """Keying mode of the chain, derived from the newest entry ('sha256', 'hmac-sha256' or None if empty)."""
    row = con.execute("SELECT alg FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return row[0] if row else None


def check_mode(con: sqlite3.Connection, key: bytes | None) -> None:
    mode, want = chain_mode(con), ("hmac-sha256" if key else "sha256")
    if mode is not None and mode != want:
        if mode == "hmac-sha256":
            raise AuditKeyMismatch(f"the audit log is HMAC-keyed: set {KEY_ENV} (the same key as the server) and retry")
        raise AuditKeyMismatch(f"the audit log is not keyed: unset {KEY_ENV} or start a new database with the key")


FIELDS = ("at", "principal", "event", "tool", "args", "outcome", "detail", "duration_ms")


def write(
    con: sqlite3.Connection,
    *,
    principal: str,
    event: str,
    outcome: str,
    tool: str | None = None,
    args: Any = None,
    detail: str | None = None,
    duration_ms: int | None = None,
) -> str:
    fields = {
        "at": _now(),
        "principal": principal[:120],
        "event": event,
        "tool": tool,
        "args": json.dumps(sanitize_args(args), ensure_ascii=False) if args is not None else None,
        "outcome": outcome,
        "detail": (detail or "")[:500] or None,
        "duration_ms": duration_ms,
    }

    key = audit_key()
    alg = "hmac-sha256" if key else "sha256"

    def insert() -> str:
        check_mode(con, key)  # refuse a write that would break the chain (both directions)
        row = con.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row[0] if row else GENESIS
        h = _digest(prev, {**fields, "alg": alg}, key)
        con.execute(
            "INSERT INTO audit_log (at, principal, event, tool, args, outcome, detail, duration_ms, alg, prev_hash,"
            " entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (*[fields[k] for k in FIELDS], alg, prev, h),
        )
        return h

    if con.in_transaction:  # caller holds the write lock (BEGIN IMMEDIATE); entry commits with its change
        return insert()
    with _LOCK:
        con.execute("BEGIN IMMEDIATE")
        try:
            h = insert()
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
    return h


HEAD_RX = re.compile(r"(?:(\d+):)?([0-9a-f]{64})")


def head(con: sqlite3.Connection) -> tuple[int, str]:
    """(id, entry_hash) of the newest entry: the value to anchor outside the database."""
    row = con.execute("SELECT id, entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return (row[0], row[1]) if row else (0, GENESIS)


def verify(con: sqlite3.Connection, key: bytes | None = None, expect_head: str | None = None) -> tuple[bool, int, str]:
    """Return (ok, entries checked, message).

    key: SMCP_AUDIT_KEY; when given, every entry must be HMAC-keyed (no downgrade to plain SHA-256).
    expect_head: an anchored `hash` or `id:hash` from `smcp audit head`; it must still be in the chain.
    """
    anchor_id, anchor_hash = None, None
    if expect_head:
        m = HEAD_RX.fullmatch(expect_head.strip())
        if not m:
            return False, 0, "expect_head must be <hash> or <id>:<hash> (64 hex characters)"
        anchor_id, anchor_hash = (int(m.group(1)) if m.group(1) else None), m.group(2)
    prev, n, anchor_seen = GENESIS, 0, False
    for row in con.execute("SELECT * FROM audit_log ORDER BY id"):
        n += 1
        fields = {**{k: row[k] for k in FIELDS}, "alg": row["alg"]}
        if row["prev_hash"] != prev:
            return False, n, f"entry {row['id']}: prev_hash does not match the previous entry (deleted/reordered?)"
        if row["alg"] == "hmac-sha256":
            if key is None:
                return False, n, f"entry {row['id']} is HMAC-keyed: set {KEY_ENV} to verify"
            expected = _digest(prev, fields, key)
        elif key is not None:
            return False, n, f"entry {row['id']} is not keyed although {KEY_ENV} is set (downgrade or rewrite?)"
        else:
            expected = _digest(prev, fields, None)
        if not hmac.compare_digest(expected, row["entry_hash"]):
            return False, n, f"entry {row['id']}: content was modified (or wrong key)"
        if anchor_hash and row["entry_hash"] == anchor_hash and anchor_id in (None, row["id"]):
            anchor_seen = True
        prev = row["entry_hash"]
    if anchor_hash and not anchor_seen:
        return False, n, "anchored head not found: the log was truncated below it or rewritten"
    msg = "audit chain intact" + (" and contains the anchored head" if anchor_hash else "")
    if key is None and not anchor_hash:
        msg += " (unkeyed and unanchored: a full rewrite would not be detected)"
    return True, n, msg


class AuditThrottle:
    """Coalesces noisy entries (denials, failed logins): at most `per_minute` entries per key and `global_per_minute`
    overall; suppressed entries are counted and reported in the next entry that is written for that key."""

    def __init__(self, per_minute: int = 30, global_per_minute: int = 300):
        self._limiter = RateLimiter({"key": per_minute, "global": global_per_minute})
        self._suppressed: dict[str, int] = {}
        self._lock = threading.Lock()

    def admit(self, key: str) -> tuple[bool, int]:
        with self._lock:
            if self._limiter.allow(key, "key") and self._limiter.allow("*", "global"):
                return True, self._suppressed.pop(key, 0)
            self._suppressed[key] = self._suppressed.get(key, 0) + 1
            return False, 0


def tail(con: sqlite3.Connection, limit: int = 20) -> list[dict[str, Any]]:
    rows = con.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in reversed(rows)]
