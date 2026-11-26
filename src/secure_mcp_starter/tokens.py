"""Static scoped tokens for agents (default auth mode).

- Token = `smcp_` + 256 random bits, shown once; only its SHA-256 is stored.
- Each token has explicit scopes and an expiry (default 30 days). Revocation is an append-only event that
  also stops open stdio and HTTP sessions (the token is re-checked on every request).
- Token names are unique forever (also after revocation), so audit entries `agent:<name>` stay unambiguous.
- Verification compares hashes in constant time against all active tokens.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from mcp.server.auth.provider import AccessToken

from . import audit
from .db import connect
from .policy import KNOWN_SCOPES

PREFIX = "smcp_"
NAME_RX = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
TOKEN_RX = re.compile(r"smcp_[A-Za-z0-9_-]{43}")
DEFAULT_TTL_DAYS = 30
MAX_TTL_DAYS = 366


class TokenError(ValueError):
    pass


@dataclass(frozen=True)
class TokenInfo:
    name: str
    scopes: frozenset[str]
    expires_at: datetime

    @property
    def principal(self) -> str:
        return f"agent:{self.name}"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def create_token(
    con: sqlite3.Connection, name: str, scopes: list[str], ttl_days: int = DEFAULT_TTL_DAYS, by: str = "cli"
) -> str:
    if not NAME_RX.fullmatch(name or ""):
        raise TokenError("name: lowercase letters, digits, - and _ (1-40 chars)")
    bad = sorted(set(scopes) - KNOWN_SCOPES)
    if bad or not scopes:
        raise TokenError(f"unknown or empty scopes {bad}; known: {sorted(KNOWN_SCOPES)}")
    if not 1 <= ttl_days <= MAX_TTL_DAYS:
        raise TokenError(f"ttl_days must be 1..{MAX_TTL_DAYS}")
    if con.execute("SELECT 1 FROM api_token WHERE name=?", (name,)).fetchone():
        raise TokenError(f"token name {name!r} was already used (names are never reused)")
    token = PREFIX + secrets.token_urlsafe(32)
    expires = _iso(datetime.now(UTC) + timedelta(days=ttl_days))
    scope_str = " ".join(sorted(set(scopes)))
    con.execute("BEGIN IMMEDIATE")
    try:
        cur = con.execute(
            "INSERT INTO api_token(name, token_hash, scopes, expires_at) VALUES (?,?,?,?)",
            (name, _hash(token), scope_str, expires),
        )
        con.execute(
            "INSERT INTO token_event(token_id, kind, detail) VALUES (?, 'created', ?)",
            (cur.lastrowid, f"scopes={scope_str} by={by}"[:200]),
        )
        audit.write(con, principal=by, event="token.created", outcome="ok", detail=f"{name} scopes={scope_str}")
        con.execute("COMMIT")  # token and audit entry together, or neither
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return token


def revoke(con: sqlite3.Connection, name: str, by: str = "cli") -> bool:
    row = con.execute("SELECT id FROM api_token WHERE name=?", (name,)).fetchone()
    if (
        row is None
        or con.execute("SELECT 1 FROM token_event WHERE token_id=? AND kind='revoked'", (row[0],)).fetchone()
    ):
        return False
    con.execute("BEGIN IMMEDIATE")
    try:
        con.execute("INSERT INTO token_event(token_id, kind, detail) VALUES (?, 'revoked', ?)", (row[0], f"by={by}"))
        audit.write(con, principal=by, event="token.revoked", outcome="ok", detail=name)
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return True


def verify(con: sqlite3.Connection, token: str | None) -> TokenInfo | None:
    if not isinstance(token, str) or not TOKEN_RX.fullmatch(token):
        return None
    h, hit = _hash(token), None
    rows = con.execute(
        "SELECT t.name, t.scopes, t.token_hash, t.expires_at FROM api_token t WHERE NOT EXISTS "
        "(SELECT 1 FROM token_event e WHERE e.token_id=t.id AND e.kind='revoked')"
    ).fetchall()
    for r in rows:  # constant-time compare against every active token; no early exit
        if secrets.compare_digest(r["token_hash"], h) and hit is None:
            hit = r
    if hit is None:
        return None
    expires = _parse(hit["expires_at"])
    if expires <= datetime.now(UTC):
        return None
    return TokenInfo(name=hit["name"], scopes=frozenset(hit["scopes"].split()), expires_at=expires)


def list_tokens(con: sqlite3.Connection) -> list[dict[str, object]]:
    return [
        dict(r)
        for r in con.execute(
            """SELECT t.name, t.scopes, t.created_at, t.expires_at,
                      (SELECT MAX(at) FROM token_event e WHERE e.token_id=t.id AND e.kind='revoked') AS revoked_at
               FROM api_token t ORDER BY t.id"""
        )
    ]


def fingerprint(token: str) -> str:
    """Short, non-reversible identifier of a presented (possibly invalid) token for audit correlation."""
    return _hash(token)[:12] if token else "-"


def audit_auth_failure(con: sqlite3.Connection, token: str, reason: str, throttle: audit.AuditThrottle) -> None:
    """auth.failed entries are coalesced so a token-guessing flood cannot flood the audit log."""
    ok, suppressed = throttle.admit("auth.failed")
    if not ok:
        return
    extra = f" (+{suppressed} similar suppressed)" if suppressed else ""
    audit.write(
        con,
        principal="anonymous",
        event="auth.failed",
        outcome="denied",
        detail=f"{reason} fp={fingerprint(token)}{extra}",
    )


class StaticTokenVerifier:
    """SDK `TokenVerifier` backed by the token store. Failed attempts are audited (fingerprint only, coalesced)."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.throttle = audit.AuditThrottle(per_minute=10, global_per_minute=60)

    async def verify_token(self, token: str) -> AccessToken | None:
        con = connect(self.db_path)
        try:
            info = verify(con, token)
            if info is None:
                audit_auth_failure(con, token, "invalid, expired or revoked token", self.throttle)
                return None
            return AccessToken(
                token=token,
                client_id=info.name,
                scopes=sorted(info.scopes),
                expires_at=int(info.expires_at.timestamp()),
                subject=info.principal,
            )
        finally:
            con.close()
