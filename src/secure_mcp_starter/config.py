"""Settings read from environment variables. Every default is the secure one.

| Variable                      | Default            | Meaning                                                   |
|-------------------------------|--------------------|-----------------------------------------------------------|
| SMCP_DB                       | ./data/crm.db      | SQLite file (sample data, tokens, proposals, audit)       |
| SMCP_AUTH_MODE                | tokens             | `tokens` (static scoped tokens) or `oauth` (JWT + JWKS)   |
| SMCP_HOST / SMCP_PORT         | 127.0.0.1 / 8000   | HTTP bind address                                         |
| SMCP_ALLOW_REMOTE_BIND        | 0                  | must be 1 to bind a non-loopback address (TLS proxy!)     |
| SMCP_ALLOWED_HOSTS            | (derived)          | comma list for Host-header check (DNS rebinding)          |
| SMCP_PUBLIC_URL               | -                  | canonical server URL, e.g. https://mcp.example.com/mcp    |
| SMCP_OAUTH_ISSUER             | -                  | authorization server issuer (oauth mode)                  |
| SMCP_OAUTH_JWKS_URL           | -                  | JWKS URL of the authorization server (oauth mode)         |
| SMCP_RATE_READ_PER_MIN        | 60                 | read calls per principal per minute                       |
| SMCP_RATE_WRITE_PER_MIN       | 10                 | write (propose) calls per principal per minute            |
| SMCP_RATE_DENIED_PER_MIN      | 20                 | denied calls per principal per minute, then rate_limited  |
| SMCP_RATE_DENIED_GLOBAL_PER_MIN | 300              | denial audit entries/min, all principals (only coalescing) |
| SMCP_MAX_RESULT_CHARS         | 20000              | larger tool results are refused                           |
| SMCP_MAX_PENDING_PER_AGENT    | 20                 | open proposals per agent                                  |
| SMCP_REDACT_PII               | true               | mask e-mail/phone/PESEL/IBAN in results (false = risky)   |
| SMCP_OAUTH_REQUIRE_TYP        | -                  | e.g. `at+jwt` (RFC 9068) if your IdP sets it              |
| SMCP_AUDIT_KEY                | -                  | HMAC key for the audit chain (>= 32 chars, keep outside DB)|
| SMCP_TOKEN                    | -                  | token for the stdio transport                             |

Boolean variables accept only true/false, 1/0, yes/no, on/off; anything else is a ConfigError (a typo must never
silently switch a control off).
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass


class ConfigError(ValueError):
    pass


def _int(env: dict[str, str], key: str, default: int, lo: int = 1, hi: int = 1_000_000) -> int:
    raw = env.get(key)
    if raw in (None, ""):
        return default
    try:
        val = int(raw)
    except ValueError as e:
        raise ConfigError(f"{key} must be an integer") from e
    if not lo <= val <= hi:
        raise ConfigError(f"{key} must be between {lo} and {hi}")
    return val


TRUE = frozenset({"1", "true", "yes", "on"})
FALSE = frozenset({"0", "false", "no", "off"})


def _flag(env: dict[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw in (None, ""):
        return default
    val = raw.strip().lower()
    if val in TRUE:
        return True
    if val in FALSE:
        return False
    raise ConfigError(f"{key} must be one of true/false, 1/0, yes/no, on/off (got {raw!r})")


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class Settings:
    db_path: str = "./data/crm.db"
    auth_mode: str = "tokens"
    host: str = "127.0.0.1"
    port: int = 8000
    allow_remote_bind: bool = False
    allowed_hosts: tuple[str, ...] = ()
    public_url: str | None = None
    oauth_issuer: str | None = None
    oauth_jwks_url: str | None = None
    rate_read_per_min: int = 60
    rate_write_per_min: int = 10
    max_result_chars: int = 20_000
    max_pending_per_agent: int = 20
    rate_denied_per_min: int = 20
    rate_denied_global_per_min: int = 300
    redact_pii: bool = True
    oauth_require_typ: str | None = None

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        env = dict(os.environ if env is None else env)
        mode = env.get("SMCP_AUTH_MODE", "tokens").strip().lower()
        if mode not in ("tokens", "oauth"):
            raise ConfigError("SMCP_AUTH_MODE must be 'tokens' or 'oauth'")
        hosts = tuple(h.strip() for h in env.get("SMCP_ALLOWED_HOSTS", "").split(",") if h.strip())
        s = cls(
            db_path=env.get("SMCP_DB", "./data/crm.db"),
            auth_mode=mode,
            host=env.get("SMCP_HOST", "127.0.0.1"),
            port=_int(env, "SMCP_PORT", 8000, 1, 65535),
            allow_remote_bind=_flag(env, "SMCP_ALLOW_REMOTE_BIND", False),
            allowed_hosts=hosts,
            public_url=env.get("SMCP_PUBLIC_URL") or None,
            oauth_issuer=env.get("SMCP_OAUTH_ISSUER") or None,
            oauth_jwks_url=env.get("SMCP_OAUTH_JWKS_URL") or None,
            rate_read_per_min=_int(env, "SMCP_RATE_READ_PER_MIN", 60),
            rate_write_per_min=_int(env, "SMCP_RATE_WRITE_PER_MIN", 10),
            max_result_chars=_int(env, "SMCP_MAX_RESULT_CHARS", 20_000, 1_000, 5_000_000),
            max_pending_per_agent=_int(env, "SMCP_MAX_PENDING_PER_AGENT", 20, 1, 10_000),
            rate_denied_per_min=_int(env, "SMCP_RATE_DENIED_PER_MIN", 20),
            rate_denied_global_per_min=_int(env, "SMCP_RATE_DENIED_GLOBAL_PER_MIN", 300),
            redact_pii=_flag(env, "SMCP_REDACT_PII", True),
            oauth_require_typ=env.get("SMCP_OAUTH_REQUIRE_TYP") or None,
        )
        key = env.get("SMCP_AUDIT_KEY", "")
        if key and len(key) < 32:
            raise ConfigError("SMCP_AUDIT_KEY must be at least 32 characters")
        s.validate()
        return s

    def validate(self) -> None:
        if not is_loopback(self.host) and not self.allow_remote_bind:
            raise ConfigError(
                f"refusing to bind {self.host}: set SMCP_ALLOW_REMOTE_BIND=1 only behind a TLS reverse proxy"
            )
        if not is_loopback(self.host) and not self.allowed_hosts:
            raise ConfigError("non-loopback bind requires SMCP_ALLOWED_HOSTS (Host header allowlist)")
        if self.auth_mode == "oauth":
            missing = [
                k
                for k, v in (
                    ("SMCP_PUBLIC_URL", self.public_url),
                    ("SMCP_OAUTH_ISSUER", self.oauth_issuer),
                    ("SMCP_OAUTH_JWKS_URL", self.oauth_jwks_url),
                )
                if not v
            ]
            if missing:
                raise ConfigError("oauth mode requires " + ", ".join(missing))
            for name, url in (
                ("SMCP_PUBLIC_URL", self.public_url),
                ("SMCP_OAUTH_JWKS_URL", self.oauth_jwks_url),
            ):
                if url and not url.startswith("https://") and not _is_local_url(url):
                    raise ConfigError(f"{name} must use https://")


def _is_local_url(url: str) -> bool:
    from urllib.parse import urlparse

    host = urlparse(url).hostname or ""
    return is_loopback(host)
