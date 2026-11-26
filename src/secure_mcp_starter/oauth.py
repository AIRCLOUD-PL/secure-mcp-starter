"""OAuth 2.1 resource-server mode (MCP authorization spec 2026-07-28): verify JWT access tokens.

The server does NOT issue tokens: use your identity provider (Entra ID, Keycloak, Auth0, Okta...).
The SDK publishes OAuth Protected Resource Metadata (RFC 9728) at
`/.well-known/oauth-protected-resource/<path>` and sends `WWW-Authenticate: Bearer resource_metadata=...`.

Checks: signature (JWKS, asymmetric algorithms only, `alg: none` and HS* refused), `iss`, `aud` == canonical
server URL (RFC 8707 audience binding; prevents token passthrough / confused deputy; `aud` may be a list), `exp`,
`nbf`, `sub`, optionally the JWT `typ` header (e.g. `at+jwt`, RFC 9068). Scopes come from `scope` and/or `scp`,
each either a space-separated string (Auth0, Keycloak, Entra ID `scp`) or a list (Okta `scp`). The client is
`client_id` (RFC 9068), `azp`, `cid` (Okta) or `appid` (Entra v1).

The principal is the pair (client, end user): see `guard.principal_from_token`. Two users of the same client
get separate proposals, rate limits and pending caps.

There is no local revocation in this mode: disable the client or the user at the identity provider and keep
access-token lifetimes short (minutes); a token stays valid until `exp`.
Requires the optional extra: `uv sync --extra oauth`.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import anyio
from mcp.server.auth.provider import AccessToken

from . import audit, tokens
from .db import connect

ALGORITHMS = ("RS256", "PS256", "ES256", "EdDSA")


def parse_scopes(claims: dict[str, Any]) -> list[str]:
    """Union of `scope` and `scp`; each may be a space-separated string or a list of strings."""
    out: set[str] = set()
    for key in ("scope", "scp"):
        value = claims.get(key)
        if isinstance(value, str):
            out.update(value.split())
        elif isinstance(value, list):
            out.update(v for v in value if isinstance(v, str) and v and " " not in v)
    return sorted(out)


class JWTTokenVerifier:
    def __init__(
        self,
        issuer: str,
        audience: str,
        jwks_url: str | None = None,
        *,
        key_resolver: Callable[[str], Any] | None = None,
        leeway_s: int = 30,
        audit_db: str | None = None,
        require_typ: str | None = None,
    ):
        import jwt  # optional dependency

        self._jwt = jwt
        self.issuer = issuer
        self.audience = audience
        self.leeway_s = leeway_s
        self.audit_db = audit_db
        self.require_typ = require_typ.lower() if require_typ else None
        self.throttle = audit.AuditThrottle(per_minute=10, global_per_minute=60)
        if key_resolver is None:
            if not jwks_url:
                raise ValueError("jwks_url or key_resolver is required")
            client = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=600, timeout=5)
            key_resolver = lambda token: client.get_signing_key_from_jwt(token).key  # noqa: E731
        self.key_resolver = key_resolver

    def _decode(self, token: str) -> dict[str, Any]:
        jwt = self._jwt
        header = jwt.get_unverified_header(token)
        if header.get("alg") not in ALGORITHMS:
            raise jwt.InvalidAlgorithmError(f"algorithm {header.get('alg')!r} not allowed")
        if self.require_typ and str(header.get("typ", "")).lower() not in (
            self.require_typ,
            "application/" + self.require_typ,
        ):
            raise jwt.InvalidTokenError("unexpected typ header")
        return jwt.decode(
            token,
            self.key_resolver(token),
            algorithms=list(ALGORITHMS),
            audience=self.audience,
            issuer=self.issuer,
            leeway=self.leeway_s,
            options={"require": ["exp", "iss", "aud", "sub"], "verify_nbf": True},
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = await anyio.to_thread.run_sync(self._decode, token)
        except Exception as e:  # any failure = 401; never echo token content
            self._audit_failure(token, type(e).__name__)
            return None
        client = next((claims[k] for k in ("client_id", "azp", "cid", "appid") if claims.get(k)), claims["sub"])
        return AccessToken(
            token=token,
            client_id=str(client),
            scopes=parse_scopes(claims),
            expires_at=int(claims["exp"]),
            resource=self.audience,
            subject=str(claims["sub"]),
            claims={"iss": str(claims["iss"])},
        )

    def _audit_failure(self, token: str, reason: str) -> None:
        if not self.audit_db:
            return
        con = connect(self.audit_db)
        try:
            tokens.audit_auth_failure(con, token, f"jwt rejected ({reason})", self.throttle)
        finally:
            con.close()
