"""Streamable HTTP app: SDK transport + bearer auth, plus HTTP-level scope challenges and an explicit Host/Origin
allowlist.

MCP authorization spec (2026-07-28) behaviour implemented here:
- 401 and 403 responses carry `WWW-Authenticate: Bearer ... scope="..."` (and `resource_metadata` in OAuth mode);
- a `tools/call` for a tool whose scope the token lacks is answered with HTTP 403 `insufficient_scope` and the
  full scope set needed for that call, so clients can step up; the Guard repeats the check in-band (stdio);
- OAuth Protected Resource Metadata (RFC 9728) advertises every scope the server understands.
"""

from __future__ import annotations

import json
from typing import Any

from mcp.server.auth.routes import build_resource_metadata_url, create_protected_resource_routes
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import DEFAULT_MAX_REQUEST_BODY_SIZE, TransportSecuritySettings
from starlette.middleware import Middleware

from . import audit
from .config import Settings, is_loopback
from .db import connect
from .guard import principal_from_token
from .policy import BASELINE_SCOPE, KNOWN_SCOPES, POLICY, required_scopes
from .server import build_server
from .tokens import StaticTokenVerifier

MCP_PATH = "/mcp"


def transport_security(settings: Settings) -> TransportSecuritySettings:
    """Always explicit (the SDK only auto-protects 127.0.0.1/localhost/::1, not e.g. 127.0.0.2)."""
    hosts = list(settings.allowed_hosts)
    origins = [f"https://{h}" for h in settings.allowed_hosts]
    if is_loopback(settings.host):
        names = {"127.0.0.1", "localhost", "[::1]", f"[{settings.host}]" if ":" in settings.host else settings.host}
        for name in sorted(names):
            hosts.append(f"{name}:{settings.port}")
            origins.append(f"http://{name}:{settings.port}")
    return TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)


def _tool_name(body: bytes) -> str | None:
    try:
        msg = json.loads(body)
    except ValueError:
        return None
    if isinstance(msg, dict) and msg.get("method") == "tools/call" and isinstance(msg.get("params"), dict):
        name = msg["params"].get("name")
        return name if isinstance(name, str) else None
    return None


class ScopeChallenge:
    """ASGI middleware placed after the SDK authentication middleware (so `scope["user"]` is set)."""

    def __init__(self, app: Any, resource_metadata_url: str | None, db_path: str):
        self.app = app
        self.resource_metadata_url = resource_metadata_url
        self.db_path = db_path
        self.throttle = audit.AuditThrottle(per_minute=20, global_per_minute=200)

    def _challenge(self, error: str | None, scopes: list[str], description: str | None = None) -> str:
        parts = [f'error="{error}"'] if error else []
        parts.append(f'scope="{" ".join(scopes)}"')
        if self.resource_metadata_url:
            parts.append(f'resource_metadata="{self.resource_metadata_url}"')
        if description:
            parts.append(f'error_description="{description}"')
        return "Bearer " + ", ".join(parts)

    def _with_scope(self, send: Any) -> Any:
        async def wrapped(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start" and message.get("status") in (401, 403):
                headers = []
                for k, v in message.get("headers", []):
                    if k.lower() == b"www-authenticate" and b"scope=" not in v:
                        v = v + f', scope="{BASELINE_SCOPE}"'.encode()
                    headers.append((k, v))
                message = {**message, "headers": headers}
            await send(message)

        return wrapped

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("path") != MCP_PATH:
            return await self.app(scope, receive, send)
        send = self._with_scope(send)
        tok = getattr(scope.get("user"), "access_token", None)
        if scope.get("method") != "POST" or tok is None:
            return await self.app(scope, receive, send)

        messages, body, complete = [], b"", True
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                complete = False
                break
            body += message.get("body", b"")
            if len(body) > DEFAULT_MAX_REQUEST_BODY_SIZE:
                complete = False  # let the SDK reject the oversized body
                break
            if not message.get("more_body", False):
                break

        tool = _tool_name(body) if complete else None
        if tool in POLICY and POLICY[tool].scope not in tok.scopes:
            await self._forbid(send, tok, tool)
            return None

        pending = list(messages)

        async def replay() -> dict[str, Any]:
            return pending.pop(0) if pending else await receive()

        return await self.app(scope, replay, send)

    async def _forbid(self, send: Any, tok: Any, tool: str) -> None:
        needed = required_scopes(tool)
        principal = principal_from_token(tok)
        ok, suppressed = self.throttle.admit(principal.id)
        if ok:
            con = connect(self.db_path)
            try:
                extra = f" (+{suppressed} similar entries suppressed)" if suppressed else ""
                audit.write(
                    con, principal=principal.id, event="tool.call", tool=tool, outcome="denied",
                    detail=f"insufficient_scope (HTTP 403), needs {' '.join(needed)}{extra}",
                )  # fmt: skip
            finally:
                con.close()
        body = json.dumps({"error": "insufficient_scope", "error_description": f"tool {tool} needs {needed}"}).encode()
        header = self._challenge("insufficient_scope", needed, f"tool {tool} requires additional scope")
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", header.encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def build_http_app(settings: Settings, verifier: Any = None):
    """Starlette app for Streamable HTTP with bearer auth (static tokens or OAuth JWT).
    `verifier` overrides the token verifier (tests, custom identity providers)."""
    metadata_url = None
    if settings.auth_mode == "oauth":
        if verifier is None:
            from .oauth import JWTTokenVerifier

            verifier = JWTTokenVerifier(
                issuer=settings.oauth_issuer,
                audience=settings.public_url,
                jwks_url=settings.oauth_jwks_url,
                audit_db=settings.db_path,
                require_typ=settings.oauth_require_typ,
            )
        # validate_token_resource: our JWT verifier already checks `aud`; the SDK check is kept so that a replacement
        # verifier which forgets the audience fails closed (it must set AccessToken.resource to the server URL).
        auth = AuthSettings(
            issuer_url=settings.oauth_issuer,
            resource_server_url=settings.public_url,
            required_scopes=[BASELINE_SCOPE],
            validate_token_resource=True,
        )
        metadata_url = str(build_resource_metadata_url(auth.resource_server_url))
    else:
        verifier = verifier or StaticTokenVerifier(settings.db_path)
        auth = AuthSettings(
            issuer_url=settings.public_url or f"http://{settings.host}:{settings.port}",
            resource_server_url=None,
            required_scopes=[BASELINE_SCOPE],
        )
    server = build_server(settings, token_verifier=verifier, auth=auth)
    app = server.streamable_http_app(host=settings.host, transport_security=transport_security(settings))
    if settings.auth_mode == "oauth":  # advertise every scope, not only the baseline the SDK puts there
        app.router.routes[:] = [
            r for r in app.router.routes if not getattr(r, "path", "").startswith("/.well-known/oauth-protected")
        ]
        app.router.routes.extend(
            create_protected_resource_routes(
                resource_url=auth.resource_server_url,
                authorization_servers=[auth.issuer_url],
                scopes_supported=sorted(KNOWN_SCOPES),
            )
        )
    # innermost user middleware: runs after the SDK's AuthenticationMiddleware has set scope["user"]
    app.user_middleware.append(Middleware(ScopeChallenge, resource_metadata_url=metadata_url, db_path=settings.db_path))
    return app
