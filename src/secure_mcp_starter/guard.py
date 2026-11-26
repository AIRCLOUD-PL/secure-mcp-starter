"""The single security layer in front of every MCP method (SDK `ServerMiddleware`).

Methods: an explicit allowlist (`policy.METHODS`). Handshake and keep-alive pass; `tools/list` and `tools/call`
are guarded; `resources/list`, `resources/templates/list` and `prompts/list` get an empty answer; everything
else (resources/read, prompts/get, completion, logging, subscriptions, extensions...) is denied and audited.

Order for `tools/call`:
  1. who is calling (HTTP: token verified by the SDK middleware; stdio: SMCP_TOKEN re-verified per call)
  2. principal over its own denial budget -> rate_limited, also for its valid calls until the budget refills
  3. tool name syntax (no control characters or megabyte names reach the audit log)
  4. rate limit per principal and kind (read / write), BEFORE the policy check, so probing is limited
  5. default-deny policy + per-tool scope, unknown arguments rejected (the SDK would silently drop them)
  6. the tool runs (pydantic validates the declared arguments; control/bidi characters are refused)
  7. PII redaction over every content item and the structured result, size cap
  8. audit entry for every outcome (ok, error, too_large; denied and rate_limited are coalesced when noisy)
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any

from mcp.server.auth.provider import AccessToken
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolResult,
    ListPromptsResult,
    ListResourcesResult,
    ListResourceTemplatesResult,
    TextContent,
)
from pydantic import BaseModel

from . import audit, tokens
from .config import Settings
from .db import connect
from .policy import POLICY, TOOL_NAME_RX, allowed, method_rule
from .ratelimit import RateLimiter
from .redact import redact, redact_content, redact_text

METHOD_NOT_FOUND = -32601


@dataclass(frozen=True)
class Principal:
    id: str  # 'agent:<token name>' or, in OAuth mode, 'agent:<client label>~<hash(iss, client, sub)>'
    scopes: frozenset[str]
    on_behalf_of: str | None = None  # OAuth subject (end user), when the token carries one


CURRENT: contextvars.ContextVar[Principal | None] = contextvars.ContextVar("smcp_principal", default=None)
# Mutable per-call record shared with the tool wrapper (the tool runs in a worker thread with a copied context).
CALL_STATE: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar("smcp_call", default=None)


class NoPrincipal(PermissionError):
    pass


def current_principal() -> Principal:
    p = CURRENT.get()
    if p is None:
        raise NoPrincipal("no authenticated principal for this call")
    return p


def record_tool_exception(e: BaseException) -> None:
    """Called by the tool wrapper: the exception class and a redacted message go to the audit log only."""
    state = CALL_STATE.get()
    if state is not None:
        state["error"] = f"{type(e).__name__}: {redact_text(str(e))[0][:300]}"


def oauth_principal_id(issuer: str, client: str, subject: str) -> str:
    """Stable, collision-free principal for (issuer, client, end user); readable client prefix for humans."""
    label = re.sub(r"[^A-Za-z0-9._-]+", "-", client).strip("-.")[:40] or "client"
    digest = hashlib.sha256("\0".join((issuer, client, subject)).encode()).hexdigest()[:24]
    return f"agent:{label}~{digest}"


def principal_from_token(tok: AccessToken) -> Principal:
    issuer = (tok.claims or {}).get("iss")
    if issuer is None:  # static token: the name is unique forever
        return Principal(f"agent:{tok.client_id}", frozenset(tok.scopes))
    return Principal(
        oauth_principal_id(str(issuer), tok.client_id, tok.subject or ""), frozenset(tok.scopes), tok.subject
    )


def invalid_name_label(raw: Any) -> str:
    text = raw if isinstance(raw, str) else repr(type(raw))
    return f"invalid:{hashlib.sha256(text.encode(errors='replace')).hexdigest()[:12]}:len={len(text)}"


def _error(message: str) -> dict[str, Any]:
    return _as_dict(CallToolResult(content=[TextContent(type="text", text=message)], is_error=True))


def _as_dict(result: Any) -> dict[str, Any]:
    if isinstance(result, BaseModel):
        return result.model_dump(by_alias=True, exclude_none=True, mode="json")
    return dict(result or {})


EMPTY_LISTS = {
    "resources/list": lambda: ListResourcesResult(resources=[]),
    "resources/templates/list": lambda: ListResourceTemplatesResult(resource_templates=[]),
    "prompts/list": lambda: ListPromptsResult(prompts=[]),
}


class Guard:
    def __init__(self, settings: Settings, server: Any, stdio_token: str | None = None):
        self.settings = settings
        self.server = server
        self.stdio_token = stdio_token
        self.limiter = RateLimiter({"read": settings.rate_read_per_min, "write": settings.rate_write_per_min})
        # per-principal denial budget: only the offending principal is refused; the global limit only
        # coalesces denial AUDITING (audit_throttle), so noisy principals cannot lock others out
        self.denials = RateLimiter({"principal": settings.rate_denied_per_min})
        self.audit_throttle = audit.AuditThrottle(settings.rate_denied_per_min, settings.rate_denied_global_per_min)
        self._arg_names: dict[str, frozenset[str]] | None = None

    # ---- identity ----
    def _principal(self, ctx: Any) -> Principal | None:
        request = getattr(ctx, "request", None)
        if request is not None:  # HTTP: the SDK bearer middleware has already verified the token
            tok = getattr(request.scope.get("user"), "access_token", None)
            return principal_from_token(tok) if tok is not None else None  # no auth configured: deny all
        if not self.stdio_token:
            return None
        con = connect(self.settings.db_path)
        try:
            info = tokens.verify(con, self.stdio_token)  # per call: revocation and expiry take effect at once
        finally:
            con.close()
        return Principal(info.principal, info.scopes) if info else None

    async def _allowed_args(self, tool: str) -> frozenset[str] | None:
        if self._arg_names is None:
            names = {}
            for t in await self.server.list_tools():
                names[t.name] = frozenset((t.input_schema or {}).get("properties", {}).keys())
            self._arg_names = names
        return self._arg_names.get(tool)

    # ---- audit ----
    def _record(self, who: str, event: str, tool: str | None, args: Any, outcome: str, detail: str, t0: float) -> None:
        if outcome in ("denied", "rate_limited"):
            ok, suppressed = self.audit_throttle.admit(who)
            if not ok:
                return
            if suppressed:
                detail += f" (+{suppressed} similar entries suppressed)"
        con = connect(self.settings.db_path)
        try:
            audit.write(
                con,
                principal=who,
                event=event,
                tool=tool,
                args=args,
                outcome=outcome,
                detail=detail,
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        finally:
            con.close()

    # ---- middleware entry point ----
    async def __call__(self, ctx: Any, call_next: Any) -> Any:
        rule = method_rule(ctx.method)
        if rule == "pass":
            return await call_next(ctx)
        if rule == "empty":
            return EMPTY_LISTS[ctx.method]()
        if ctx.method == "tools/list":
            return await self._list(ctx, call_next)
        if ctx.method == "tools/call":
            return await self._call(ctx, call_next)
        principal = self._principal(ctx)
        method = ctx.method if TOOL_NAME_RX.fullmatch(ctx.method.replace("/", ".")) else invalid_name_label(ctx.method)
        who = principal.id if principal else "anonymous"
        self._record(who, "method.denied", method, None, "denied", "MCP method not allowed by policy", time.monotonic())
        raise MCPError(METHOD_NOT_FOUND, "method not allowed by server policy")

    async def _list(self, ctx: Any, call_next: Any) -> Any:
        principal = self._principal(ctx)
        result = _as_dict(await call_next(ctx))
        scopes = principal.scopes if principal else frozenset()
        result["tools"] = [t for t in result.get("tools", []) if allowed(t.get("name", ""), scopes)[0]]
        return result

    def _denial_budget_left(self, who: str) -> bool:
        return self.denials.available(who, "principal")

    async def _call(self, ctx: Any, call_next: Any) -> Any:
        t0 = time.monotonic()
        params = dict(ctx.params or {})
        raw_name = params.get("name")
        tool = raw_name if isinstance(raw_name, str) and TOOL_NAME_RX.fullmatch(raw_name) else None
        label = tool or invalid_name_label(raw_name)
        args = params.get("arguments") or {}
        principal = self._principal(ctx)
        who = principal.id if principal else "anonymous"
        who_detail = f" on_behalf_of={principal.on_behalf_of}" if principal and principal.on_behalf_of else ""

        def deny(outcome: str, message: str) -> dict[str, Any]:
            if outcome == "denied":  # consumes this principal's denial budget only
                self.denials.allow(who, "principal")
            self._record(who, "tool.call", label, args, outcome, message + who_detail, t0)
            return _error(message)

        if not self._denial_budget_left(who):
            return deny("rate_limited", "too many denied calls; slow down")
        if principal is None:
            return deny("denied", "unauthenticated: no valid token for this call")
        if tool is None:
            return deny("denied", "invalid tool name")
        kind = POLICY[tool].kind if tool in POLICY else "read"
        if not self.limiter.allow(principal.id, kind):
            return deny("rate_limited", f"rate limit exceeded for {kind} calls; slow down")
        ok, pol = allowed(tool, principal.scopes)
        if pol is None:
            return deny("denied", f"tool {tool!r} is unknown or not permitted (default deny)")
        if not ok:
            return deny("denied", f"insufficient_scope: tool {tool!r} requires scope {pol.scope!r}")
        if not isinstance(args, dict):
            return deny("denied", "arguments must be an object")
        known = await self._allowed_args(tool)
        unknown = sorted(str(k) for k in set(args) - (known or frozenset()))
        if unknown:
            shown = ", ".join(redact_text(k)[0][:40] for k in unknown[:10])
            return deny("denied", f"unknown argument(s) rejected: {shown}")

        state: dict[str, Any] = {"error": None}
        p_token, s_token = CURRENT.set(principal), CALL_STATE.set(state)
        try:
            result = _as_dict(await call_next(ctx))
        except Exception as e:  # SDK-level failure: audit it, then let the SDK answer with its generic error
            self._record(who, "tool.call", label, args, "error", f"{type(e).__name__}{who_detail}", t0)
            raise
        finally:
            CURRENT.reset(p_token)
            CALL_STATE.reset(s_token)

        redactions = 0
        if self.settings.redact_pii:
            content = result.get("content", [])
            if "structuredContent" in result:
                result["structuredContent"], redactions = redact(result["structuredContent"])
                others, n = redact_content([i for i in content if i.get("type") != "text"])
                text = json.dumps(result["structuredContent"], ensure_ascii=False, indent=1)
                result["content"] = [{"type": "text", "text": text}, *others]
                redactions += n
            else:
                result["content"], redactions = redact_content(content)
        size = sum(len(i["text"]) if i.get("type") == "text" else len(json.dumps(i)) for i in result.get("content", []))
        if size > self.settings.max_result_chars:
            limit = self.settings.max_result_chars
            return deny("too_large", f"result too large ({size} > {limit} chars); narrow the query")
        if result.get("isError"):
            first = next((i.get("text", "") for i in result.get("content", [])), "")
            internal = f" internal={state['error']}" if state["error"] else ""
            self._record(who, "tool.call", label, args, "error", first[:300] + internal + who_detail, t0)
        else:
            self._record(who, "tool.call", label, args, "ok", f"chars={size} redactions={redactions}{who_detail}", t0)
        return result
