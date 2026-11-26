"""Authorization policy: which MCP methods are served at all, and which scope each tool needs.

Default deny on both levels:
- an MCP method that is not listed in METHODS is refused (and audited) before the SDK sees it;
- a tool that is not listed in POLICY is refused, even if it is registered with the SDK.
Scopes are flat (no hierarchy): a token that should read and propose needs both scopes.
Over HTTP every request additionally needs BASELINE_SCOPE.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

READ = "crm:read"
PROPOSE = "crm:propose"
KNOWN_SCOPES = frozenset({READ, PROPOSE})
BASELINE_SCOPE = READ
TOOL_NAME_RX = re.compile(r"[A-Za-z0-9_.-]{1,64}")


@dataclass(frozen=True)
class ToolPolicy:
    scope: str
    kind: Literal["read", "write"]


POLICY: dict[str, ToolPolicy] = {
    "search_customers": ToolPolicy(READ, "read"),
    "get_customer": ToolPolicy(READ, "read"),
    "list_deals": ToolPolicy(READ, "read"),
    "get_proposal": ToolPolicy(READ, "read"),
    "propose_note": ToolPolicy(PROPOSE, "write"),
    "propose_deal_stage": ToolPolicy(PROPOSE, "write"),
}

# MCP methods: "pass" = handshake/keep-alive handled by the SDK, "guard" = tools (principal, scope, audit),
# "empty" = answered with an empty list without touching handlers (this server exposes no resources or
# prompts; clients may still ask). Anything else (resources/read, prompts/get, completion/complete,
# logging/setLevel, subscriptions, extensions...) is denied. To expose resources or prompts, add their methods
# here as "guard" and extend the Guard with a per-item policy like POLICY.
METHODS: dict[str, Literal["pass", "guard", "empty"]] = {
    "server/discover": "pass",
    "initialize": "pass",
    "ping": "pass",
    "tools/list": "guard",
    "tools/call": "guard",
    "resources/list": "empty",
    "resources/templates/list": "empty",
    "prompts/list": "empty",
}


def method_rule(method: str) -> str:
    if method.startswith("notifications/"):
        return "pass"
    return METHODS.get(method, "deny")


def allowed(tool: str, scopes: frozenset[str]) -> tuple[bool, ToolPolicy | None]:
    p = POLICY.get(tool)
    if p is None:
        return False, None
    return p.scope in scopes, p


def required_scopes(tool: str) -> list[str]:
    """All scopes needed for one tools/call over HTTP (baseline + tool scope), for WWW-Authenticate challenges."""
    p = POLICY.get(tool)
    return sorted({BASELINE_SCOPE} | ({p.scope} if p else set()))
