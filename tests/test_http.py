"""Streamable HTTP: V001 (bearer auth, scope challenges), V002 (auth.failed coalescing), V015 (Host/Origin)."""

from __future__ import annotations

from dataclasses import replace

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from conftest import READ, call, free_port, run_http
from secure_mcp_starter import audit
from secure_mcp_starter.httpapp import build_http_app

ACCEPT = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
}


def _client(url: str, token: str, **headers: str) -> Client:
    hc = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}", **headers})
    return Client(streamable_http_client(url, http_client=hc))


def _app(env, **overrides):
    port = free_port()
    settings = replace(env.settings, port=port, **overrides)
    return build_http_app(settings), port


def test_http_requires_bearer_header(env):
    tok = env.token("http-reader", READ)
    app, port = _app(env)
    with run_http(app, port) as base:
        r = httpx2.post(base + "/mcp", json=LIST, headers=ACCEPT)
        assert r.status_code == 401
        challenge = r.headers["www-authenticate"]
        assert challenge.startswith("Bearer") and 'scope="crm:read"' in challenge
        r = httpx2.post(base + f"/mcp?access_token={tok}", json=LIST, headers=ACCEPT)
        assert r.status_code == 401  # never accept tokens from the query string
        r = httpx2.post(base + "/mcp", json=LIST, headers={**ACCEPT, "Authorization": "Bearer smcp_" + "x" * 43})
        assert r.status_code == 401
    last = [x for x in audit.tail(env.con(), 5) if x["event"] == "auth.failed"]
    assert last and "fp=" in last[-1]["detail"] and "x" * 20 not in last[-1]["detail"]


def test_auth_failures_are_coalesced(env):
    app, port = _app(env)
    with run_http(app, port) as base:
        for i in range(30):
            bad = f"Bearer smcp_{i:043d}"
            r = httpx2.post(base + "/mcp", json=LIST, headers={**ACCEPT, "Authorization": bad})
            assert r.status_code == 401
    rows = [x for x in audit.tail(env.con(), 100) if x["event"] == "auth.failed"]
    assert 1 <= len(rows) <= 11  # 10/min per verifier: a guessing flood cannot flood the audit log


def test_http_baseline_scope(env):
    tok = env.token("propose-only", ["crm:propose"])
    app, port = _app(env)
    with run_http(app, port) as base:
        r = httpx2.post(base + "/mcp", json=LIST, headers={**ACCEPT, "Authorization": f"Bearer {tok}"})
    assert r.status_code == 403
    assert "insufficient_scope" in r.headers["www-authenticate"] and 'scope="crm:read"' in r.headers["www-authenticate"]


def test_http_per_tool_scope_challenge(env):
    """MCP spec scope challenge: 403 + WWW-Authenticate with every scope needed for this call."""
    tok = env.token("http-reader", READ)
    app, port = _app(env)
    msg = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "propose_note", "arguments": {"customer_id": 1, "body": "x", "reason": "because"}},
    }
    with run_http(app, port) as base:
        r = httpx2.post(base + "/mcp", json=msg, headers={**ACCEPT, "Authorization": f"Bearer {tok}"})
    assert r.status_code == 403
    challenge = r.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in challenge and 'scope="crm:propose crm:read"' in challenge
    last = [x for x in audit.tail(env.con(), 5) if x["event"] == "tool.call"][-1]
    assert last["outcome"] == "denied" and "HTTP 403" in last["detail"] and last["principal"] == "agent:http-reader"


@pytest.mark.anyio
async def test_http_tools_with_valid_token(env):
    tok = env.token("http-reader", READ)
    app, port = _app(env)
    with run_http(app, port) as base:
        async with _client(base + "/mcp", tok) as c:
            err, _, data = await call(c, "search_customers", {"query": "Opole"})
            assert not err and data["customers"]
            with pytest.raises(Exception, match=r"error response|403"):  # HTTP 403 scope challenge
                await c.call_tool("propose_note", {"customer_id": 1, "body": "x", "reason": "because"})
    rows = [r for r in audit.tail(env.con(), 10) if r["event"] == "tool.call"]
    assert rows[-2]["principal"] == "agent:http-reader" and rows[-2]["outcome"] == "ok"


def _post(base: str, tok: str, **headers: str) -> int:
    return httpx2.post(
        base + "/mcp", json=INIT, headers={**ACCEPT, "Authorization": f"Bearer {tok}", **headers}
    ).status_code


def test_http_host_header_allowlist_loopback(env):
    tok = env.token("http-reader", READ)
    app, port = _app(env)
    with run_http(app, port) as base:
        assert _post(base, tok) == 200
        assert _post(base, tok, Host="evil.example") in (400, 403, 421)
        assert _post(base, tok, Origin="http://evil.example") in (400, 403, 421)


def test_http_other_loopback_address_is_protected(env):
    """N1: 127.0.0.2 is loopback but not in the SDK's automatic allowlist; our explicit settings cover it."""
    tok = env.token("http-reader", READ)
    app, port = _app(env, host="127.0.0.2")
    with run_http(app, port) as base:
        assert _post(base, tok, Host="evil.example") in (400, 403, 421)
        assert _post(base, tok, Host=f"127.0.0.2:{port}") == 200


def test_http_non_loopback_allowlist_end_to_end(env):
    tok = env.token("http-reader", READ)
    app, port = _app(env, host="0.0.0.0", allow_remote_bind=True, allowed_hosts=("mcp.example.com",))  # noqa: S104
    with run_http(app, port) as base:  # served on 127.0.0.1, Host header as a TLS proxy would forward it
        assert _post(base, tok, Host="mcp.example.com") == 200
        assert _post(base, tok, Host="mcp.example.com", Origin="https://mcp.example.com") == 200
        assert _post(base, tok, Host="evil.example") in (400, 403, 421)
        assert _post(base, tok, Host="mcp.example.com", Origin="https://evil.example") in (400, 403, 421)
        assert _post(base, tok) in (400, 403, 421)  # 127.0.0.1:<port> is not in the allowlist here
