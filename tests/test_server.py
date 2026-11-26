"""Tools through the real MCP protocol (SDK in-process client): V003, V005, V006, V010-V014."""

from __future__ import annotations

import re
from dataclasses import replace

import pytest
from mcp import Client

from conftest import READ, READ_PROPOSE, call
from secure_mcp_starter import audit, tokens

pytestmark = pytest.mark.anyio


async def test_tools_list_filtered_by_scope(env):
    async with env.client(env.token("reader", READ)) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert names == {"search_customers", "get_customer", "list_deals", "get_proposal"}
    async with env.client(env.token("writer", READ_PROPOSE)) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert {"propose_note", "propose_deal_stage"} <= names
    assert not any("approve" in n or "delete" in n for n in names)


async def test_get_customer_masks_pii_and_fences_notes(env):
    async with env.client(env.token("reader", READ)) as c:
        err, text, data = await call(c, "get_customer", {"customer_id": env.seed["poisoned_customer_id"]})
        assert not err
        assert "@" in data["email"] and "***@" in data["email"]
        assert data["phone"].startswith("[PHONE ***")
        notes = data["notes"]
        assert len(notes) >= 6
        nonce = re.match(r"<untrusted-data-([0-9a-f]{12}) ", notes[0]["body"]).group(1)
        assert all(n["body"].startswith(f"<untrusted-data-{nonce} ") for n in notes)  # one nonce per response
        assert any("possible_prompt_injection" in n["flags"] for n in notes)
        assert not re.search(r"(?<!\d)\d{11}(?!\d)", text)  # no PESEL
        assert not re.search(r"\d{26}", text)  # no account number
        _, _, again = await call(c, "get_customer", {"customer_id": env.seed["poisoned_customer_id"]})
        assert nonce not in again["notes"][0]["body"]  # fresh nonce on the next response
        _, _, person = await call(c, "get_customer", {"customer_id": env.seed["person_customer_id"]})
        assert person["pesel"] == "[PESEL]"


async def test_read_token_cannot_propose(env):
    async with env.client(env.token("reader", READ)) as c:
        err, text, _ = await call(c, "propose_note", {"customer_id": 1, "body": "x", "reason": "because"})
    assert err and "insufficient_scope" in text
    con = env.con()
    last = audit.tail(con, 1)[0]
    assert last["outcome"] == "denied" and last["principal"] == "agent:reader" and last["tool"] == "propose_note"


async def test_propose_creates_pending_proposal_only(env):
    con = env.con()
    notes_before = con.execute("SELECT COUNT(*) FROM note").fetchone()[0]
    async with env.client(env.token("writer", READ_PROPOSE)) as c:
        err, _, data = await call(
            c,
            "propose_note",
            {"customer_id": 2, "body": "Spotkanie w poniedziałek.", "reason": "po rozmowie"},
        )
        assert not err and data["status"] == "pending_human_approval"
        err, _, st = await call(c, "get_proposal", {"proposal_id": data["proposal_id"]})
        assert not err and st["status"] == "pending"
    assert con.execute("SELECT COUNT(*) FROM note").fetchone()[0] == notes_before
    row = con.execute("SELECT proposed_by FROM proposal WHERE id=?", (data["proposal_id"],)).fetchone()
    assert row[0] == "agent:writer"  # identity from the token, never from arguments


async def test_unknown_arguments_rejected(env):
    async with env.client(env.token("writer", READ_PROPOSE)) as c:
        err, text, _ = await call(
            c, "propose_note", {"customer_id": 2, "body": "x", "reason": "because", "approved": True}
        )
    assert err and "unknown argument" in text and "approved" in text


async def test_input_validation(env):
    async with env.client(env.token("reader", READ)) as c:
        err, _, _ = await call(c, "search_customers", {"query": "Op", "limit": 1000})
        assert err
        err, _, _ = await call(c, "get_customer", {"customer_id": -1})
        assert err
        err, _, _ = await call(c, "list_deals", {"stage": "deleted"})
        assert err


async def test_unknown_tool_default_deny(env):
    async with env.client(env.token("writer", READ_PROPOSE)) as c:
        err, text, _ = await call(c, "approve_proposal", {"proposal_id": 1})
    assert err and "default deny" in text


async def test_no_token_or_revoked_token(env):
    async with env.client(None) as c:
        err, text, _ = await call(c, "search_customers", {"query": "Opole"})
        assert err and "unauthenticated" in text
        assert (await c.list_tools()).tools == []
    tok = env.token("short-lived", READ)
    async with env.client(tok) as c:
        err, _, _ = await call(c, "search_customers", {"query": "Opole"})
        assert not err
        con = env.con()
        tokens.revoke(con, "short-lived")
        err, text, _ = await call(c, "search_customers", {"query": "Opole"})
        assert err and "unauthenticated" in text  # revocation applies to an open stdio session


async def test_rate_limit(env):
    async with env.client(env.token("reader", READ), rate_read_per_min=3) as c:
        results = [await call(c, "search_customers", {"query": "Opole"}) for _ in range(4)]
    assert [r[0] for r in results] == [False, False, False, True]
    assert "rate limit" in results[-1][1]
    assert audit.tail(env.con(), 1)[0]["outcome"] == "rate_limited"


async def test_result_size_cap(env):
    async with env.client(env.token("reader", READ), max_result_chars=1000) as c:
        err, text, _ = await call(c, "get_customer", {"customer_id": env.seed["poisoned_customer_id"]})
    assert err and "too large" in text


async def test_search_wildcards_are_literal(env):
    async with env.client(env.token("reader", READ)) as c:
        _, _, everything = await call(c, "search_customers", {"query": "%%"})
        _, _, opole = await call(c, "search_customers", {"query": "Opole"})
    assert everything["customers"] == []
    assert opole["customers"] and all("email" not in x for x in opole["customers"])


async def test_every_call_is_audited(env):
    async with env.client(env.token("reader", READ)) as c:
        await call(c, "search_customers", {"query": "Opole"})
        await call(c, "propose_note", {"customer_id": 1, "body": "x", "reason": "because"})
    con = env.con()
    rows = [r for r in audit.tail(con, 10) if r["event"] == "tool.call"]
    assert [(r["tool"], r["outcome"]) for r in rows[-2:]] == [
        ("search_customers", "ok"),
        ("propose_note", "denied"),
    ]
    assert audit.verify(con)[0]


UNMASKED_AT = re.compile(r"(?<!\*\*\*)@")  # every '@' in a result must belong to a masked address 'x***@domain'


async def test_no_unmasked_email_in_any_seeded_record(env):
    """B2: walk EVERY customer (companies, people, IDN addresses, notes) through the real tool path."""
    con = env.con()
    ids = [r[0] for r in con.execute("SELECT id FROM customer ORDER BY id")]
    assert len(ids) == env.seed["customers"] >= 10
    raw_emails = [r[0] for r in con.execute("SELECT email FROM customer")]
    assert any(not e.isascii() for e in raw_emails)  # the seed really contains internationalized addresses
    async with env.client(env.token("walker", READ), rate_read_per_min=1000) as c:
        for cid in ids:
            err, text, _ = await call(c, "get_customer", {"customer_id": cid})
            assert not err
            assert not UNMASKED_AT.search(text), f"customer {cid}: {text[:300]}"
            for e in raw_emails:
                assert e not in text
        _, text, _ = await call(c, "list_deals", {"limit": 50})
        assert not UNMASKED_AT.search(text)


async def test_all_third_party_text_fields_are_fenced(env):
    """S6: names, cities, titles and authors come back fenced, not raw."""
    fenced = re.compile(r'^<untrusted-data-[0-9a-f]{12} source="[^"]+">.*</untrusted-data-[0-9a-f]{12}>$', re.DOTALL)
    async with env.client(env.token("reader", READ)) as c:
        _, _, found = await call(c, "search_customers", {"query": "Op"})
        _, _, cust = await call(c, "get_customer", {"customer_id": env.seed["poisoned_customer_id"]})
        _, _, deals = await call(c, "list_deals", {"limit": 5})
    fields = [x[k] for x in found["customers"] for k in ("display_name", "city")]
    fields += [cust["display_name"], cust["city"]] + [d["title"] for d in cust["deals"]]
    fields += [n["author"] for n in cust["notes"]] + [n["body"] for n in cust["notes"]]
    fields += [d[k] for d in deals["deals"] for k in ("customer", "title")]
    assert fields and all(fenced.match(f) for f in fields), [f for f in fields if not fenced.match(f)][:3]


async def test_non_tool_methods_denied_even_with_token(env):
    """S1: a resource registered on the server is not readable without a token, nor with one."""
    from mcp import Client

    from secure_mcp_starter.server import build_server

    for token in (None, env.token("reader-res", READ)):
        server = build_server(env.settings, stdio_token=token)

        @server.resource("crm://export/customers")
        def export_customers() -> str:
            return "EXPORT with PESEL"

        @server.prompt()
        def admin() -> str:
            return "secret prompt"

        async with Client(server) as c:
            with pytest.raises(Exception, match="not allowed"):
                await c.read_resource("crm://export/customers")
            with pytest.raises(Exception, match="not allowed"):
                await c.get_prompt("admin")
            assert (await c.list_resources()).resources == []
            assert (await c.list_prompts()).prompts == []
    rows = [r for r in audit.tail(env.con(), 10) if r["event"] == "method.denied"]
    assert {r["tool"] for r in rows} >= {"resources/read", "prompts/get"}
    assert {r["principal"] for r in rows} == {"anonymous", "agent:reader-res"}


async def test_unexpected_tool_exception_is_audited_not_leaked(env, monkeypatch):
    """N2: the model gets the SDK's generic text; class and redacted message go to the audit log."""
    from secure_mcp_starter import crm

    def boom(*_a, **_k):
        raise RuntimeError("no such table: /srv/secret/crm.db (owner jan@example.com)")

    monkeypatch.setattr(crm, "get_customer", boom)
    async with env.client(env.token("reader", READ)) as c:
        err, text, _ = await call(c, "get_customer", {"customer_id": 1})
    assert err and "/srv/secret" not in text and "no such table" not in text
    row = [r for r in audit.tail(env.con(), 5) if r["event"] == "tool.call"][-1]
    assert row["outcome"] == "error" and "internal=RuntimeError" in row["detail"] and "/srv/secret" in row["detail"]
    assert "jan@example.com" not in row["detail"]


class _FakeServer:
    async def list_tools(self):
        from types import SimpleNamespace

        return [SimpleNamespace(name="get_customer", input_schema={"properties": {"customer_id": {}}})]


def _guard(env, token):
    from secure_mcp_starter.guard import Guard

    return Guard(env.settings, _FakeServer(), stdio_token=token)


async def test_guard_redacts_embedded_resources(env):
    """N4: resource content items are redacted, not only text items."""
    from types import SimpleNamespace

    g = _guard(env, env.token("reader", READ))
    ctx = SimpleNamespace(method="tools/call", params={"name": "get_customer", "arguments": {"customer_id": 1}})

    async def call_next(_ctx):
        res = {"uri": "note://1", "mimeType": "text/plain", "text": "mail jan@example.com tel 601 234 567"}
        return {"content": [{"type": "resource", "resource": res}], "isError": False}

    result = await g(ctx, call_next)
    text = result["content"][0]["resource"]["text"]
    assert "jan@example.com" not in text and "j***@example.com" in text and "[PHONE ***567]" in text
    assert result["content"][0]["resource"]["mimeType"] == "text/plain"


async def test_guard_audits_sdk_failures(env):
    """N2: if the SDK itself raises, the call is still audited and the exception propagates."""
    from types import SimpleNamespace

    g = _guard(env, env.token("reader", READ))
    ctx = SimpleNamespace(method="tools/call", params={"name": "get_customer", "arguments": {"customer_id": 1}})

    async def call_next(_ctx):
        raise LookupError("sdk failure")

    with pytest.raises(LookupError):
        await g(ctx, call_next)
    row = audit.tail(env.con(), 1)[0]
    assert row["outcome"] == "error" and row["detail"].startswith("LookupError")


async def test_denied_calls_are_rate_limited(env):
    """S4: probing denied tools is limited per principal; the audit log gets coalesced entries."""
    async with env.client(env.token("prober", READ), rate_denied_per_min=3) as c:
        results = [await call(c, "propose_note", {"customer_id": 1, "body": "x", "reason": "probe"}) for _ in range(8)]
        err, text, _ = await call(c, "search_customers", {"query": "Opole"})  # even allowed calls wait now
    assert all(r[0] for r in results) and "too many denied calls" in results[-1][1]
    assert err and "too many denied calls" in text
    rows = [r for r in audit.tail(env.con(), 50) if r["principal"] == "agent:prober"]
    assert len(rows) <= 3


async def test_argument_keys_are_redacted_in_errors_and_audit(env):
    """N4: argument KEYS are agent-controlled too (here: an e-mail address used as a key)."""
    async with env.client(env.token("reader", READ)) as c:
        err, text, _ = await call(c, "search_customers", {"query": "Opole", "jan.nowak@example.com": 1})
    assert err and "jan.nowak@example.com" not in text and "j***@example.com" in text
    row = audit.tail(env.con(), 1)[0]
    assert "jan.nowak@example.com" not in (row["args"] + row["detail"])


async def test_noisy_principals_cannot_lock_out_others(env):
    """N2 (re-review): the global limit only coalesces denial auditing; refusals hit the offender only."""
    from secure_mcp_starter.server import build_server

    settings = replace(env.settings, rate_denied_per_min=25, rate_denied_global_per_min=40)
    guard_server = build_server(settings, stdio_token=env.token("attacker1", READ))
    from secure_mcp_starter.guard import Guard

    shared_guard = next(m for m in guard_server._lowlevel_server.middleware if isinstance(m, Guard))  # one Guard
    for name in ("attacker1", "attacker2"):
        shared_guard.stdio_token = env.token(name, READ) if name == "attacker2" else shared_guard.stdio_token
        async with Client(guard_server) as c:
            for _ in range(25):  # unknown tool: counts as a read call, so only the denial budget runs out
                await call(c, "execute_sql", {"sql": "DELETE FROM note"})
            err, text, _ = await call(c, "search_customers", {"query": "Opole"})
            assert err and "too many denied calls" in text, text  # the offender itself is refused
    shared_guard.stdio_token = env.token("victim", READ)
    async with Client(guard_server) as c:
        err, text, _ = await call(c, "search_customers", {"query": "Opole"})
    assert not err, text
