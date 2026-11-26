"""OAuth 2.1 resource-server mode: V004 (JWT validation, RFC 9728, scope/scp), V014 (per-user principal)."""

from __future__ import annotations

import time
from dataclasses import replace

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from conftest import call, free_port, run_http
from secure_mcp_starter import audit, proposals
from secure_mcp_starter.guard import oauth_principal_id
from secure_mcp_starter.httpapp import build_http_app

jwt = pytest.importorskip("jwt")
from secure_mcp_starter.oauth import JWTTokenVerifier, parse_scopes  # noqa: E402

ISS = "https://idp.example.com"
ACCEPT = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}


@pytest.fixture(scope="module")
def keys():
    from cryptography.hazmat.primitives.asymmetric import rsa

    return {kid: rsa.generate_private_key(public_exponent=65537, key_size=2048) for kid in ("k1", "other")}


def _resolver(keys):
    def resolve(token: str):
        kid = jwt.get_unverified_header(token).get("kid")
        if kid != "k1":
            raise LookupError(f"unknown kid {kid!r}")
        return keys["k1"].public_key()

    return resolve


def _jwt(keys, aud, kid="k1", headers=None, **claims):
    now = int(time.time())
    base = {"iss": ISS, "sub": "user-42", "client_id": "crm-assistant", "iat": now, "exp": now + 300,
            "scope": "crm:read", "aud": aud}  # fmt: skip
    base.update(claims)
    payload = {k: v for k, v in base.items() if v is not None}
    return jwt.encode(payload, keys[kid], algorithm="RS256", headers={"kid": kid, **(headers or {})})


@pytest.fixture
def oauth_app(env, keys):
    port = free_port()
    resource = f"http://127.0.0.1:{port}/mcp"
    settings = replace(env.settings, auth_mode="oauth", public_url=resource, oauth_issuer=ISS,
                       oauth_jwks_url=ISS + "/jwks", port=port)  # fmt: skip
    verifier = JWTTokenVerifier(ISS, resource, key_resolver=_resolver(keys), audit_db=settings.db_path)
    with run_http(build_http_app(settings, verifier=verifier), port) as base:
        yield base, resource


def _status(base, token):
    return httpx2.post(base + "/mcp", json=LIST, headers={**ACCEPT, "Authorization": f"Bearer {token}"}).status_code


def test_protected_resource_metadata_lists_all_scopes(oauth_app):
    base, resource = oauth_app
    meta = httpx2.get(base + "/.well-known/oauth-protected-resource/mcp").json()
    assert meta["resource"] == resource and meta["authorization_servers"] == [ISS]
    assert meta["scopes_supported"] == ["crm:propose", "crm:read"]
    r = httpx2.post(base + "/mcp", json=LIST, headers=ACCEPT)
    assert r.status_code == 401
    assert "resource_metadata=" in r.headers["www-authenticate"] and 'scope="crm:read"' in r.headers["www-authenticate"]


def test_rejected_tokens(oauth_app, keys):
    base, resource = oauth_app
    now = int(time.time())
    bad = {
        "wrong audience (token passthrough)": _jwt(keys, "https://other.example.com/mcp"),
        "audience list without us": _jwt(keys, ["https://a.example.com", "https://b.example.com"]),
        "expired": _jwt(keys, resource, exp=now - 3600),
        "not yet valid (nbf)": _jwt(keys, resource, nbf=now + 3600),
        "wrong issuer": _jwt(keys, resource, iss="https://evil.example.com"),
        "no exp": _jwt(keys, resource, exp=None),
        "no sub": _jwt(keys, resource, sub=None),
        "unknown kid": _jwt(keys, resource, kid="other"),
        "alg none": jwt.encode({"iss": ISS, "sub": "u", "aud": resource, "exp": now + 60}, None, algorithm="none"),
    }
    for why, token in bad.items():
        assert _status(base, token) == 401, why
    assert _status(base, _jwt(keys, resource, scope="profile")) == 403
    assert _status(base, _jwt(keys, [resource, "https://other.example.com"])) not in (401, 403)  # aud list with us


def test_symmetric_alg_and_typ():
    v = JWTTokenVerifier(ISS, "https://mcp.example.com/mcp", key_resolver=lambda _t: "secret-key-of-32-bytes-or-more!!")
    hs = jwt.encode({"iss": ISS, "aud": "https://mcp.example.com/mcp", "sub": "u", "exp": int(time.time()) + 60},
                    "secret-key-of-32-bytes-or-more!!", algorithm="HS256")  # fmt: skip
    assert anyio.run(v.verify_token, hs) is None


def test_require_typ(keys):
    aud = "https://mcp.example.com/mcp"
    v = JWTTokenVerifier(ISS, aud, key_resolver=_resolver(keys), require_typ="at+jwt")
    assert anyio.run(v.verify_token, _jwt(keys, aud)) is None  # typ "JWT"
    assert anyio.run(v.verify_token, _jwt(keys, aud, headers={"typ": "at+jwt"})) is not None


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"scope": "crm:read crm:propose"}, ["crm:propose", "crm:read"]),  # Auth0 / Keycloak
        ({"scp": "crm:read crm:propose"}, ["crm:propose", "crm:read"]),  # Entra ID: scp string
        ({"scp": ["crm:read", "crm:propose"]}, ["crm:propose", "crm:read"]),  # Okta: scp list
        ({"scope": "crm:read", "scp": ["crm:propose"]}, ["crm:propose", "crm:read"]),
        ({"scp": ["crm:read crm:propose"]}, []),  # a list element with a space is not a scope
        ({}, []),
    ],
)
def test_parse_scopes(claims, expected):
    assert parse_scopes(claims) == expected


def test_entra_and_okta_style_tokens(keys):
    aud = "https://mcp.example.com/mcp"
    v = JWTTokenVerifier(ISS, aud, key_resolver=_resolver(keys))
    entra = _jwt(keys, aud, client_id=None, scope=None, azp="11111111-2222", scp="crm:read crm:propose", oid="x")
    okta = _jwt(keys, aud, client_id=None, scope=None, cid="0oa-okta-client", scp=["crm:read"])
    t1, t2 = anyio.run(v.verify_token, entra), anyio.run(v.verify_token, okta)
    assert t1.client_id == "11111111-2222" and t1.scopes == ["crm:propose", "crm:read"]
    assert t2.client_id == "0oa-okta-client" and t2.scopes == ["crm:read"]


def test_principal_ids():
    a = oauth_principal_id(ISS, "crm-assistant", "user-a")
    b = oauth_principal_id(ISS, "crm-assistant", "user-b")
    url_client = "https://app.example.com/.well-known/client-metadata/" + "x" * 80
    c1 = oauth_principal_id(ISS, url_client + "1", "u")
    c2 = oauth_principal_id(ISS, url_client + "2", "u")
    assert a != b and c1 != c2  # no collision through truncation of long client ids (CIMD URLs)
    assert a.startswith("agent:crm-assistant~") and len(c1) < 80


@pytest.mark.anyio
async def test_two_users_same_client_are_separate(env, keys, oauth_app):
    base, resource = oauth_app

    def client(sub):
        tok = _jwt(keys, resource, sub=sub, scope="crm:read crm:propose")
        hc = httpx2.AsyncClient(headers={"Authorization": f"Bearer {tok}"})
        return Client(streamable_http_client(base + "/mcp", http_client=hc))

    async with client("alice@example.com") as alice:
        err, _, p = await call(alice, "propose_note", {"customer_id": 2, "body": "A", "reason": "alice note"})
        assert not err
    async with client("bob@example.com") as bob:
        err, text, _ = await call(bob, "get_proposal", {"proposal_id": p["proposal_id"]})
        assert err and "not found" in text
    con = env.con()
    stored = proposals.get(con, p["proposal_id"])
    assert stored["on_behalf_of"] == "alice@example.com"
    assert stored["proposed_by"] == oauth_principal_id(ISS, "crm-assistant", "alice@example.com")
    row = next(r for r in audit.tail(con, 10) if r["event"] == "tool.call" and r["outcome"] == "ok")
    assert "on_behalf_of=alice@example.com" in row["detail"]
