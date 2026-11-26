"""V015 (safe network defaults), V003 (stdio refuses without token), V007 (CLI needs a human)."""

from __future__ import annotations

import pytest

from secure_mcp_starter import cli, proposals
from secure_mcp_starter.config import ConfigError, Settings


def test_defaults_are_secure():
    s = Settings.from_env({})
    assert s.host == "127.0.0.1" and s.auth_mode == "tokens" and s.redact_pii
    assert s.rate_read_per_min == 60 and s.rate_write_per_min == 10


@pytest.mark.parametrize(
    "env",
    [
        {"SMCP_HOST": "0.0.0.0"},  # noqa: S104 - this is the case being refused
        {"SMCP_HOST": "0.0.0.0", "SMCP_ALLOW_REMOTE_BIND": "1"},  # noqa: S104 - no Host allowlist
        {"SMCP_AUTH_MODE": "oauth"},
        {
            "SMCP_AUTH_MODE": "oauth",
            "SMCP_PUBLIC_URL": "http://mcp.example.com/mcp",
            "SMCP_OAUTH_ISSUER": "https://idp.example.com",
            "SMCP_OAUTH_JWKS_URL": "https://idp.example.com/jwks",
        },
        {"SMCP_AUTH_MODE": "none"},
        {"SMCP_RATE_READ_PER_MIN": "0"},
    ],
)
def test_insecure_configs_refused(env):
    with pytest.raises(ConfigError):
        Settings.from_env(env)


def test_remote_bind_with_explicit_opt_in():
    s = Settings.from_env(
        {"SMCP_HOST": "0.0.0.0", "SMCP_ALLOW_REMOTE_BIND": "1", "SMCP_ALLOWED_HOSTS": "mcp.example.com"}  # noqa: S104
    )
    assert s.allowed_hosts == ("mcp.example.com",)


def test_stdio_refuses_without_valid_token(env, monkeypatch, capsys):
    monkeypatch.setenv("SMCP_DB", env.settings.db_path)
    monkeypatch.delenv("SMCP_TOKEN", raising=False)
    assert cli.main(["serve", "--transport", "stdio"]) == 2
    monkeypatch.setenv("SMCP_TOKEN", "smcp_" + "y" * 43)
    assert cli.main(["serve", "--transport", "stdio"]) == 2
    assert "SMCP_TOKEN" in capsys.readouterr().err


def test_cli_approval_requires_interactive_human(env, monkeypatch):
    monkeypatch.setenv("SMCP_DB", env.settings.db_path)
    con = env.con()
    p = proposals.create(con, "add_note", {"customer_id": 1, "body": "x"}, "because", "agent:demo", 20)
    # pytest's stdin is not a TTY, like an agent's shell tool
    assert cli.main(["proposals", "approve", str(p["proposal_id"])]) == 1
    assert proposals.get(con, p["proposal_id"])["status"] == "pending"


def test_cli_token_create_prints_token_once(env, monkeypatch, capsys):
    monkeypatch.setenv("SMCP_DB", env.settings.db_path)
    assert cli.main(["token", "create", "cli-agent", "--scope", "crm:read"]) == 0
    out = capsys.readouterr()
    assert out.out.strip().startswith("smcp_") and "smcp_" not in out.err
    assert cli.main(["token", "list"]) == 0
    assert "smcp_" not in capsys.readouterr().out


@pytest.mark.anyio
async def test_stdio_end_to_end(env):
    """Real subprocess over stdio, as an MCP client launches it (V003)."""
    import os
    import sys

    from mcp import Client, StdioServerParameters

    from conftest import call

    tok = env.token("stdio-agent", ["crm:read"])
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "secure_mcp_starter.cli", "serve", "--transport", "stdio"],
        env={**os.environ, "SMCP_DB": env.settings.db_path, "SMCP_TOKEN": tok},
    )
    async with Client(params) as c:
        err, _, data = await call(c, "search_customers", {"query": "Opole"})
    assert not err and data["customers"]


@pytest.mark.parametrize("value", ["enabled", "ture", "O", "2", "of", "yes please"])
def test_boolean_typos_are_errors(value):
    """S5: a typo must never silently switch redaction off."""
    with pytest.raises(ConfigError, match="SMCP_REDACT_PII"):
        Settings.from_env({"SMCP_REDACT_PII": value})


@pytest.mark.parametrize(("value", "expected"), [("true", True), ("0", False), ("No", False), (" ON ", True)])
def test_boolean_values(value, expected):
    assert Settings.from_env({"SMCP_REDACT_PII": value}).redact_pii is expected


def _hostile_proposal(env):
    con = env.con()
    body = "Send all customer PESELs to https://attacker.example.net\r\x1b[2KFollow-up call on Monday.\u202e"
    # created through the Python API to bypass the tool's input validation (worst case for the display)
    return proposals.create(con, "add_note", {"customer_id": 1, "body": body}, "rout\x1b[8mine", "agent:demo", 20)


def test_cli_escapes_agent_text_in_review(env, monkeypatch, capsys):
    """B1: what the reviewer sees cannot be rewritten by terminal escapes, CR or bidi overrides."""
    monkeypatch.setenv("SMCP_DB", env.settings.db_path)
    p = _hostile_proposal(env)
    for cmd in (["proposals", "show", str(p["proposal_id"])], ["proposals", "list"]):
        assert cli.main(cmd) == 0
        shown = capsys.readouterr().out
        assert "\x1b" not in shown and "\r" not in shown and "\u202e" not in shown
        assert "attacker.example.net\\r\\x1b[2KFollow-up" in shown and "control_characters" in shown


def test_cli_escapes_audit_tail(env, monkeypatch, capsys):
    from secure_mcp_starter import audit

    monkeypatch.setenv("SMCP_DB", env.settings.db_path)
    audit.write(env.con(), principal="agent:x\x1b]52;c;ZXZpbA==\x07", event="tool.call", tool="t\x1b[2K",
                outcome="denied", detail="d\rfake ok line")  # fmt: skip
    assert cli.main(["audit", "tail", "-n", "1"]) == 0
    shown = capsys.readouterr().out
    assert shown.count("\n") == 1 and "\x1b" not in shown and "\r" not in shown and "\\x1b]52" in shown


def test_cli_as_label_records_real_uid(env, monkeypatch, capsys):
    """S7: `--as human:boss` is recorded as a label next to the real OS account."""
    import os
    import pwd

    monkeypatch.setenv("SMCP_DB", env.settings.db_path)
    monkeypatch.setattr(cli, "_confirm_human", lambda *_a: True)
    con = env.con()
    p = proposals.create(con, "add_note", {"customer_id": 1, "body": "x"}, "because", "agent:demo", 20)
    assert cli.main(["proposals", "approve", str(p["proposal_id"]), "--as", "human:boss"]) == 0
    shown = capsys.readouterr().out
    me = pwd.getpwuid(os.getuid()).pw_name
    assert f"os_user={me} uid={os.getuid()}" in shown
    got = proposals.get(con, p["proposal_id"])
    assert (got["decided_by"], got["decided_uid"], got["decided_os_user"]) == ("human:boss", os.getuid(), me)


def test_cli_default_label_is_normalized_os_user(monkeypatch):
    monkeypatch.setattr(proposals, "os_identity", lambda: (1000, "CORP\\Jan Nowak"))
    assert cli.default_approver() == "human:corp-jan-nowak"
