"""V002 (tokens) and V009 (audit log)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from secure_mcp_starter import audit, tokens


def test_token_only_hash_stored(env):
    tok = env.token("agent-a", ["crm:read"])
    assert tok.startswith("smcp_") and len(tok) == 48
    db = Path(env.settings.db_path)
    stored = b"".join(p.read_bytes() for p in db.parent.glob(db.name + "*"))  # main file + WAL
    assert tok.encode() not in stored
    con = env.con()
    info = tokens.verify(con, tok)
    assert info and info.principal == "agent:agent-a" and info.scopes == {"crm:read"}
    assert tokens.verify(con, tok[:-1] + ("A" if tok[-1] != "A" else "B")) is None
    assert tokens.verify(con, "Bearer " + tok) is None


def test_revoke_and_name_never_reused(env):
    tok = env.token("agent-b", ["crm:read"])
    con = env.con()
    assert tokens.revoke(con, "agent-b")
    assert tokens.verify(con, tok) is None
    assert not tokens.revoke(con, "agent-b")
    with pytest.raises(tokens.TokenError):
        tokens.create_token(con, "agent-b", ["crm:read"])


def test_expired_token_rejected(env):
    con = env.con()
    tok = "smcp_" + "x" * 43
    con.execute(
        "INSERT INTO api_token(name, token_hash, scopes, expires_at)"
        " VALUES ('old', ?, 'crm:read', '2020-01-01T00:00:00Z')",
        (tokens._hash(tok),),
    )
    assert tokens.verify(con, tok) is None


def test_bad_scopes_and_names(env):
    con = env.con()
    for name, scopes in (("Bad Name", ["crm:read"]), ("ok", ["crm:admin"]), ("ok2", [])):
        with pytest.raises(tokens.TokenError):
            tokens.create_token(con, name, scopes)


def test_token_registry_append_only(env):
    env.token("agent-c", ["crm:read"])
    con = env.con()
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("UPDATE api_token SET scopes='crm:read crm:propose' WHERE name='agent-c'")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("DELETE FROM token_event")


def test_audit_chain_detects_tampering(env):
    con = env.con()
    for i in range(3):
        audit.write(con, principal="agent:x", event="tool.call", outcome="ok", tool="t", args={"i": i})
    ok, n, _ = audit.verify(con)
    assert ok and n >= 3
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("UPDATE audit_log SET outcome='denied'")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("DELETE FROM audit_log")
    # an attacker with file access drops the trigger and edits a row: the chain still catches it
    con.execute("DROP TRIGGER audit_log_no_update")
    con.execute("UPDATE audit_log SET outcome='denied' WHERE id=2")
    ok, _, msg = audit.verify(con)
    assert not ok and "modified" in msg


def test_audit_chain_detects_deletion(env):
    con = env.con()
    for i in range(3):
        audit.write(con, principal="agent:x", event="tool.call", outcome="ok", args={"i": i})
    con.execute("DROP TRIGGER audit_log_no_delete")
    con.execute("DELETE FROM audit_log WHERE id=2")
    ok, _, msg = audit.verify(con)
    assert not ok and "prev_hash" in msg


def test_audit_args_are_sanitized(env):
    from datetime import date

    from secure_mcp_starter.redact import make_pesel

    pesel = make_pesel(date(1991, 3, 3), 5, female=True)
    con = env.con()
    audit.write(
        con,
        principal="agent:x",
        event="tool.call",
        outcome="ok",
        args={"body": f"PESEL {pesel} mail a@example.com " + "x" * 1000, "api_token": "smcp_secret"},
    )
    row = audit.tail(con, 1)[0]
    assert pesel not in row["args"] and "a@example.com" not in row["args"]
    assert "smcp_secret" not in row["args"] and "[REDACTED]" in row["args"]
    assert len(row["args"]) < 500


# ---- S2: keyed chain and head anchoring ----
KEY = "k" * 40


def _entries(con, n=3):
    for i in range(n):
        audit.write(con, principal="agent:x", event="tool.call", outcome="ok", args={"i": i})


def _drop_triggers(con):
    con.execute("DROP TRIGGER audit_log_no_update")
    con.execute("DROP TRIGGER audit_log_no_delete")


def test_unkeyed_rewrite_and_truncation_need_an_anchor(env):
    con = env.con()
    _entries(con)
    anchor = "{}:{}".format(*audit.head(con))
    _drop_triggers(con)
    last_id = audit.head(con)[0]
    con.execute("DELETE FROM audit_log WHERE id=?", (last_id,))  # truncate the newest entry
    ok, _, msg = audit.verify(con)
    assert ok and "unanchored" in msg  # an unanchored, unkeyed chain cannot see truncation
    ok, _, msg = audit.verify(con, expect_head=anchor)
    assert not ok and "anchored head not found" in msg


def test_unkeyed_full_rewrite_detected_by_anchor(env):
    con = env.con()
    _entries(con)
    anchor = audit.head(con)[1]
    _drop_triggers(con)
    # attacker edits an entry and recomputes the whole chain
    con.execute("UPDATE audit_log SET outcome='denied' WHERE id=2")
    prev = audit.GENESIS
    for row in con.execute("SELECT * FROM audit_log ORDER BY id").fetchall():
        fields = {**{k: row[k] for k in audit.FIELDS}, "alg": row["alg"]}
        h = audit._digest(prev, fields, None)
        con.execute("UPDATE audit_log SET prev_hash=?, entry_hash=? WHERE id=?", (prev, h, row["id"]))
        prev = h
    assert audit.verify(con)[0]  # without anchor or key the rewrite is invisible (documented)
    assert not audit.verify(con, expect_head=anchor)[0]


def test_writes_with_mismatched_key_are_refused(env, monkeypatch):
    """N1 (re-review): server keyed, CLI without key (and vice versa) -> refused, chain stays verifiable."""
    monkeypatch.setenv("SMCP_AUDIT_KEY", KEY)
    con = env.con()
    _entries(con, 2)  # "server" with the key
    monkeypatch.delenv("SMCP_AUDIT_KEY")
    with pytest.raises(audit.AuditKeyMismatch, match="set SMCP_AUDIT_KEY"):
        audit.write(con, principal="human:x", event="proposal.approved", outcome="ok")
    with pytest.raises(audit.AuditKeyMismatch):
        tokens.create_token(con, "cli-made", ["crm:read"])
    assert con.execute("SELECT COUNT(*) FROM api_token WHERE name='cli-made'").fetchone()[0] == 0  # atomic
    assert audit.verify(con, key=KEY.encode())[0]


def test_key_added_later_is_refused(env, monkeypatch):
    con = env.con()
    _entries(con, 1)  # unkeyed chain
    monkeypatch.setenv("SMCP_AUDIT_KEY", KEY)
    with pytest.raises(audit.AuditKeyMismatch, match="not keyed"):
        audit.write(con, principal="agent:x", event="tool.call", outcome="ok")
    monkeypatch.delenv("SMCP_AUDIT_KEY")
    assert audit.verify(con)[0]


def test_cli_without_key_refuses_on_keyed_log(env, monkeypatch, capsys):
    from secure_mcp_starter import cli, proposals

    monkeypatch.setenv("SMCP_DB", env.settings.db_path)
    monkeypatch.setenv("SMCP_AUDIT_KEY", KEY)
    con = env.con()
    p = proposals.create(con, "add_note", {"customer_id": 1, "body": "x"}, "because", "agent:demo", 20)
    _entries(con, 1)
    monkeypatch.delenv("SMCP_AUDIT_KEY")
    monkeypatch.setattr(cli, "_confirm_human", lambda *_a: True)
    assert cli.main(["proposals", "approve", str(p["proposal_id"])]) == 2
    assert "SMCP_AUDIT_KEY" in capsys.readouterr().err
    assert proposals.get(con, p["proposal_id"])["status"] == "pending"
    assert cli.main(["token", "create", "late", "--scope", "crm:read"]) == 2
    assert audit.verify(con, key=KEY.encode())[0]


def test_keyed_chain_from_the_start(tmp_path, monkeypatch):
    from secure_mcp_starter.db import connect, init_db

    monkeypatch.setenv("SMCP_AUDIT_KEY", KEY)
    db = str(tmp_path / "keyed.db")
    init_db(db)
    con = connect(db)
    _entries(con)
    assert audit.verify(con, key=KEY.encode())[0]
    assert not audit.verify(con)[0]  # keyed entries cannot be verified (or forged) without the key
    con.execute("DROP TRIGGER audit_log_no_update")
    con.execute("UPDATE audit_log SET outcome='denied' WHERE id=2")
    prev = con.execute("SELECT prev_hash FROM audit_log WHERE id=2").fetchone()[0]
    row = con.execute("SELECT * FROM audit_log WHERE id=2").fetchone()
    forged = audit._digest(prev, {**{k: row[k] for k in audit.FIELDS}, "alg": "sha256"}, None)
    con.execute("UPDATE audit_log SET entry_hash=?, alg='sha256' WHERE id=2", (forged,))
    ok, _, msg = audit.verify(con, key=KEY.encode())
    assert not ok and "not keyed" in msg  # downgrade to plain SHA-256 is refused


def test_short_audit_key_rejected(monkeypatch):
    from secure_mcp_starter.config import ConfigError, Settings

    with pytest.raises(ConfigError):
        Settings.from_env({"SMCP_AUDIT_KEY": "short"})


def test_cli_head_and_verify(env, monkeypatch, capsys):
    from secure_mcp_starter import cli

    monkeypatch.setenv("SMCP_DB", env.settings.db_path)
    con = env.con()
    _entries(con)
    assert cli.main(["audit", "head"]) == 0
    head = capsys.readouterr().out.strip()
    assert audit.HEAD_RX.fullmatch(head)
    assert cli.main(["audit", "verify", "--expect-head", head]) == 0
    assert cli.main(["audit", "verify", "--expect-head", "1:" + "0" * 64]) == 1
