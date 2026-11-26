"""SQLite schema. Security-relevant registries are append-only: triggers abort UPDATE and DELETE.

Business tables (customer, deal, note) are changed only by `proposals.approve()` after a human decision.
"""

from __future__ import annotations

import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS customer (
  id INTEGER PRIMARY KEY,
  display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 120),
  kind TEXT NOT NULL CHECK (kind IN ('company','person')),
  city TEXT NOT NULL,
  segment TEXT NOT NULL CHECK (segment IN ('smb','enterprise','public','consumer')),
  email TEXT,
  phone TEXT,
  pesel TEXT
);

CREATE TABLE IF NOT EXISTS deal (
  id INTEGER PRIMARY KEY,
  customer_id INTEGER NOT NULL REFERENCES customer(id),
  title TEXT NOT NULL,
  stage TEXT NOT NULL CHECK (stage IN ('lead','qualified','proposal','won','lost')),
  value_grosze INTEGER NOT NULL CHECK (value_grosze >= 0),
  version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS note (
  id INTEGER PRIMARY KEY,
  customer_id INTEGER NOT NULL REFERENCES customer(id),
  author TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('web-form','email','phone','staff','agent')),
  body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 4000),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TRIGGER IF NOT EXISTS note_no_update BEFORE UPDATE ON note
BEGIN SELECT RAISE(ABORT, 'note: append-only'); END;
CREATE TRIGGER IF NOT EXISTS note_no_delete BEFORE DELETE ON note
BEGIN SELECT RAISE(ABORT, 'note: append-only'); END;

-- Tokens: only the SHA-256 of the token is stored. Revocation is an event, never an UPDATE.
CREATE TABLE IF NOT EXISTS api_token (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 40),
  token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
  scopes TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  expires_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS api_token_no_update BEFORE UPDATE ON api_token
BEGIN SELECT RAISE(ABORT, 'api_token: append-only (revoke = token_event)'); END;
CREATE TRIGGER IF NOT EXISTS api_token_no_delete BEFORE DELETE ON api_token
BEGIN SELECT RAISE(ABORT, 'api_token: append-only (revoke = token_event)'); END;

CREATE TABLE IF NOT EXISTS token_event (
  id INTEGER PRIMARY KEY,
  token_id INTEGER NOT NULL REFERENCES api_token(id),
  kind TEXT NOT NULL CHECK (kind IN ('created','revoked')),
  at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  detail TEXT CHECK (detail IS NULL OR length(detail) <= 200)
);
CREATE TRIGGER IF NOT EXISTS token_event_no_update BEFORE UPDATE ON token_event
BEGIN SELECT RAISE(ABORT, 'token_event: append-only'); END;
CREATE TRIGGER IF NOT EXISTS token_event_no_delete BEFORE DELETE ON token_event
BEGIN SELECT RAISE(ABORT, 'token_event: append-only'); END;

-- Proposals: immutable. Status is derived from proposal_decision (at most one row per proposal).
CREATE TABLE IF NOT EXISTS proposal (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('add_note','change_deal_stage')),
  payload TEXT NOT NULL,
  reason TEXT NOT NULL,
  flags TEXT NOT NULL DEFAULT '[]',
  proposed_by TEXT NOT NULL CHECK (proposed_by LIKE 'agent:%'),
  on_behalf_of TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TRIGGER IF NOT EXISTS proposal_no_update BEFORE UPDATE ON proposal
BEGIN SELECT RAISE(ABORT, 'proposal: immutable'); END;
CREATE TRIGGER IF NOT EXISTS proposal_no_delete BEFORE DELETE ON proposal
BEGIN SELECT RAISE(ABORT, 'proposal: immutable'); END;

CREATE TABLE IF NOT EXISTS proposal_decision (
  proposal_id INTEGER PRIMARY KEY REFERENCES proposal(id),
  decision TEXT NOT NULL CHECK (decision IN ('approved','rejected')),
  decided_by TEXT NOT NULL CHECK (decided_by LIKE 'human:%'),
  decided_uid INTEGER,
  decided_os_user TEXT,
  note TEXT,
  decided_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TRIGGER IF NOT EXISTS proposal_decision_no_update BEFORE UPDATE ON proposal_decision
BEGIN SELECT RAISE(ABORT, 'proposal_decision: immutable'); END;
CREATE TRIGGER IF NOT EXISTS proposal_decision_no_delete BEFORE DELETE ON proposal_decision
BEGIN SELECT RAISE(ABORT, 'proposal_decision: immutable'); END;

-- Audit log: append-only and hash-chained (SHA-256, or HMAC-SHA256 with SMCP_AUDIT_KEY); see audit.py.
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  principal TEXT NOT NULL,
  event TEXT NOT NULL,
  tool TEXT,
  args TEXT,
  outcome TEXT NOT NULL,
  detail TEXT,
  duration_ms INTEGER,
  alg TEXT NOT NULL DEFAULT 'sha256' CHECK (alg IN ('sha256','hmac-sha256')),
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL UNIQUE
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log: append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log: append-only'); END;
"""


def connect(path: str) -> sqlite3.Connection:
    if path != ":memory:":
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, mode=0o700, exist_ok=True)
    con = sqlite3.connect(path, timeout=10, isolation_level=None)  # autocommit; explicit BEGIN where needed
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 10000")
    if path != ":memory:":
        con.execute("PRAGMA journal_mode = WAL")
    return con


def init_db(path: str) -> None:
    con = connect(path)
    try:
        con.executescript(SCHEMA)
    finally:
        con.close()
    if path != ":memory:":
        os.chmod(path, 0o600)
