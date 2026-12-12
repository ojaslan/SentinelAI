"""SQLite persistence: schema, connection helper and initialisation."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

from app.config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer','operator','approver','admin')),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_sessions (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_tasks (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES agent_sessions(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  prompt TEXT NOT NULL,
  agent_mode TEXT NOT NULL,
  status TEXT NOT NULL,
  error TEXT,
  summary TEXT,
  created_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE TABLE IF NOT EXISTS proposed_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES agent_tasks(id),
  tool_name TEXT NOT NULL,
  parameters TEXT NOT NULL,
  environment TEXT,
  justification TEXT,
  raw_proposal TEXT NOT NULL,
  valid INTEGER NOT NULL,
  validation_error TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_id INTEGER NOT NULL REFERENCES proposed_actions(id),
  decision TEXT NOT NULL CHECK (decision IN ('ALLOW','REQUIRE_APPROVAL','DENY')),
  risk_level TEXT NOT NULL,
  risk_score INTEGER NOT NULL,
  rule_id TEXT NOT NULL,
  reasons TEXT NOT NULL,
  policy_version INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_id INTEGER NOT NULL REFERENCES proposed_actions(id),
  requested_by INTEGER NOT NULL REFERENCES users(id),
  status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
  reason TEXT NOT NULL,
  workflow_id TEXT,
  decided_by INTEGER REFERENCES users(id),
  decided_at TEXT,
  decision_note TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT
);
CREATE TABLE IF NOT EXISTS workflow_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workflow_id TEXT NOT NULL UNIQUE,
  workflow_type TEXT NOT NULL,
  approval_id INTEGER REFERENCES approval_requests(id),
  action_id INTEGER REFERENCES proposed_actions(id),
  status TEXT NOT NULL,
  approval_status TEXT,
  execution_status TEXT,
  failure_info TEXT,
  started_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT
);
CREATE TABLE IF NOT EXISTS execution_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_id INTEGER NOT NULL REFERENCES proposed_actions(id),
  tool_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('SUCCEEDED','FAILED','BLOCKED')),
  result TEXT NOT NULL,
  simulated INTEGER NOT NULL DEFAULT 1,
  workflow_id TEXT,
  executed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  event_type TEXT NOT NULL,
  action_id INTEGER,
  task_id TEXT,
  tool_name TEXT,
  risk_level TEXT,
  decision TEXT,
  approval_status TEXT,
  execution_result TEXT,
  workflow_id TEXT,
  details TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS mcp_scan_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  risk_score INTEGER NOT NULL,
  risk_category TEXT NOT NULL,
  findings TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  scanned_by TEXT NOT NULL,
  scanned_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  version INTEGER NOT NULL UNIQUE,
  config TEXT NOT NULL,
  created_by TEXT NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts);
CREATE INDEX IF NOT EXISTS idx_actions_task ON proposed_actions(task_id);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approval_requests(status);
"""


def connect() -> sqlite3.Connection:
    path = get_settings().db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)
