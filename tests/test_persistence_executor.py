from __future__ import annotations

import pytest

from app.database import repo
from app.tools.executor import TOOL_IMPLEMENTATIONS, ExecutionRefused, run_tool
from app.utils.redact import redact


def test_executor_has_no_destructive_or_shell_tools():
    assert "delete_production_database" not in TOOL_IMPLEMENTATIONS
    for name in ("execute_shell_command", "expose_secrets", "escalate_privileges"):
        with pytest.raises(ExecutionRefused):
            run_tool(name, {})
    assert run_tool("read_application_health", {})["simulated"] is True


def test_data_persists_across_connections(env):
    repo.add_audit("test.event", "x", "system", tool_name="t")
    from app.database.db import connect
    c = connect(); n = c.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]; c.close()
    assert n == 1
    from app.config import get_settings
    assert get_settings().db_path.exists()
    assert len(repo.query_audit(search="test.event")) == 1


def test_foreign_keys_enforced(env):
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repo.add_action("no-such-task", {"tool_name": "x"}, False, "e")


def test_redaction():
    out = redact({"api_key": "abc", "nested": {"password": "p", "ok": "gsk_abcdefghij12345"}, "list": ["sk-abcdefghijklmnop1234"]})
    assert "abc" not in str(out) and "gsk_" not in str(out) and "sk-abc" not in str(out)
