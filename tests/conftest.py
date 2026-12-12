from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Optional

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

PASSWORD = "test-password-123"


class FakeBackend:
    """Stand-in for Temporal in API tests; records calls. Real Temporal is covered in test_temporal_*."""

    def __init__(self) -> None:
        self.started: list[Any] = []
        self.signals: list[tuple[str, str, str]] = []
        self.fail_start = False
        self.fail_signal = False

    async def start_approval(self, inp: Any) -> str:
        if self.fail_start:
            raise ConnectionError("temporal down")
        self.started.append(inp)
        return f"approval-{inp.approval_id}-test"

    async def signal_decision(self, workflow_id: str, decision: str, approver: str, note: str) -> None:
        if self.fail_signal:
            raise ConnectionError("temporal down")
        self.signals.append((workflow_id, decision, approver))

    async def describe(self, workflow_id: str) -> Optional[dict]:
        return {"temporal_status": "RUNNING"}

    async def health(self) -> tuple[bool, str]:
        return True, "fake"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SENTINEL_SECRET_KEY", "test-secret-key-test-secret-key-0123")
    monkeypatch.setenv("SENTINEL_AGENT_MODE", "demo")
    monkeypatch.setenv("GROQ_API_KEY", "")
    from app.database import repo
    from app.database.db import init_db
    from app.security.auth import hash_password
    from app.services.policy_service import ensure_default_policy
    init_db()
    ensure_default_policy()
    for name, role in [("viewer", "viewer"), ("alice", "operator"), ("bob", "approver"), ("admin", "admin"),
                       ("carol", "approver")]:
        repo.create_user(name, hash_password(PASSWORD), role)
    return tmp_path


@pytest.fixture()
def backend() -> FakeBackend:
    return FakeBackend()


@pytest.fixture()
def client(env, backend):
    from app.main import app
    from app.services.workflow_backend import get_backend
    app.dependency_overrides[get_backend] = lambda: backend
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def login(client: TestClient, user: str) -> dict[str, str]:
    r = client.post("/api/auth/login", json={"username": user, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}
