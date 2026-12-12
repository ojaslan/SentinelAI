from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.config import get_settings
from app.database import repo
from app.database.db import get_conn
from app.models.schemas import LoginRequest, TokenResponse
from app.security.auth import authenticate, create_token, current_user, require_role
from app.services.workflow_backend import WorkflowBackend, get_backend

router = APIRouter(tags=["system"])


def _db_ok() -> bool:
    try:
        with get_conn() as c:
            c.execute("SELECT 1")
        return True
    except Exception:  # noqa: BLE001
        return False


@router.get("/health")
def health() -> dict[str, Any]:
    ok = _db_ok()
    return {"status": "ok" if ok else "degraded", "database": "ok" if ok else "error"}


@router.post("/api/auth/login", response_model=TokenResponse)
def login(req: LoginRequest) -> TokenResponse:
    user = authenticate(req.username, req.password)
    if not user:
        repo.add_audit("auth.login_failed", req.username[:64], "user")
        raise HTTPException(401, "Invalid username or password")
    repo.add_audit("auth.login", user["username"], "user")
    return TokenResponse(access_token=create_token(user), username=user["username"], role=user["role"],
                         expires_in_minutes=get_settings().token_ttl_minutes)


@router.get("/api/auth/me")
def me(user: dict = Depends(current_user)) -> dict[str, Any]:
    return {"id": user["id"], "username": user["username"], "role": user["role"]}


@router.get("/api/settings/status")
async def status(user: dict = Depends(require_role("viewer")),
                 backend: WorkflowBackend = Depends(get_backend)) -> dict[str, Any]:
    s = get_settings()
    t_ok, t_msg = await backend.health()
    return {
        "api": "ok",
        "database": {"ok": _db_ok(), "path": s.db_path.name},
        "agent_mode": s.agent_mode,
        "groq": {"api_key_configured": s.groq_configured, "model": s.groq_model,
                 "connectivity": "not verified (use 'Verify Groq')"},
        "temporal": {"ok": t_ok, "detail": t_msg, "namespace": s.temporal_namespace, "task_queue": s.temporal_task_queue},
    }


@router.post("/api/settings/verify-groq")
def verify_groq(user: dict = Depends(require_role("admin"))) -> dict[str, Any]:
    """Real connectivity check against Groq. Never returns the key."""
    s = get_settings()
    if not s.groq_configured:
        return {"ok": False, "detail": "GROQ_API_KEY is not configured"}
    try:
        from groq import Groq
        models = Groq(api_key=s.groq_api_key, timeout=10).models.list()
        return {"ok": True, "detail": f"Groq reachable; {len(models.data)} models listed"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"Groq check failed ({type(exc).__name__})"}
