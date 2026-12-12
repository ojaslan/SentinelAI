"""Loads the active policy version and evaluates proposals against it."""
from __future__ import annotations

from typing import Any

from app.database import repo
from app.models.schemas import PolicyConfigUpdate, PolicyDecision
from app.policies import engine


def ensure_default_policy(created_by: str = "system") -> None:
    if repo.active_policy() is None:
        from app.config import get_settings
        cfg = dict(engine.DEFAULT_CONFIG)
        cfg["approval_timeout_seconds"] = get_settings().default_approval_timeout_seconds
        repo.add_policy_version(cfg, created_by, "Initial default policy")


def active() -> tuple[dict[str, Any], int]:
    ensure_default_policy()
    p = repo.active_policy()
    assert p is not None
    return p["config"], int(p["version"])


def evaluate(raw: Any) -> PolicyDecision:
    config, version = active()
    return engine.evaluate_proposal(raw, config, version)


def update_config(update: PolicyConfigUpdate, admin: str) -> int:
    """Safe changes only: disabling known tools (tightening) and the approval timeout."""
    unknown = [t for t in update.disabled_tools if t not in engine.TOOL_CATALOG]
    if unknown:
        raise ValueError(f"Unknown tool(s): {', '.join(unknown)}")
    cfg = {"disabled_tools": sorted(set(update.disabled_tools)),
           "approval_timeout_seconds": update.approval_timeout_seconds}
    ver = repo.add_policy_version(cfg, admin, update.note or "Configuration update")
    repo.add_audit("policy.updated", admin, "user", details={"version": ver, "config": cfg})
    return ver
