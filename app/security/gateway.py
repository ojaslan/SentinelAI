"""SentinelAI Security Gateway: every proposed action passes through here."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import ValidationError

from app.database import repo
from app.models.schemas import ActionProposal, Decision
from app.services import policy_service
from app.services.execution import execute_action
from app.services.workflow_backend import WorkflowBackend
from app.workflows.types import ApprovalWorkflowInput


async def process_proposal(task_id: str, raw: Any, user: dict[str, Any], backend: WorkflowBackend) -> dict[str, Any]:
    actor = user["username"]
    error = None
    try:
        ActionProposal.model_validate(raw)
        valid = True
    except ValidationError as exc:
        valid, error = False, exc.errors()[0]["msg"]
    except Exception:  # noqa: BLE001
        valid, error = False, "malformed proposal"

    action_id = repo.add_action(task_id, raw, valid, error)
    decision = policy_service.evaluate(raw)
    repo.add_decision(action_id, decision.model_dump(mode="json"))
    d = decision.decision
    action = repo.get_action(action_id) or {}
    common = dict(action_id=action_id, task_id=task_id, tool_name=action.get("tool_name"),
                  risk_level=decision.risk_level.value, decision=d.value)
    repo.add_audit("agent.proposal", "strands-agent", "agent", **common,
                   details={"parameters": action.get("parameters"), "environment": action.get("environment")})
    repo.add_audit("policy.decision", "policy-engine", "system", **common,
                   details={"rule": decision.rule_id, "reasons": decision.reasons, "score": decision.risk_score,
                            "policy_version": decision.policy_version})

    out: dict[str, Any] = {"action_id": action_id, "decision": d.value, "risk_level": decision.risk_level.value,
                           "risk_score": decision.risk_score, "reasons": decision.reasons, "rule_id": decision.rule_id,
                           "tool_name": action.get("tool_name"), "approval_id": None, "workflow_id": None,
                           "execution_status": None, "status": ""}

    if d is Decision.DENY:
        repo.add_audit("security.alert", "policy-engine", "system", **common,
                       details={"alert": "Action denied", "reasons": decision.reasons})
        out["status"] = "denied"
    elif d is Decision.ALLOW:
        res = execute_action(action_id, None, actor="gateway")
        out.update(execution_status=res["status"], status="executed" if res["status"] == "SUCCEEDED" else "blocked")
    else:
        config, _ = policy_service.active()
        timeout = int(config.get("approval_timeout_seconds", 3600))
        expires = (datetime.now(timezone.utc) + timedelta(seconds=timeout)).isoformat(timespec="seconds")
        approval_id = repo.create_approval(action_id, user["id"], decision.reasons[0], expires)
        out["approval_id"] = approval_id
        repo.add_audit("approval.requested", actor, "user", **common, approval_status="pending",
                       details={"approval_id": approval_id})
        try:
            wid = await backend.start_approval(ApprovalWorkflowInput(approval_id, action_id, action["tool_name"], timeout))
            repo.set_approval_workflow(approval_id, wid)
            repo.create_workflow_record(wid, "ApprovalWorkflow", approval_id, action_id, "STARTED")
            repo.add_audit("workflow.started", "gateway", "system", **common, workflow_id=wid, approval_status="pending")
            out.update(workflow_id=wid, status="awaiting_approval")
        except Exception as exc:  # noqa: BLE001 - Temporal down: fail closed, never execute
            repo.expire_approval(approval_id)
            repo.add_audit("workflow.start_failed", "gateway", "system", **common, approval_status="expired",
                           details={"error": type(exc).__name__, "fail_closed": True})
            out.update(status="workflow_unavailable", execution_status="NOT_EXECUTED",
                       reasons=[*decision.reasons, "Temporal unavailable: action NOT executed (fail-closed)"])
    return out
