"""The single choke point through which any tool execution must pass.

Even when called from a Temporal activity, execution is re-authorised here against the
database and the *current* policy, so no caller can run something the policy forbids.
"""
from __future__ import annotations

from typing import Any, Optional

from app.database import repo
from app.models.schemas import Decision
from app.services import policy_service
from app.tools.executor import ExecutionRefused, run_tool


def _block(action: dict[str, Any], reason: str, workflow_id: Optional[str], actor: str) -> dict[str, Any]:
    result = {"blocked": True, "reason": reason}
    repo.add_execution(action["id"], action["tool_name"], "BLOCKED", result, workflow_id)
    repo.add_audit("execution.blocked", actor, "system", action_id=action["id"], task_id=action["task_id"],
                   tool_name=action["tool_name"], execution_result="BLOCKED", workflow_id=workflow_id,
                   details=result)
    return {"status": "BLOCKED", "result": result}


def execute_action(action_id: int, workflow_id: Optional[str] = None, actor: str = "executor") -> dict[str, Any]:
    action = repo.get_action(action_id)
    if action is None:
        return {"status": "BLOCKED", "result": {"blocked": True, "reason": "unknown action"}}
    if not action["valid"]:
        return _block(action, "proposal was invalid", workflow_id, actor)

    stored = repo.get_decision_for_action(action_id)
    if stored is None:
        return _block(action, "no policy decision recorded", workflow_id, actor)

    prior = [e for e in repo.executions_for_action(action_id) if e["status"] == "SUCCEEDED"]
    if prior:  # idempotency (e.g. Temporal activity retry)
        return {"status": "SUCCEEDED", "result": prior[-1]["result"], "duplicate": True}

    # Re-evaluate against the CURRENT policy; policy may have tightened since the decision.
    proposal = {"tool_name": action["tool_name"], "parameters": action["parameters"],
                "environment": action["environment"], "justification": action["justification"] or ""}
    current = policy_service.evaluate(proposal)
    if current.decision is Decision.DENY:
        return _block(action, f"current policy denies: {current.reasons[0]}", workflow_id, actor)

    if stored["decision"] == Decision.REQUIRE_APPROVAL.value:
        appr = repo.get_approval_for_action(action_id)
        if (appr is None or appr["status"] != "approved" or appr["decided_by"] is None
                or appr["decided_by"] == appr["requested_by"]):
            status = appr["status"] if appr else "none"
            return _block(action, f"no valid human approval (approval status: {status})", workflow_id, actor)
    elif stored["decision"] != Decision.ALLOW.value:
        return _block(action, f"decision was {stored['decision']}", workflow_id, actor)

    try:
        output = run_tool(action["tool_name"], action["parameters"])
        status_, result = "SUCCEEDED", output
    except ExecutionRefused as exc:
        status_, result = "BLOCKED", {"blocked": True, "reason": str(exc)}
    except Exception as exc:  # noqa: BLE001
        status_, result = "FAILED", {"error": type(exc).__name__, "message": str(exc)[:300]}
    repo.add_execution(action_id, action["tool_name"], status_, result, workflow_id)
    repo.add_audit("execution." + status_.lower(), actor, "system", action_id=action_id, task_id=action["task_id"],
                   tool_name=action["tool_name"], risk_level=stored["risk_level"], decision=stored["decision"],
                   execution_result=status_, workflow_id=workflow_id, details={"result": result})
    return {"status": status_, "result": result}
