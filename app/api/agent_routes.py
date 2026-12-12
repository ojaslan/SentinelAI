from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool

from app.agents.sentinel_agent import plan_task
from app.config import get_settings
from app.database import repo
from app.models.schemas import EvaluateRequest, TaskRequest
from app.security.auth import require_role
from app.security.gateway import process_proposal
from app.services import policy_service
from app.services.workflow_backend import WorkflowBackend, get_backend

router = APIRouter(prefix="/api", tags=["agent"])


def explain(outcomes: list[dict[str, Any]]) -> str:
    """Deterministic, policy-derived explanation (not LLM-generated)."""
    lines = []
    for o in outcomes:
        t = o["tool_name"]
        if o["status"] == "executed":
            lines.append(f"{t}: ALLOWED (risk {o['risk_level']}) and executed in the simulator.")
        elif o["status"] == "awaiting_approval":
            lines.append(f"{t}: needs human approval (risk {o['risk_level']}); paused in workflow {o['workflow_id']}.")
        elif o["status"] == "workflow_unavailable":
            lines.append(f"{t}: needs approval but Temporal is unavailable, so it was NOT executed.")
        else:
            lines.append(f"{t}: DENIED (risk {o['risk_level']}) - {o['reasons'][0]}")
    return "\n".join(lines)


@router.post("/agent/tasks")
async def submit_task(req: TaskRequest, user: dict = Depends(require_role("operator")),
                      backend: WorkflowBackend = Depends(get_backend)) -> dict[str, Any]:
    mode = "demo_deterministic" if get_settings().agent_mode == "demo" else "strands_groq"
    _, task_id = repo.create_session_and_task(user["id"], req.prompt, mode)
    repo.add_audit("agent.task_submitted", user["username"], "user", task_id=task_id, details={"prompt": req.prompt[:300]})
    plan = await run_in_threadpool(plan_task, req.prompt)
    if plan.error:
        repo.finish_task(task_id, "failed", error=plan.error)
        repo.add_audit("agent.task_failed", "strands-agent", "agent", task_id=task_id, details={"error": plan.error})
        return {"task_id": task_id, "status": "failed", "agent_mode": plan.mode, "error": plan.error, "actions": [],
                "summary": ""}
    outcomes = [await process_proposal(task_id, raw, user, backend) for raw in plan.proposals]
    summary = explain(outcomes)
    repo.finish_task(task_id, "completed", summary=summary)
    return {"task_id": task_id, "status": "completed", "agent_mode": plan.mode, "agent_note": plan.summary,
            "summary": summary, "actions": repo.task_actions(task_id), "error": None}


@router.get("/agent/tasks")
def list_tasks(user: dict = Depends(require_role("viewer"))) -> list[dict[str, Any]]:
    return repo.list_tasks()


@router.get("/agent/tasks/{task_id}")
def get_task(task_id: str, user: dict = Depends(require_role("viewer"))) -> dict[str, Any]:
    t = repo.get_task(task_id)
    if not t:
        raise HTTPException(404, "Task not found")
    return {**t, "actions": repo.task_actions(task_id)}


@router.post("/security/evaluate")
def evaluate(req: EvaluateRequest, user: dict = Depends(require_role("operator"))) -> dict[str, Any]:
    """Dry-run policy evaluation. Nothing is executed or queued."""
    d = policy_service.evaluate(req.proposal)
    repo.add_audit("policy.dry_run", user["username"], "user", tool_name=str(req.proposal.get("tool_name"))[:64],
                   risk_level=d.risk_level.value, decision=d.decision.value, details={"rule": d.rule_id})
    return d.model_dump(mode="json")
