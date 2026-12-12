"""Temporal activities. All side effects (DB writes, execution) happen here, never in the workflow."""
from __future__ import annotations

import asyncio
from typing import Any

from temporalio import activity

from app.database import repo
from app.services.execution import execute_action
from app.workflows.types import StateUpdate


def _record_state(u: StateUpdate) -> None:
    repo.update_workflow_record(u.workflow_id, status=u.status, approval_status=u.approval_status,
                                execution_status=u.execution_status, failure_info=u.failure_info, closed=u.closed)
    repo.add_audit(u.event or "workflow.state", "temporal-workflow", "system", workflow_id=u.workflow_id,
                   approval_status=u.approval_status, execution_result=u.execution_status,
                   details={"status": u.status, "failure": u.failure_info})


@activity.defn
async def record_workflow_state(update: StateUpdate) -> None:
    await asyncio.to_thread(_record_state, update)


@activity.defn
async def expire_approval(approval_id: int) -> bool:
    """Marks a still-pending approval as expired. False => a human already decided."""
    return await asyncio.to_thread(repo.expire_approval, approval_id)


@activity.defn
async def execute_approved_action(action_id: int) -> dict[str, Any]:
    """Executes through the same re-authorising choke point used everywhere else."""
    wf_id = activity.info().workflow_id
    return await asyncio.to_thread(execute_action, action_id, wf_id, "temporal-activity")
