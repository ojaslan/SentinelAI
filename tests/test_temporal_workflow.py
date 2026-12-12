"""Temporal tests. The workflow-definition test always runs. The end-to-end tests need the Temporal
test server binary (auto-downloaded by temporalio); they are SKIPPED if it cannot be started
(e.g. offline CI sandboxes) rather than reported as passing."""
from __future__ import annotations

import asyncio

import pytest

from app.activities.approval_activities import execute_approved_action, expire_approval, record_workflow_state
from app.database import repo
from app.workflows.approval_workflow import ApprovalWorkflow
from app.workflows.types import ApprovalDecisionSignal


def test_workflow_and_activities_are_valid_temporal_definitions():
    from temporalio import activity, workflow
    wf = workflow._Definition.must_from_class(ApprovalWorkflow)
    assert wf.name == "ApprovalWorkflow" and "submit_decision" in wf.signals and "state" in wf.queries
    for a in (record_workflow_state, expire_approval, execute_approved_action):
        assert activity._Definition.must_from_callable(a).name


async def _start_env():
    from temporalio.testing import WorkflowEnvironment
    try:
        return await asyncio.wait_for(WorkflowEnvironment.start_time_skipping(), timeout=90)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Temporal test server unavailable: {type(exc).__name__}")


async def _scenario(env, decision: str | None, timeout: int = 3600):
    from temporalio.worker import Worker

    from app.config import get_settings
    from app.security.gateway import process_proposal
    from app.services.workflow_backend import TemporalBackend

    backend = TemporalBackend(); backend._client = env.client
    s = get_settings()
    alice = repo.get_user_by_name("alice")
    _, tid = repo.create_session_and_task(alice["id"], "restart", "demo_deterministic")
    async with Worker(env.client, task_queue=s.temporal_task_queue, workflows=[ApprovalWorkflow],
                      activities=[record_workflow_state, expire_approval, execute_approved_action]):
        out = await process_proposal(tid, {"tool_name": "restart_staging_service", "parameters": {"service": "api"},
                                           "environment": "staging", "justification": "t"}, alice, backend)
        assert out["status"] == "awaiting_approval"
        handle = env.client.get_workflow_handle(out["workflow_id"])
        assert repo.executions_for_action(out["action_id"]) == []  # nothing runs before approval
        if decision:
            bob = repo.get_user_by_name("bob")
            repo.decide_approval(out["approval_id"], "approved" if decision == "approve" else "rejected", bob["id"], "")
            await handle.signal("submit_decision", ApprovalDecisionSignal(decision, "bob", ""))
        result = await handle.result()
    return out, result


@pytest.mark.asyncio
async def test_approval_path_executes(env):
    wenv = await _start_env()
    try:
        out, result = await _scenario(wenv, "approve")
    finally:
        await wenv.shutdown()
    assert result == "COMPLETED"
    assert [e["status"] for e in repo.executions_for_action(out["action_id"])] == ["SUCCEEDED"]
    wf = repo.get_workflow(out["workflow_id"])
    assert wf["status"] == "COMPLETED" and wf["approval_status"] == "approved" and wf["closed_at"]


@pytest.mark.asyncio
async def test_rejection_path_never_executes(env):
    wenv = await _start_env()
    try:
        out, result = await _scenario(wenv, "reject")
    finally:
        await wenv.shutdown()
    assert result == "REJECTED" and repo.executions_for_action(out["action_id"]) == []
    assert repo.get_workflow(out["workflow_id"])["status"] == "REJECTED"


@pytest.mark.asyncio
async def test_timeout_path_expires_and_never_executes(env):
    wenv = await _start_env()
    try:
        out, result = await _scenario(wenv, None)
    finally:
        await wenv.shutdown()
    assert result == "TIMED_OUT" and repo.executions_for_action(out["action_id"]) == []
    assert repo.get_approval(out["approval_id"])["status"] == "expired"
