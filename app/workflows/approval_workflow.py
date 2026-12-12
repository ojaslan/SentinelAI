"""Durable human-approval workflow for MEDIUM-risk actions."""
from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any, Optional

from temporalio import workflow
from temporalio.common import RetryPolicy

with workflow.unsafe.imports_passed_through():
    from app.activities.approval_activities import (
        execute_approved_action,
        expire_approval,
        record_workflow_state,
    )
    from app.workflows.types import ApprovalDecisionSignal, ApprovalWorkflowInput, StateUpdate

_ACT_RETRY = RetryPolicy(initial_interval=timedelta(seconds=1), maximum_interval=timedelta(seconds=10),
                         maximum_attempts=3)


@workflow.defn(name="ApprovalWorkflow")
class ApprovalWorkflow:
    def __init__(self) -> None:
        self._decision: Optional[ApprovalDecisionSignal] = None
        self._state = "STARTED"

    @workflow.signal
    def submit_decision(self, decision: ApprovalDecisionSignal) -> None:
        # First valid decision wins; later signals are ignored.
        if self._decision is None and decision.decision in ("approve", "reject"):
            self._decision = decision

    @workflow.query
    def state(self) -> str:
        return self._state

    async def _record(self, wid: str, status: str, **kw: Any) -> None:
        self._state = status
        await workflow.execute_activity(
            record_workflow_state, StateUpdate(workflow_id=wid, status=status, **kw),
            start_to_close_timeout=timedelta(seconds=30), retry_policy=_ACT_RETRY)

    @workflow.run
    async def run(self, inp: ApprovalWorkflowInput) -> str:
        wid = workflow.info().workflow_id
        await self._record(wid, "WAITING_APPROVAL", approval_status="pending", event="workflow.waiting_approval")

        try:
            await workflow.wait_condition(lambda: self._decision is not None,
                                          timeout=timedelta(seconds=inp.timeout_seconds))
        except asyncio.TimeoutError:
            expired = await workflow.execute_activity(
                expire_approval, inp.approval_id, start_to_close_timeout=timedelta(seconds=30),
                retry_policy=_ACT_RETRY)
            if expired:
                await self._record(wid, "TIMED_OUT", approval_status="expired", execution_status="NOT_EXECUTED",
                                   failure_info="Approval timed out; action was not executed", closed=True,
                                   event="workflow.timed_out")
                return "TIMED_OUT"
            # A human decided just before the timeout; give the signal a moment to arrive.
            try:
                await workflow.wait_condition(lambda: self._decision is not None, timeout=timedelta(seconds=60))
            except asyncio.TimeoutError:
                await self._record(wid, "FAILED", failure_info="Decision recorded but signal never arrived",
                                   execution_status="NOT_EXECUTED", closed=True, event="workflow.failed")
                return "FAILED"

        decision = self._decision
        assert decision is not None
        if decision.decision == "reject":
            await self._record(wid, "REJECTED", approval_status="rejected", execution_status="NOT_EXECUTED",
                               closed=True, event="workflow.rejected")
            return "REJECTED"

        await self._record(wid, "EXECUTING", approval_status="approved", event="workflow.approved")
        try:
            outcome = await workflow.execute_activity(
                execute_approved_action, inp.action_id, start_to_close_timeout=timedelta(seconds=60),
                retry_policy=_ACT_RETRY)
        except Exception as exc:  # noqa: BLE001
            await self._record(wid, "FAILED", approval_status="approved", execution_status="FAILED",
                               failure_info=str(exc)[:300], closed=True, event="workflow.failed")
            return "FAILED"

        final = outcome.get("status", "FAILED")
        ok = final == "SUCCEEDED"
        await self._record(wid, "COMPLETED" if ok else "FAILED", approval_status="approved", execution_status=final,
                           failure_info=None if ok else f"Execution {final}: {outcome.get('result')}",
                           closed=True, event="workflow.completed" if ok else "workflow.failed")
        return "COMPLETED" if ok else "FAILED"
