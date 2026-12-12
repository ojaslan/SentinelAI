"""Thin abstraction over Temporal so the API can be tested with a stand-in backend."""
from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from typing import Any, Optional, Protocol

from app.config import get_settings
from app.workflows.types import ApprovalDecisionSignal, ApprovalWorkflowInput


class WorkflowBackend(Protocol):
    async def start_approval(self, inp: ApprovalWorkflowInput) -> str: ...
    async def signal_decision(self, workflow_id: str, decision: str, approver: str, note: str) -> None: ...
    async def describe(self, workflow_id: str) -> Optional[dict[str, Any]]: ...
    async def health(self) -> tuple[bool, str]: ...


class TemporalBackend:
    def __init__(self) -> None:
        self._client: Any = None
        self._lock: Optional[asyncio.Lock] = None

    async def _get_client(self) -> Any:
        from temporalio.client import Client
        if self._client is None:
            s = get_settings()
            self._client = await asyncio.wait_for(
                Client.connect(s.temporal_address, namespace=s.temporal_namespace), timeout=5)
        return self._client

    async def start_approval(self, inp: ApprovalWorkflowInput) -> str:
        from app.workflows.approval_workflow import ApprovalWorkflow
        client = await self._get_client()
        wid = f"approval-{inp.approval_id}-{uuid.uuid4().hex[:8]}"
        await client.start_workflow(ApprovalWorkflow.run, inp, id=wid, task_queue=get_settings().temporal_task_queue,
                                    execution_timeout=timedelta(seconds=inp.timeout_seconds + 900))
        return wid

    async def signal_decision(self, workflow_id: str, decision: str, approver: str, note: str) -> None:
        client = await self._get_client()
        handle = client.get_workflow_handle(workflow_id)
        await handle.signal("submit_decision", ApprovalDecisionSignal(decision, approver, note))

    async def describe(self, workflow_id: str) -> Optional[dict[str, Any]]:
        try:
            client = await self._get_client()
            d = await asyncio.wait_for(client.get_workflow_handle(workflow_id).describe(), timeout=5)
            return {"temporal_status": d.status.name if d.status else None,
                    "history_length": d.history_length, "run_id": d.run_id}
        except Exception:  # noqa: BLE001
            return None

    async def health(self) -> tuple[bool, str]:
        try:
            self._client = None  # force a fresh connection check
            await self._get_client()
            return True, f"connected to {get_settings().temporal_address}"
        except Exception as exc:  # noqa: BLE001
            return False, f"unreachable ({type(exc).__name__})"


_backend: WorkflowBackend = TemporalBackend()


def get_backend() -> WorkflowBackend:
    return _backend
