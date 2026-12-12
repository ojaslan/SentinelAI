"""Plain dataclasses shared by workflow, activities and clients (no heavy imports)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ApprovalWorkflowInput:
    approval_id: int
    action_id: int
    tool_name: str
    timeout_seconds: int


@dataclass
class ApprovalDecisionSignal:
    decision: str  # "approve" | "reject"
    approver: str
    note: str = ""


@dataclass
class StateUpdate:
    workflow_id: str
    status: str
    approval_status: str | None = None
    execution_status: str | None = None
    failure_info: str | None = None
    closed: bool = False
    event: str | None = None
