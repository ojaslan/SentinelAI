"""Pydantic models shared by the API, gateway and agent."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class Risk(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ActionProposal(BaseModel):
    """What an agent may submit. Extra fields (e.g. 'risk' or 'decision') are rejected,
    so a proposal can never carry its own authorisation."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    parameters: dict[str, Any] = Field(default_factory=dict)
    environment: Literal["development", "staging", "production"]
    justification: str = Field(default="", max_length=500)


class PolicyDecision(BaseModel):
    decision: Decision
    risk_level: Risk
    risk_score: int = Field(ge=0, le=100)
    rule_id: str
    reasons: list[str]
    policy_version: int


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class TaskRequest(BaseModel):
    prompt: str = Field(min_length=3, max_length=2000)


class EvaluateRequest(BaseModel):
    proposal: dict[str, Any]


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=500)


class ScanRequest(BaseModel):
    manifest: dict[str, Any]


class PolicyConfigUpdate(BaseModel):
    """Only 'safe' changes are supported: tighten (disable tools) or tune timeouts."""

    disabled_tools: list[str] = Field(default_factory=list, max_length=50)
    approval_timeout_seconds: int = Field(ge=60, le=86400)
    note: str = Field(default="", max_length=300)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    username: str
    role: str
    expires_in_minutes: int
    detail: Optional[str] = None
