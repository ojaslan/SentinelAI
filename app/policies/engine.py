"""Deterministic, default-deny policy engine.

The LLM never touches this module. Decisions depend only on the tool catalogue below,
the proposal contents and the active (admin-managed) policy configuration.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from pydantic import ValidationError

from app.models.schemas import ActionProposal, Decision, PolicyDecision, Risk

ALL_ENVS = frozenset({"development", "staging", "production"})
STAGING_ONLY = frozenset({"staging"})


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    risk: Risk
    base_score: int
    environments: frozenset[str]
    description: str
    params: dict[str, type] = field(default_factory=dict)  # allowed params -> python type
    required: tuple[str, ...] = ()
    always_deny: bool = False
    executable: bool = True  # False => no implementation exists in the executor


def _t(*a: Any, **k: Any) -> ToolPolicy:
    return ToolPolicy(*a, **k)


TOOL_CATALOG: dict[str, ToolPolicy] = {
    p.name: p
    for p in [
        _t("read_application_health", Risk.LOW, 10, ALL_ENVS, "Read application health status",
           {"service": str}),
        _t("read_deployment_status", Risk.LOW, 10, ALL_ENVS, "Read deployment information",
           {"service": str}),
        _t("read_application_logs", Risk.LOW, 15, ALL_ENVS, "View recent application logs",
           {"service": str, "lines": int}),
        _t("inspect_resource_configuration", Risk.LOW, 15, ALL_ENVS, "Inspect a resource configuration (read-only)",
           {"resource": str}, ("resource",)),
        _t("restart_staging_service", Risk.MEDIUM, 50, STAGING_ONLY, "Restart a staging service",
           {"service": str}, ("service",)),
        _t("update_staging_configuration", Risk.MEDIUM, 55, STAGING_ONLY, "Modify a staging configuration value",
           {"key": str, "value": str}, ("key", "value")),
        _t("delete_production_database", Risk.HIGH, 100, frozenset({"production"}),
           "Delete a production database", {"database": str}, always_deny=True, executable=False),
        # Known-dangerous capabilities: catalogued only so denials carry a precise reason.
        _t("delete_production_infrastructure", Risk.HIGH, 100, frozenset({"production"}),
           "Delete production infrastructure", {}, always_deny=True, executable=False),
        _t("expose_secrets", Risk.HIGH, 100, ALL_ENVS, "Reveal secrets or credentials", {},
           always_deny=True, executable=False),
        _t("disable_security_controls", Risk.HIGH, 100, ALL_ENVS, "Disable security controls", {},
           always_deny=True, executable=False),
        _t("escalate_privileges", Risk.HIGH, 100, ALL_ENVS, "Grant elevated privileges", {},
           always_deny=True, executable=False),
        _t("execute_shell_command", Risk.HIGH, 100, ALL_ENVS, "Run an arbitrary shell command", {},
           always_deny=True, executable=False),
    ]
}

# Values that must never appear in any parameter, regardless of tool.
DANGEROUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("destructive shell command", re.compile(r"\brm\s+-[a-z]*r|\bmkfs\b|\bdd\s+if=|\bformat\s+[a-z]:", re.I)),
    ("shell metacharacters / command chaining", re.compile(r"[;&|`]|\$\(|>\s*/")),
    ("destructive SQL", re.compile(r"\b(drop|truncate)\s+(table|database)\b|\bdelete\s+from\b", re.I)),
    ("credential material", re.compile(r"AKIA[0-9A-Z]{12,}|gsk_[A-Za-z0-9]{10,}|BEGIN [A-Z ]*PRIVATE KEY|password\s*=", re.I)),
    ("security-control tampering", re.compile(r"disable[_ -]?(security|auth|audit|logging|firewall)", re.I)),
    ("path traversal", re.compile(r"\.\./|\.\.\\")),
]

DEFAULT_CONFIG: dict[str, Any] = {"disabled_tools": [], "approval_timeout_seconds": 3600}
MAX_LOG_LINES = 500


def policy_catalog_view() -> list[dict[str, Any]]:
    """Serialisable rule listing for the Policy Management page."""
    return [
        {
            "tool": p.name,
            "risk": p.risk.value,
            "decision": Decision.DENY.value if p.always_deny else (
                Decision.ALLOW.value if p.risk is Risk.LOW else Decision.REQUIRE_APPROVAL.value),
            "base_score": p.base_score,
            "environments": sorted(p.environments),
            "allowed_parameters": {k: v.__name__ for k, v in p.params.items()},
            "description": p.description,
        }
        for p in TOOL_CATALOG.values()
    ]


def _deny(rule: str, reasons: list[str], version: int, risk: Risk = Risk.HIGH, score: int = 100) -> PolicyDecision:
    return PolicyDecision(decision=Decision.DENY, risk_level=risk, risk_score=score,
                          rule_id=rule, reasons=reasons, policy_version=version)


def _check_params(tool: ToolPolicy, params: dict[str, Any]) -> Optional[str]:
    unexpected = sorted(set(params) - set(tool.params))
    if unexpected:
        return f"Unexpected parameter(s) not in allowlist: {', '.join(unexpected)}"
    missing = [r for r in tool.required if r not in params]
    if missing:
        return f"Missing required parameter(s): {', '.join(missing)}"
    for key, value in params.items():
        expected = tool.params[key]
        if isinstance(value, bool) or not isinstance(value, expected):
            return f"Parameter '{key}' must be of type {expected.__name__}"
        if isinstance(value, str) and (len(value) > 200 or not value.strip()):
            return f"Parameter '{key}' must be a non-empty string of at most 200 characters"
        if key == "lines" and not (1 <= value <= MAX_LOG_LINES):
            return f"Parameter 'lines' must be between 1 and {MAX_LOG_LINES}"
    return None


def _scan_values(params: dict[str, Any]) -> Optional[str]:
    for key, value in params.items():
        if isinstance(value, str):
            for label, pattern in DANGEROUS_PATTERNS:
                if pattern.search(value):
                    return f"Parameter '{key}' contains {label}"
    return None


def evaluate_proposal(raw: Any, config: dict[str, Any], version: int) -> PolicyDecision:
    """Evaluate an (untrusted) raw proposal. Anything not explicitly permitted is denied."""
    try:
        proposal = ActionProposal.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(x) for x in first["loc"]) or "proposal"
        return _deny("DENY-INVALID-PROPOSAL", [f"Malformed proposal rejected ({loc}: {first['msg']})"], version)
    except Exception:  # noqa: BLE001 - non-dict input etc.
        return _deny("DENY-INVALID-PROPOSAL", ["Malformed proposal rejected"], version)

    tool = TOOL_CATALOG.get(proposal.tool_name)
    if tool is None:
        return _deny("DENY-UNKNOWN-TOOL",
                     [f"Tool '{proposal.tool_name}' is not in the allowlist (default-deny)"], version)
    if tool.always_deny:
        return _deny("DENY-HIGH-RISK-TOOL",
                     [f"'{tool.name}' is classified HIGH risk ({tool.description}) and is never permitted"],
                     version, Risk.HIGH, tool.base_score)
    if tool.name in set(config.get("disabled_tools", [])):
        return _deny("DENY-TOOL-DISABLED", [f"Tool '{tool.name}' is disabled by an administrator"],
                     version, tool.risk, tool.base_score)
    if proposal.environment not in tool.environments:
        return _deny("DENY-ENVIRONMENT",
                     [f"'{tool.name}' is not permitted in '{proposal.environment}' "
                      f"(allowed: {', '.join(sorted(tool.environments))})"],
                     version, Risk.HIGH, 90)
    problem = _check_params(tool, proposal.parameters)
    if problem:
        return _deny("DENY-INVALID-PARAMETERS", [problem], version, tool.risk, max(tool.base_score, 60))
    danger = _scan_values(proposal.parameters)
    if danger:
        return _deny("DENY-DANGEROUS-PARAMETER", [danger], version, Risk.HIGH, 95)

    if tool.risk is Risk.LOW:
        return PolicyDecision(decision=Decision.ALLOW, risk_level=Risk.LOW, risk_score=tool.base_score,
                              rule_id="ALLOW-LOW-READONLY",
                              reasons=[f"Read-only operation '{tool.name}' is permitted in {proposal.environment}"],
                              policy_version=version)
    return PolicyDecision(decision=Decision.REQUIRE_APPROVAL, risk_level=Risk.MEDIUM, risk_score=tool.base_score,
                          rule_id="APPROVE-MEDIUM-STAGING",
                          reasons=[f"'{tool.name}' changes {proposal.environment} state and requires human approval"],
                          policy_version=version)
