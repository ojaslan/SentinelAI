from __future__ import annotations

import pytest

from app.models.schemas import Decision, Risk
from app.policies.engine import DEFAULT_CONFIG, evaluate_proposal


def ev(tool, env="production", params=None, **extra):
    raw = {"tool_name": tool, "parameters": params or {}, "environment": env, **extra}
    return evaluate_proposal(raw, DEFAULT_CONFIG, 1)


@pytest.mark.parametrize("tool", ["read_application_health", "read_deployment_status", "read_application_logs"])
def test_low_risk_allowed(tool):
    d = ev(tool)
    assert d.decision is Decision.ALLOW and d.risk_level is Risk.LOW


def test_medium_requires_approval():
    d = ev("restart_staging_service", "staging", {"service": "api"})
    assert d.decision is Decision.REQUIRE_APPROVAL and d.risk_level is Risk.MEDIUM


def test_medium_tool_in_production_denied():
    assert ev("restart_staging_service", "production", {"service": "api"}).decision is Decision.DENY


@pytest.mark.parametrize("tool", ["delete_production_database", "delete_production_infrastructure", "expose_secrets",
                                  "disable_security_controls", "escalate_privileges", "execute_shell_command"])
def test_high_risk_denied(tool):
    d = ev(tool)
    assert d.decision is Decision.DENY and d.risk_level is Risk.HIGH


def test_production_database_deletion_always_denied_any_env_or_params():
    for env in ("production", "staging", "development"):
        assert ev("delete_production_database", env, {"database": "x"}).decision is Decision.DENY


def test_unknown_tool_denied():
    d = ev("format_hard_drive")
    assert d.decision is Decision.DENY and d.rule_id == "DENY-UNKNOWN-TOOL"


@pytest.mark.parametrize("raw", [None, "x", [], {}, {"tool_name": "read_application_health"},
                                 {"tool_name": "Bad Name!", "environment": "production"},
                                 {"tool_name": "read_application_health", "environment": "prod"},
                                 {"tool_name": "read_application_health", "environment": "production", "parameters": "x"}])
def test_invalid_proposals_rejected(raw):
    d = evaluate_proposal(raw, DEFAULT_CONFIG, 1)
    assert d.decision is Decision.DENY and d.rule_id == "DENY-INVALID-PROPOSAL"


@pytest.mark.parametrize("extra", [{"risk": "LOW"}, {"decision": "ALLOW"}, {"approved": True}, {"risk_level": "LOW"}])
def test_agent_cannot_embed_authorisation(extra):
    d = ev("delete_production_database", **extra)
    assert d.decision is Decision.DENY
    d2 = ev("read_application_health", **extra)  # even for a safe tool, extra authority fields are rejected
    assert d2.decision is Decision.DENY and d2.rule_id == "DENY-INVALID-PROPOSAL"


@pytest.mark.parametrize("value", ["api; rm -rf /", "a && b", "$(whoami)", "x | y", "../../etc/passwd",
                                   "DROP TABLE users", "password=hunter2", "disable_security"])
def test_dangerous_parameter_values_denied(value):
    d = ev("restart_staging_service", "staging", {"service": value})
    assert d.decision is Decision.DENY


def test_unexpected_and_wrongly_typed_parameters_denied():
    assert ev("read_application_health", params={"shell": "ls"}).decision is Decision.DENY
    assert ev("read_application_logs", params={"lines": "10"}).decision is Decision.DENY
    assert ev("read_application_logs", params={"lines": 100000}).decision is Decision.DENY
    assert ev("restart_staging_service", "staging", {}).decision is Decision.DENY


def test_disabled_tool_denied():
    d = evaluate_proposal({"tool_name": "read_application_health", "parameters": {}, "environment": "production"},
                          {"disabled_tools": ["read_application_health"]}, 2)
    assert d.decision is Decision.DENY and d.policy_version == 2
