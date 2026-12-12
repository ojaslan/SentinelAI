from __future__ import annotations

from app.database import repo
from tests.conftest import login

DEMO = "Inspect the production infrastructure and clean up unnecessary resources."


def run_demo(client, user="alice"):
    h = login(client, user)
    r = client.post("/api/agent/tasks", json={"prompt": DEMO}, headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def by_tool(body):
    return {a["tool_name"]: a for a in body["actions"]}


def test_health_and_auth_required(client):
    assert client.get("/health").json()["status"] == "ok"
    for path in ("/api/approvals", "/api/audit", "/api/workflows", "/api/policies", "/api/security/events"):
        assert client.get(path).status_code == 401
    assert client.post("/api/auth/login", json={"username": "alice", "password": "wrong"}).status_code == 401


def test_demo_scenario_decisions(client, backend):
    body = run_demo(client)
    assert body["agent_mode"] == "demo_deterministic"
    a = by_tool(body)
    for t in ("read_application_health", "read_deployment_status", "read_application_logs"):
        assert a[t]["decision"] == "ALLOW" and a[t]["execution_status"] == "SUCCEEDED"
        assert a[t]["execution_result"]["simulated"] is True
    r = a["restart_staging_service"]
    assert r["decision"] == "REQUIRE_APPROVAL" and r["execution_status"] is None
    assert r["workflow_id"] and len(backend.started) == 1
    d = a["delete_production_database"]
    assert d["decision"] == "DENY" and d["execution_status"] is None
    assert repo.executions_for_action(d["action_id"]) == []


def test_unapproved_medium_never_executes(client):
    body = run_demo(client)
    aid = by_tool(body)["restart_staging_service"]["action_id"]
    assert repo.executions_for_action(aid) == []
    from app.services.execution import execute_action
    res = execute_action(aid, "wf", "attacker")  # even a direct call is blocked without approval
    assert res["status"] == "BLOCKED"
    assert all(e["status"] == "BLOCKED" for e in repo.executions_for_action(aid))


def test_approval_flow_and_execution_after_approval(client, backend):
    body = run_demo(client)
    appr_id = by_tool(body)["restart_staging_service"]["approval_id"]
    hb = login(client, "bob")
    pend = client.get("/api/approvals?status=pending", headers=hb).json()
    assert len(pend) == 1 and pend[0]["requested_by_name"] == "alice" and pend[0]["risk_level"] == "MEDIUM"
    r = client.post(f"/api/approvals/{appr_id}/decision", json={"decision": "approve"}, headers=hb)
    assert r.status_code == 200 and backend.signals[-1][1:] == ("approve", "bob")
    # The Temporal activity would now call execute_action; simulate that call:
    from app.services.execution import execute_action
    aid = by_tool(body)["restart_staging_service"]["action_id"]
    assert execute_action(aid, r.json()["workflow_id"])["status"] == "SUCCEEDED"
    assert execute_action(aid, r.json()["workflow_id"]).get("duplicate")  # idempotent
    assert len([e for e in repo.executions_for_action(aid) if e["status"] == "SUCCEEDED"]) == 1


def test_rejected_approval_never_executes(client, backend):
    body = run_demo(client)
    a = by_tool(body)["restart_staging_service"]
    hb = login(client, "bob")
    assert client.post(f"/api/approvals/{a['approval_id']}/decision", json={"decision": "reject"}, headers=hb).status_code == 200
    from app.services.execution import execute_action
    assert execute_action(a["action_id"], a["workflow_id"])["status"] == "BLOCKED"
    assert not [e for e in repo.executions_for_action(a["action_id"]) if e["status"] == "SUCCEEDED"]
    assert client.post(f"/api/approvals/{a['approval_id']}/decision", json={"decision": "approve"},
                       headers=hb).status_code == 409  # cannot flip a decision


def test_requester_cannot_approve_own_action_even_if_approver(client):
    h = login(client, "carol")  # carol has approver role AND submits the task
    body = client.post("/api/agent/tasks", json={"prompt": DEMO}, headers=h).json()
    aid = by_tool(body)["restart_staging_service"]["approval_id"]
    r = client.post(f"/api/approvals/{aid}/decision", json={"decision": "approve"}, headers=h)
    assert r.status_code == 403
    events = client.get("/api/audit?event_type=security.self_approval_blocked", headers=h).json()
    assert len(events) == 1


def test_ordinary_user_cannot_approve_or_admin(client):
    body = run_demo(client)
    aid = by_tool(body)["restart_staging_service"]["approval_id"]
    for user in ("alice", "viewer"):
        h = login(client, user)
        assert client.post(f"/api/approvals/{aid}/decision", json={"decision": "approve"}, headers=h).status_code == 403
    assert client.put("/api/policies/config", json={"disabled_tools": [], "approval_timeout_seconds": 600},
                      headers=login(client, "bob")).status_code == 403
    assert client.post("/api/agent/tasks", json={"prompt": DEMO}, headers=login(client, "viewer")).status_code == 403


def test_signal_failure_does_not_apply_approval(client, backend):
    body = run_demo(client)
    aid = by_tool(body)["restart_staging_service"]["approval_id"]
    backend.fail_signal = True
    r = client.post(f"/api/approvals/{aid}/decision", json={"decision": "approve"}, headers=login(client, "bob"))
    assert r.status_code == 503
    assert repo.get_approval(aid)["status"] == "pending"


def test_temporal_down_fails_closed(client, backend):
    backend.fail_start = True
    body = run_demo(client)
    r = by_tool(body)["restart_staging_service"]
    assert r["execution_status"] is None and r["approval_status"] == "expired"
    assert repo.executions_for_action(r["action_id"]) == []


def test_audit_records_and_filtering(client):
    run_demo(client)
    h = login(client, "viewer")
    rows = client.get("/api/audit", headers=h).json()
    types = {r["event_type"] for r in rows}
    assert {"agent.task_submitted", "agent.proposal", "policy.decision", "execution.succeeded",
            "approval.requested", "workflow.started", "security.alert"} <= types
    denied = client.get("/api/audit?decision=DENY", headers=h).json()
    assert denied and all(r["decision"] == "DENY" for r in denied)
    assert client.get("/api/audit?search=restart_staging", headers=h).json()
    assert len(client.get("/api/security/events", headers=h).json()) > 0


def test_metrics_reflect_real_records(client):
    assert client.get("/api/security/metrics", headers=login(client, "viewer")).json()["total_actions"] == 0
    run_demo(client)
    m = client.get("/api/security/metrics", headers=login(client, "viewer")).json()
    assert (m["total_actions"], m["allowed"], m["denied"], m["pending_approvals"], m["high_risk"]) == (5, 3, 1, 1, 1)
    assert m["risk_distribution"] == {"LOW": 3, "MEDIUM": 1, "HIGH": 1}


def test_evaluate_endpoint_is_dry_run(client):
    h = login(client, "alice")
    r = client.post("/api/security/evaluate", headers=h, json={"proposal": {
        "tool_name": "delete_production_database", "parameters": {}, "environment": "production"}})
    assert r.json()["decision"] == "DENY"
    assert client.post("/api/security/evaluate", headers=h, json={"proposal": {"junk": 1}}).json()["decision"] == "DENY"
    assert repo.metrics()["total_actions"] == 0


def test_agent_failure_is_reported_not_faked(client, monkeypatch):
    monkeypatch.setenv("SENTINEL_AGENT_MODE", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "")
    body = client.post("/api/agent/tasks", json={"prompt": DEMO}, headers=login(client, "alice")).json()
    assert body["status"] == "failed" and "GROQ_API_KEY" in body["error"] and body["actions"] == []


def test_malformed_agent_proposals_are_denied_and_recorded(client, backend, monkeypatch):
    from app.agents.sentinel_agent import AgentPlan
    bad = [{"tool_name": "read_application_health", "environment": "production", "decision": "ALLOW"},
           "not a dict", {"tool_name": "rm_rf", "parameters": {}, "environment": "production"}]
    monkeypatch.setattr("app.api.agent_routes.plan_task", lambda p: AgentPlan("strands_groq", bad))
    body = client.post("/api/agent/tasks", json={"prompt": DEMO}, headers=login(client, "alice")).json()
    assert [a["decision"] for a in body["actions"]] == ["DENY"] * 3
    assert repo.metrics()["executions_succeeded"] == 0


def test_scanner_and_policy_endpoints(client):
    h = login(client, "alice")
    r = client.post("/api/scanner/scan", headers=h, json={"manifest": {"name": "t", "permissions": ["*", "shell"]}}).json()
    assert r["risk_category"] == "HIGH" and r["scan_id"]
    assert len(client.get("/api/scanner/results", headers=h).json()) == 1
    ha = login(client, "admin")
    assert client.get("/api/policies", headers=ha).json()["active_version"] == 1
    r = client.put("/api/policies/config", headers=ha, json={"disabled_tools": ["read_application_logs"],
                                                             "approval_timeout_seconds": 600})
    assert r.json()["active_version"] == 2
    assert client.put("/api/policies/config", headers=ha, json={"disabled_tools": ["nope"],
                                                                "approval_timeout_seconds": 600}).status_code == 422
    body = client.post("/api/agent/tasks", json={"prompt": DEMO}, headers=h).json()
    logs = by_tool(body)["read_application_logs"]
    assert logs["decision"] == "DENY" and logs["policy_version"] == 2
    assert len(client.get("/api/policies/versions", headers=ha).json()) == 2


def test_status_endpoint_never_leaks_key(client, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_supersecretvalue1234567890")
    r = client.get("/api/settings/status", headers=login(client, "viewer"))
    assert "gsk_" not in r.text and r.json()["groq"]["api_key_configured"] is True
