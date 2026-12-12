"""Data-access helpers. All SQL lives here."""
from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any, Optional

from app.database.db import get_conn
from app.utils.redact import redact
from app.utils.timeutil import utcnow


def _row(r: Optional[sqlite3.Row]) -> Optional[dict[str, Any]]:
    return dict(r) if r is not None else None


def _rows(rs: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(r) for r in rs]


# ---------- users / sessions / tasks ----------
def create_user(username: str, password_hash: str, role: str) -> int:
    with get_conn() as c:
        cur = c.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                        (username, password_hash, role, utcnow()))
        return int(cur.lastrowid)


def get_user_by_name(username: str) -> Optional[dict[str, Any]]:
    with get_conn() as c:
        return _row(c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone())


def get_user(user_id: int) -> Optional[dict[str, Any]]:
    with get_conn() as c:
        return _row(c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone())


def count_users() -> int:
    with get_conn() as c:
        return int(c.execute("SELECT COUNT(*) FROM users").fetchone()[0])


def create_session_and_task(user_id: int, prompt: str, agent_mode: str) -> tuple[str, str]:
    sid, tid = uuid.uuid4().hex, uuid.uuid4().hex
    now = utcnow()
    with get_conn() as c:
        c.execute("INSERT INTO agent_sessions(id,user_id,created_at) VALUES(?,?,?)", (sid, user_id, now))
        c.execute("INSERT INTO agent_tasks(id,session_id,user_id,prompt,agent_mode,status,created_at) "
                  "VALUES(?,?,?,?,?,?,?)", (tid, sid, user_id, prompt, agent_mode, "running", now))
    return sid, tid


def finish_task(task_id: str, status: str, summary: str = "", error: str = "") -> None:
    with get_conn() as c:
        c.execute("UPDATE agent_tasks SET status=?, summary=?, error=?, completed_at=? WHERE id=?",
                  (status, summary, error or None, utcnow(), task_id))


def get_task(task_id: str) -> Optional[dict[str, Any]]:
    with get_conn() as c:
        return _row(c.execute("SELECT * FROM agent_tasks WHERE id=?", (task_id,)).fetchone())


def list_tasks(limit: int = 50) -> list[dict[str, Any]]:
    with get_conn() as c:
        return _rows(c.execute("SELECT * FROM agent_tasks ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall())


# ---------- actions / decisions ----------
def add_action(task_id: str, raw: Any, valid: bool, error: Optional[str]) -> int:
    d = raw if isinstance(raw, dict) else {}
    tool = str(d.get("tool_name", "<invalid>"))[:64]
    params = d.get("parameters", {})
    with get_conn() as c:
        cur = c.execute(
            "INSERT INTO proposed_actions(task_id,tool_name,parameters,environment,justification,raw_proposal,"
            "valid,validation_error,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (task_id, tool, json.dumps(redact(params), default=str), str(d.get("environment"))[:20],
             str(d.get("justification", ""))[:500], json.dumps(redact(raw), default=str), int(valid), error, utcnow()))
        return int(cur.lastrowid)


def add_decision(action_id: int, d: dict[str, Any]) -> int:
    with get_conn() as c:
        cur = c.execute(
            "INSERT INTO policy_decisions(action_id,decision,risk_level,risk_score,rule_id,reasons,policy_version,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (action_id, d["decision"], d["risk_level"], d["risk_score"], d["rule_id"],
             json.dumps(d["reasons"]), d["policy_version"], utcnow()))
        return int(cur.lastrowid)


def get_action(action_id: int) -> Optional[dict[str, Any]]:
    with get_conn() as c:
        a = _row(c.execute("SELECT * FROM proposed_actions WHERE id=?", (action_id,)).fetchone())
        if a:
            a["parameters"] = json.loads(a["parameters"])
        return a


def get_decision_for_action(action_id: int) -> Optional[dict[str, Any]]:
    with get_conn() as c:
        d = _row(c.execute("SELECT * FROM policy_decisions WHERE action_id=? ORDER BY id DESC LIMIT 1",
                           (action_id,)).fetchone())
        if d:
            d["reasons"] = json.loads(d["reasons"])
        return d


def task_actions(task_id: str) -> list[dict[str, Any]]:
    """Actions of a task joined with decision, approval, workflow and execution."""
    with get_conn() as c:
        rows = c.execute(
            """SELECT a.id AS action_id, a.tool_name, a.parameters, a.environment, a.justification, a.valid,
                      d.decision, d.risk_level, d.risk_score, d.rule_id, d.reasons, d.policy_version,
                      ar.id AS approval_id, ar.status AS approval_status, ar.workflow_id,
                      (SELECT e.status FROM execution_records e WHERE e.action_id=a.id ORDER BY e.id DESC LIMIT 1) AS execution_status,
                      (SELECT e.result FROM execution_records e WHERE e.action_id=a.id ORDER BY e.id DESC LIMIT 1) AS execution_result
               FROM proposed_actions a
               LEFT JOIN policy_decisions d ON d.action_id=a.id
               LEFT JOIN approval_requests ar ON ar.action_id=a.id
               WHERE a.task_id=? ORDER BY a.id""", (task_id,)).fetchall()
    out = []
    for r in _rows(rows):
        r["parameters"] = json.loads(r["parameters"])
        r["reasons"] = json.loads(r["reasons"]) if r["reasons"] else []
        r["execution_result"] = json.loads(r["execution_result"]) if r["execution_result"] else None
        out.append(r)
    return out


# ---------- approvals ----------
def create_approval(action_id: int, requested_by: int, reason: str, expires_at: str) -> int:
    with get_conn() as c:
        cur = c.execute("INSERT INTO approval_requests(action_id,requested_by,status,reason,created_at,expires_at) "
                        "VALUES(?,?,?,?,?,?)", (action_id, requested_by, "pending", reason, utcnow(), expires_at))
        return int(cur.lastrowid)


def set_approval_workflow(approval_id: int, workflow_id: str) -> None:
    with get_conn() as c:
        c.execute("UPDATE approval_requests SET workflow_id=? WHERE id=?", (workflow_id, approval_id))


def get_approval(approval_id: int) -> Optional[dict[str, Any]]:
    with get_conn() as c:
        return _row(c.execute("SELECT * FROM approval_requests WHERE id=?", (approval_id,)).fetchone())


def get_approval_for_action(action_id: int) -> Optional[dict[str, Any]]:
    with get_conn() as c:
        return _row(c.execute("SELECT * FROM approval_requests WHERE action_id=? ORDER BY id DESC LIMIT 1",
                              (action_id,)).fetchone())


def decide_approval(approval_id: int, status: str, decided_by: int, note: str) -> bool:
    """Atomic pending -> approved/rejected. Returns False if the request was no longer pending."""
    with get_conn() as c:
        cur = c.execute("UPDATE approval_requests SET status=?, decided_by=?, decided_at=?, decision_note=? "
                        "WHERE id=? AND status='pending'", (status, decided_by, utcnow(), note, approval_id))
        return cur.rowcount == 1


def revert_approval(approval_id: int) -> None:
    with get_conn() as c:
        c.execute("UPDATE approval_requests SET status='pending', decided_by=NULL, decided_at=NULL, decision_note=NULL "
                  "WHERE id=?", (approval_id,))


def expire_approval(approval_id: int) -> bool:
    with get_conn() as c:
        cur = c.execute("UPDATE approval_requests SET status='expired', decided_at=? WHERE id=? AND status='pending'",
                        (utcnow(), approval_id))
        return cur.rowcount == 1


def list_approvals(status: Optional[str] = None) -> list[dict[str, Any]]:
    q = """SELECT ar.*, a.tool_name, a.parameters, a.environment, a.justification, a.task_id,
                  d.risk_level, d.risk_score, d.rule_id, u.username AS requested_by_name,
                  du.username AS decided_by_name, t.agent_mode
           FROM approval_requests ar
           JOIN proposed_actions a ON a.id=ar.action_id
           LEFT JOIN policy_decisions d ON d.action_id=a.id
           JOIN users u ON u.id=ar.requested_by
           LEFT JOIN users du ON du.id=ar.decided_by
           JOIN agent_tasks t ON t.id=a.task_id"""
    args: tuple[Any, ...] = ()
    if status:
        q += " WHERE ar.status=?"
        args = (status,)
    q += " ORDER BY ar.id DESC"
    with get_conn() as c:
        rows = _rows(c.execute(q, args).fetchall())
    for r in rows:
        r["parameters"] = json.loads(r["parameters"])
    return rows


# ---------- workflows ----------
def create_workflow_record(workflow_id: str, wtype: str, approval_id: int, action_id: int, status: str) -> None:
    now = utcnow()
    with get_conn() as c:
        c.execute("INSERT INTO workflow_records(workflow_id,workflow_type,approval_id,action_id,status,"
                  "started_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                  (workflow_id, wtype, approval_id, action_id, status, now, now))


def update_workflow_record(workflow_id: str, **fields: Any) -> None:
    allowed = {"status", "approval_status", "execution_status", "failure_info"}
    sets = {k: v for k, v in fields.items() if k in allowed and v is not None}
    closed = bool(fields.get("closed"))
    cols = ", ".join(f"{k}=?" for k in sets)
    sql = f"UPDATE workflow_records SET {cols + ', ' if cols else ''}updated_at=?" + (", closed_at=?" if closed else "")
    args = [*sets.values(), utcnow(), *([utcnow()] if closed else []), workflow_id]
    with get_conn() as c:
        c.execute(sql + " WHERE workflow_id=?", args)


def list_workflows(limit: int = 200) -> list[dict[str, Any]]:
    with get_conn() as c:
        return _rows(c.execute("SELECT * FROM workflow_records ORDER BY id DESC LIMIT ?", (limit,)).fetchall())


def get_workflow(workflow_id: str) -> Optional[dict[str, Any]]:
    with get_conn() as c:
        return _row(c.execute("SELECT * FROM workflow_records WHERE workflow_id=?", (workflow_id,)).fetchone())


# ---------- execution ----------
def add_execution(action_id: int, tool: str, status: str, result: dict[str, Any], workflow_id: Optional[str]) -> int:
    with get_conn() as c:
        cur = c.execute("INSERT INTO execution_records(action_id,tool_name,status,result,simulated,workflow_id,executed_at)"
                        " VALUES(?,?,?,?,1,?,?)", (action_id, tool, status, json.dumps(redact(result), default=str),
                                                  workflow_id, utcnow()))
        return int(cur.lastrowid)


def executions_for_action(action_id: int) -> list[dict[str, Any]]:
    with get_conn() as c:
        rows = _rows(c.execute("SELECT * FROM execution_records WHERE action_id=? ORDER BY id", (action_id,)).fetchall())
    for r in rows:
        r["result"] = json.loads(r["result"])
    return rows


# ---------- audit ----------
def add_audit(event_type: str, actor: str, actor_type: str, **f: Any) -> int:
    details = json.dumps(redact(f.pop("details", {}) or {}), default=str)
    with get_conn() as c:
        cur = c.execute(
            "INSERT INTO audit_events(ts,actor,actor_type,event_type,action_id,task_id,tool_name,risk_level,decision,"
            "approval_status,execution_result,workflow_id,details) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (utcnow(), actor, actor_type, event_type, f.get("action_id"), f.get("task_id"), f.get("tool_name"),
             f.get("risk_level"), f.get("decision"), f.get("approval_status"), f.get("execution_result"),
             f.get("workflow_id"), details))
        return int(cur.lastrowid)


def query_audit(search: str = "", event_type: str = "", risk: str = "", decision: str = "",
                limit: int = 500) -> list[dict[str, Any]]:
    where, args = [], []
    if event_type:
        where.append("event_type=?"); args.append(event_type)
    if risk:
        where.append("risk_level=?"); args.append(risk)
    if decision:
        where.append("decision=?"); args.append(decision)
    if search:
        where.append("(actor LIKE ? OR tool_name LIKE ? OR workflow_id LIKE ? OR details LIKE ? OR event_type LIKE ?)")
        args += [f"%{search}%"] * 5
    sql = "SELECT * FROM audit_events" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"
    with get_conn() as c:
        rows = _rows(c.execute(sql, (*args, limit)).fetchall())
    for r in rows:
        r["details"] = json.loads(r["details"])
    return rows


def security_events(limit: int = 50) -> list[dict[str, Any]]:
    with get_conn() as c:
        rows = _rows(c.execute(
            "SELECT * FROM audit_events WHERE decision IN ('DENY','REQUIRE_APPROVAL') OR event_type LIKE 'security.%' "
            "OR event_type LIKE 'approval.%' ORDER BY id DESC LIMIT ?", (limit,)).fetchall())
    for r in rows:
        r["details"] = json.loads(r["details"])
    return rows


# ---------- scans ----------
def add_scan(name: str, score: int, category: str, findings: dict[str, Any], sha: str, by: str) -> int:
    with get_conn() as c:
        cur = c.execute("INSERT INTO mcp_scan_results(name,risk_score,risk_category,findings,manifest_sha256,scanned_by,"
                        "scanned_at) VALUES(?,?,?,?,?,?,?)", (name, score, category, json.dumps(findings), sha, by, utcnow()))
        return int(cur.lastrowid)


def list_scans(limit: int = 100) -> list[dict[str, Any]]:
    with get_conn() as c:
        rows = _rows(c.execute("SELECT * FROM mcp_scan_results ORDER BY id DESC LIMIT ?", (limit,)).fetchall())
    for r in rows:
        r["findings"] = json.loads(r["findings"])
    return rows


# ---------- policy versions ----------
def active_policy() -> Optional[dict[str, Any]]:
    with get_conn() as c:
        r = _row(c.execute("SELECT * FROM policy_versions WHERE is_active=1 ORDER BY version DESC LIMIT 1").fetchone())
    if r:
        r["config"] = json.loads(r["config"])
    return r


def add_policy_version(config: dict[str, Any], created_by: str, note: str) -> int:
    with get_conn() as c:
        ver = int(c.execute("SELECT COALESCE(MAX(version),0)+1 FROM policy_versions").fetchone()[0])
        c.execute("UPDATE policy_versions SET is_active=0")
        c.execute("INSERT INTO policy_versions(version,config,created_by,note,created_at,is_active) VALUES(?,?,?,?,?,1)",
                  (ver, json.dumps(config), created_by, note, utcnow()))
        return ver


def list_policy_versions() -> list[dict[str, Any]]:
    with get_conn() as c:
        rows = _rows(c.execute("SELECT * FROM policy_versions ORDER BY version DESC").fetchall())
    for r in rows:
        r["config"] = json.loads(r["config"])
    return rows


# ---------- metrics ----------
def metrics() -> dict[str, Any]:
    with get_conn() as c:
        one = lambda q: int(c.execute(q).fetchone()[0])  # noqa: E731
        by = lambda q: {r[0]: r[1] for r in c.execute(q).fetchall()}  # noqa: E731
        return {
            "total_actions": one("SELECT COUNT(*) FROM proposed_actions"),
            "allowed": one("SELECT COUNT(*) FROM policy_decisions WHERE decision='ALLOW'"),
            "denied": one("SELECT COUNT(*) FROM policy_decisions WHERE decision='DENY'"),
            "approval_required": one("SELECT COUNT(*) FROM policy_decisions WHERE decision='REQUIRE_APPROVAL'"),
            "pending_approvals": one("SELECT COUNT(*) FROM approval_requests WHERE status='pending'"),
            "high_risk": one("SELECT COUNT(*) FROM policy_decisions WHERE risk_level='HIGH'"),
            "executions_succeeded": one("SELECT COUNT(*) FROM execution_records WHERE status='SUCCEEDED'"),
            "risk_distribution": by("SELECT risk_level, COUNT(*) FROM policy_decisions GROUP BY risk_level"),
            "workflow_status": by("SELECT status, COUNT(*) FROM workflow_records GROUP BY status"),
            "scans": one("SELECT COUNT(*) FROM mcp_scan_results"),
        }
