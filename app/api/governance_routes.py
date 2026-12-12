from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.database import repo
from app.models.schemas import ApprovalDecisionRequest, PolicyConfigUpdate, ScanRequest
from app.policies.engine import policy_catalog_view
from app.scanner.mcp_scanner import scan_manifest
from app.security.auth import require_role
from app.services import policy_service
from app.services.workflow_backend import WorkflowBackend, get_backend

router = APIRouter(prefix="/api", tags=["governance"])


@router.get("/security/events")
def security_events(limit: int = Query(50, ge=1, le=500), user: dict = Depends(require_role("viewer"))):
    return repo.security_events(limit)


@router.get("/security/metrics")
def security_metrics(user: dict = Depends(require_role("viewer"))) -> dict[str, Any]:
    return repo.metrics()


@router.get("/approvals")
def list_approvals(status: Optional[str] = Query(None, pattern="^(pending|approved|rejected|expired)$"),
                   user: dict = Depends(require_role("viewer"))):
    return repo.list_approvals(status)


@router.post("/approvals/{approval_id}/decision")
async def decide(approval_id: int, req: ApprovalDecisionRequest, user: dict = Depends(require_role("approver")),
                 backend: WorkflowBackend = Depends(get_backend)) -> dict[str, Any]:
    appr = repo.get_approval(approval_id)
    if not appr:
        raise HTTPException(404, "Approval request not found")
    if appr["requested_by"] == user["id"]:
        repo.add_audit("security.self_approval_blocked", user["username"], "user", approval_status=appr["status"],
                       workflow_id=appr["workflow_id"], details={"approval_id": approval_id})
        raise HTTPException(403, "You cannot decide an approval for an action you requested")
    if appr["status"] != "pending" or not appr["workflow_id"]:
        raise HTTPException(409, f"Approval is not pending (status: {appr['status']})")
    status = "approved" if req.decision == "approve" else "rejected"
    if not repo.decide_approval(approval_id, status, user["id"], req.note):
        raise HTTPException(409, "Approval was already decided")
    action = repo.get_action(appr["action_id"]) or {}
    try:  # DB is updated first because the workflow's activity re-checks it before executing
        await backend.signal_decision(appr["workflow_id"], req.decision, user["username"], req.note)
    except Exception as exc:  # noqa: BLE001
        repo.revert_approval(approval_id)
        repo.add_audit("approval.signal_failed", "api", "system", workflow_id=appr["workflow_id"],
                       details={"error": type(exc).__name__})
        raise HTTPException(503, "Could not reach the Temporal workflow; the approval was NOT applied") from exc
    repo.add_audit(f"approval.{status}", user["username"], "user", action_id=appr["action_id"],
                   tool_name=action.get("tool_name"), approval_status=status, workflow_id=appr["workflow_id"],
                   details={"approval_id": approval_id, "note": req.note})
    return {"approval_id": approval_id, "status": status, "workflow_id": appr["workflow_id"]}


@router.get("/workflows")
async def workflows(live: bool = False, user: dict = Depends(require_role("viewer")),
                    backend: WorkflowBackend = Depends(get_backend)) -> list[dict[str, Any]]:
    rows = repo.list_workflows()
    if live:
        for r in rows[:25]:
            r["temporal"] = await backend.describe(r["workflow_id"])
    return rows


@router.get("/audit")
def audit(search: str = "", event_type: str = "", risk: str = "", decision: str = "",
          limit: int = Query(500, ge=1, le=2000), user: dict = Depends(require_role("viewer"))):
    return repo.query_audit(search, event_type, risk, decision, limit)


@router.post("/scanner/scan")
def scan(req: ScanRequest, user: dict = Depends(require_role("operator"))) -> dict[str, Any]:
    result = scan_manifest(req.manifest)
    result["scan_id"] = repo.add_scan(result["name"], result["risk_score"], result["risk_category"],
                                      {"findings": result["findings"], "capabilities": result["capabilities_detected"]},
                                      result["manifest_sha256"], user["username"])
    repo.add_audit("scanner.scan", user["username"], "user", risk_level=result["risk_category"],
                   details={"name": result["name"], "score": result["risk_score"]})
    return result


@router.get("/scanner/results")
def scan_results(user: dict = Depends(require_role("viewer"))):
    return repo.list_scans()


@router.get("/policies")
def policies(user: dict = Depends(require_role("viewer"))) -> dict[str, Any]:
    config, version = policy_service.active()
    return {"active_version": version, "config": config, "rules": policy_catalog_view()}


@router.get("/policies/versions")
def policy_versions(user: dict = Depends(require_role("viewer"))):
    return repo.list_policy_versions()


@router.put("/policies/config")
def update_policy(req: PolicyConfigUpdate, user: dict = Depends(require_role("admin"))) -> dict[str, Any]:
    try:
        ver = policy_service.update_config(req, user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"active_version": ver}
