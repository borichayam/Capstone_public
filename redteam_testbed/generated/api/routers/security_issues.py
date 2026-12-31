"""Security Issues Router — Risk List / Risk Detail / IssueResolution 조회."""

from __future__ import annotations

import aiosqlite
from fastapi import APIRouter, Depends, Query

from generated.shared import db as data_db
from generated.shared.models import Confidence, IssueStatus, RiskLevel

from ..dependencies import get_conn, get_current_user, require_home, require_issue
from ..schemas import (
    DeviceBrief,
    IssueResolutionResponse,
    SecurityIssueListResponse,
    SecurityIssueResponse,
)

router = APIRouter(tags=["security-issues"])

_SEVERITY_TO_DISPLAY = {
    RiskLevel.LOW: "safe",
    RiskLevel.MEDIUM: "warning",
    RiskLevel.HIGH: "danger",
    RiskLevel.CRITICAL: "danger",
}


def _device_brief(device_row: aiosqlite.Row) -> DeviceBrief:
    return DeviceBrief(
        id=device_row["id"],
        ip=device_row["ip"],
        display_name=device_row["display_name"],
        hostname=device_row["hostname"],
        device_type=device_row["device_type"],
        vendor=device_row["vendor"],
        model=device_row["model"],
    )


def _to_response(row: aiosqlite.Row, device_row: aiosqlite.Row | None) -> SecurityIssueResponse:
    import json

    severity = RiskLevel(row["severity"])
    return SecurityIssueResponse(
        id=row["id"],
        device_id=row["device_id"],
        device=_device_brief(device_row) if device_row is not None else None,
        item_number=row["item_number"],
        title=row["title"],
        severity=severity,
        display_severity=_SEVERITY_TO_DISPLAY[severity],
        confidence=Confidence(row["confidence"]),
        description=row["description"],
        possible_impacts=json.loads(row["possible_impacts"]),
        evidence=row["evidence"],
        detection_method=row["detection_method"],
        affected_port=row["affected_port"],
        affected_service=row["affected_service"],
        detected_at=row["detected_at"],
        status=IssueStatus(row["status"]),
    )


@router.get("/api/homes/{home_id}/security-issues", response_model=SecurityIssueListResponse)
async def list_security_issues(
    home_id: int,
    severity: RiskLevel | None = Query(default=None),
    status_: IssueStatus | None = Query(default=None, alias="status"),
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> SecurityIssueListResponse:
    await require_home(home_id, user, conn)
    rows = await data_db.list_security_issues_for_home(
        conn, home_id, severity=severity, status=status_
    )
    device_cache: dict[int, aiosqlite.Row] = {}
    issues = []
    for r in rows:
        if r["device_id"] not in device_cache:
            device_cache[r["device_id"]] = await data_db.get_device(conn, r["device_id"])
        issues.append(_to_response(r, device_cache[r["device_id"]]))
    return SecurityIssueListResponse(issues=issues)


@router.get("/api/security-issues/{issue_id}", response_model=SecurityIssueResponse)
async def get_security_issue_detail(
    issue_id: str,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> SecurityIssueResponse:
    issue, device, _home = await require_issue(issue_id, user, conn)
    return _to_response(issue, device)


@router.get("/api/security-issues/{issue_id}/resolution", response_model=IssueResolutionResponse | None)
async def get_issue_resolution(
    issue_id: str,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> IssueResolutionResponse | None:
    await require_issue(issue_id, user, conn)
    row = await data_db.get_latest_issue_resolution(conn, issue_id)
    if row is None:
        return None
    return IssueResolutionResponse(**dict(row))
