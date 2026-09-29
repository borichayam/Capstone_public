"""Guide Router — SecurityIssue -> ActionPlan(ActionStep[]) 조회(최초 요청 시 생성).

backend_api.md 8번 섹션 "Guide" 흐름: SecurityIssue 조회 + ownership 확인 ->
guide -> ActionPlan -> Frontend. ActionStep은 guide가 만들고 data가 저장한다
(CLAUDE.md 4번 섹션) — backend_api는 이미 저장된 게 있으면 그대로 반환하고,
없으면 guide를 호출해 만든 뒤 data에 저장(멱등하게, 이미 있으면 재생성하지
않음)한다.
"""

from __future__ import annotations

import json

import aiosqlite
from fastapi import APIRouter, Depends

from generated.shared import db as data_db
from generated.shared.models import Confidence, IssueStatus, RiskLevel, SecurityIssue

from ..dependencies import call_build_action_plan, get_conn, get_current_user, require_issue
from ..schemas import ActionPlanResponse, ActionStepResponse, StepProgressResponse

router = APIRouter(tags=["guide"])


def _row_to_issue(row: aiosqlite.Row) -> SecurityIssue:
    from datetime import datetime

    return SecurityIssue(
        id=row["id"],
        device_id=row["device_id"],
        item_number=row["item_number"],
        title=row["title"],
        severity=RiskLevel(row["severity"]),
        confidence=Confidence(row["confidence"]),
        description=row["description"],
        possible_impacts=json.loads(row["possible_impacts"]),
        evidence=row["evidence"],
        detection_method=row["detection_method"],
        affected_port=row["affected_port"],
        affected_service=row["affected_service"],
        detected_at=datetime.fromisoformat(row["detected_at"]),
        status=IssueStatus(row["status"]),
    )


async def _to_step_response(
    conn: aiosqlite.Connection, step_row: aiosqlite.Row, user_id: int
) -> ActionStepResponse:
    progress_row = await data_db.get_step_progress(conn, step_row["id"], user_id)
    progress = (
        StepProgressResponse(**dict(progress_row)) if progress_row is not None else None
    )
    return ActionStepResponse(**dict(step_row), my_progress=progress)


@router.get("/api/security-issues/{issue_id}/guide", response_model=ActionPlanResponse)
async def get_guide(
    issue_id: str,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> ActionPlanResponse:
    issue_row, device, _home = await require_issue(issue_id, user, conn)

    existing_steps = await data_db.get_action_steps(conn, issue_id)
    if not existing_steps:
        issue = _row_to_issue(issue_row)
        related_rows = await data_db.list_security_issues_for_home(
            conn, device["home_id"], status=IssueStatus.OPEN
        )
        related_issues = [
            _row_to_issue(r)
            for r in related_rows
            if r["device_id"] == device["id"] and r["id"] != issue_id
        ]
        new_steps = await call_build_action_plan(
            issue,
            device_vendor=device["vendor"],
            device_model=device["model"],
            device_type=device["device_type"],
            related_issues=related_issues,
        )
        if new_steps:
            async with data_db.transaction(conn):
                await data_db.save_action_steps(conn, new_steps)
        existing_steps = await data_db.get_action_steps(conn, issue_id)

    steps = [await _to_step_response(conn, s, user["id"]) for s in existing_steps]
    return ActionPlanResponse(issue_id=issue_id, steps=steps)
