"""Action Steps Router — StepProgress(사용자 자가보고) 갱신.

StepProgress 완료 표시만으로 IssueResolution을 만들지 않는다(CLAUDE.md 10번
섹션 절대 금지 4번, backend_api.md 9번 섹션) — 이 Router는 `step_progress`
테이블만 upsert하고, `issue_resolutions`에는 절대 쓰지 않는다.
"""

from __future__ import annotations

import aiosqlite
from fastapi import APIRouter, Depends

from generated.shared import db as data_db

from ..dependencies import get_conn, get_current_user, require_action_step
from ..schemas import StepProgressResponse, StepProgressUpdateRequest

router = APIRouter(tags=["action-steps"])


@router.post("/api/action-steps/{step_id}/progress", response_model=StepProgressResponse)
async def update_step_progress(
    step_id: int,
    payload: StepProgressUpdateRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> StepProgressResponse:
    await require_action_step(step_id, user, conn)
    async with data_db.transaction(conn):
        await data_db.upsert_step_progress(conn, step_id, user["id"], payload.completed)
    row = await data_db.get_step_progress(conn, step_id, user["id"])
    return StepProgressResponse(**dict(row))
