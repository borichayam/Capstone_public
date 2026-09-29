"""Notifications Router — 사용자 알림 목록/읽음 처리."""

from __future__ import annotations

import aiosqlite
from fastapi import APIRouter, Depends

from generated.shared import db as data_db

from ..dependencies import get_conn, get_current_user
from ..errors import NotFoundApiError
from ..schemas import NotificationListResponse, NotificationResponse, NotificationUpdateRequest

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


@router.get("", response_model=NotificationListResponse)
async def list_notifications(
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> NotificationListResponse:
    rows = await data_db.list_notifications(conn, user["id"])
    return NotificationListResponse(notifications=[NotificationResponse(**dict(r)) for r in rows])


@router.patch("/{notification_id}", response_model=NotificationResponse)
async def update_notification(
    notification_id: int,
    payload: NotificationUpdateRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> NotificationResponse:
    if payload.is_read:
        async with data_db.transaction(conn):
            await data_db.mark_notification_read(conn, notification_id, user["id"])
    cur = await conn.execute(
        "SELECT * FROM notifications WHERE id = ? AND user_id = ?", (notification_id, user["id"])
    )
    row = await cur.fetchone()
    if row is None:
        raise NotFoundApiError("notification not found")
    return NotificationResponse(**dict(row))
