"""Users Router — 내 정보, 알림 설정, 회원 탈퇴."""

from __future__ import annotations

import aiosqlite
from fastapi import APIRouter, Depends, status

from generated.shared import db as data_db

from ..dependencies import (
    get_conn,
    get_current_user,
    update_notification_settings,
    update_user_timezone,
)
from ..schemas import (
    NotificationSettingsResponse,
    NotificationSettingsUpdateRequest,
    UserResponse,
    UserUpdateRequest,
)

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("/me", response_model=UserResponse)
async def get_me(user: aiosqlite.Row = Depends(get_current_user)) -> UserResponse:
    return UserResponse(**dict(user))


@router.patch("/me", response_model=UserResponse)
async def update_me(
    payload: UserUpdateRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> UserResponse:
    if payload.timezone is not None:
        async with data_db.transaction(conn):
            await update_user_timezone(conn, user["id"], payload.timezone)
    refreshed = await data_db.get_user_by_id(conn, user["id"])
    return UserResponse(**dict(refreshed))


@router.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
async def delete_me(
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> None:
    async with data_db.transaction(conn):
        await data_db.soft_delete_user(conn, user["id"])
    return None


@router.get("/me/notification-settings", response_model=NotificationSettingsResponse)
async def get_notification_settings(
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> NotificationSettingsResponse:
    cur = await conn.execute(
        "SELECT * FROM notification_settings WHERE user_id = ?", (user["id"],)
    )
    row = await cur.fetchone()
    return NotificationSettingsResponse(**dict(row))


@router.patch("/me/notification-settings", response_model=NotificationSettingsResponse)
async def update_my_notification_settings(
    payload: NotificationSettingsUpdateRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> NotificationSettingsResponse:
    fields = {k: v for k, v in payload.model_dump().items() if v is not None}
    async with data_db.transaction(conn):
        await update_notification_settings(conn, user["id"], fields)
    cur = await conn.execute(
        "SELECT * FROM notification_settings WHERE user_id = ?", (user["id"],)
    )
    row = await cur.fetchone()
    return NotificationSettingsResponse(**dict(row))
