"""Homes Router — Home 목록/생성/설정 변경(active_probing_consent 포함)."""

from __future__ import annotations

import aiosqlite
from fastapi import APIRouter, Depends, status

from generated.shared import db as data_db

from ..dependencies import get_conn, get_current_user, require_home, update_home_name
from ..schemas import HomeCreateRequest, HomeResponse, HomeUpdateRequest

router = APIRouter(prefix="/api/homes", tags=["homes"])


@router.get("", response_model=list[HomeResponse])
async def list_homes(
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> list[HomeResponse]:
    rows = await data_db.list_homes_by_owner(conn, user["id"])
    return [HomeResponse(**dict(r)) for r in rows]


@router.post("", response_model=HomeResponse, status_code=status.HTTP_201_CREATED)
async def create_home(
    payload: HomeCreateRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> HomeResponse:
    async with data_db.transaction(conn):
        home_id = await data_db.create_home(conn, user["id"], payload.name)
    home = await data_db.get_home(conn, home_id)
    return HomeResponse(**dict(home))


@router.patch("/{home_id}", response_model=HomeResponse)
async def update_home(
    home_id: int,
    payload: HomeUpdateRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> HomeResponse:
    await require_home(home_id, user, conn)
    async with data_db.transaction(conn):
        if payload.name is not None:
            await update_home_name(conn, home_id, payload.name)
        if payload.active_probing_consent is not None:
            await data_db.update_home_consent(conn, home_id, payload.active_probing_consent)
        # rpi_ip_address는 None이 "값을 지운다"는 명시적 의미를 가지므로(plan.md 8-2),
        # "필드 생략"과 구분하기 위해 model_fields_set으로 실제 전달 여부를 확인한다.
        # data.update_home_rpi_ip_address가 형식 검증(InvalidRpiIpAddressError -> 422,
        # errors.py 전역 핸들러)을 수행한다.
        if "rpi_ip_address" in payload.model_fields_set:
            await data_db.update_home_rpi_ip_address(conn, home_id, payload.rpi_ip_address)
    home = await data_db.get_home(conn, home_id)
    return HomeResponse(**dict(home))
