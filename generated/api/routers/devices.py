"""Devices Router — 기기 목록/수동 등록/상세/이름 변경/8항목 채점 상세."""

from __future__ import annotations

import aiosqlite
from fastapi import APIRouter, Depends, Query, status

from generated.shared import db as data_db
from generated.shared.models import DeviceType, RiskLevel

from ..dependencies import get_conn, get_current_user, require_device, require_home
from ..schemas import (
    DeviceCreateRequest,
    DeviceResponse,
    DeviceRiskItemsResponse,
    DeviceUpdateRequest,
    RiskAssessmentResponse,
    RiskItemResponse,
    compute_display_level,
    compute_display_score,
)

router = APIRouter(tags=["devices"])


async def _build_risk_assessment_response(
    conn: aiosqlite.Connection, device_id: int
) -> RiskAssessmentResponse | None:
    row = await data_db.get_latest_risk_assessment(conn, device_id)
    if row is None:
        return None
    level = RiskLevel(row["risk_level"])
    return RiskAssessmentResponse(
        device_id=row["device_id"],
        scan_result_id=row["scan_result_id"],
        risk_score=row["risk_score"],
        risk_level=level,
        display_score=compute_display_score(row["risk_score"]),
        display_level=compute_display_level(level),
        risk_calculation_version=row["risk_calculation_version"],
        assessed_at=row["assessed_at"],
    )


async def _build_device_response(conn: aiosqlite.Connection, device_row: aiosqlite.Row) -> DeviceResponse:
    latest_risk = await _build_risk_assessment_response(conn, device_row["id"])
    return DeviceResponse(**dict(device_row), latest_risk=latest_risk)


@router.get("/api/homes/{home_id}/devices", response_model=list[DeviceResponse])
async def list_devices(
    home_id: int,
    search: str | None = Query(default=None),
    device_type: DeviceType | None = Query(default=None),
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> list[DeviceResponse]:
    await require_home(home_id, user, conn)
    rows = await data_db.get_devices(conn, home_id, search=search, device_type=device_type)
    return [await _build_device_response(conn, r) for r in rows]


@router.post(
    "/api/homes/{home_id}/devices",
    response_model=DeviceResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_device(
    home_id: int,
    payload: DeviceCreateRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> DeviceResponse:
    await require_home(home_id, user, conn)
    async with data_db.transaction(conn):
        device_id = await data_db.upsert_device(
            conn, home_id, payload.ip, payload.mac, payload.hostname, payload.device_type
        )
        if payload.display_name:
            await data_db.update_device_display_name(conn, device_id, payload.display_name)
    device = await data_db.get_device(conn, device_id)
    return await _build_device_response(conn, device)


@router.get("/api/devices/{device_id}", response_model=DeviceResponse)
async def get_device_detail(
    device_id: int,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> DeviceResponse:
    device, _home = await require_device(device_id, user, conn)
    return await _build_device_response(conn, device)


@router.patch("/api/devices/{device_id}", response_model=DeviceResponse)
async def update_device(
    device_id: int,
    payload: DeviceUpdateRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> DeviceResponse:
    await require_device(device_id, user, conn)
    async with data_db.transaction(conn):
        await data_db.update_device_display_name(conn, device_id, payload.display_name)
    device = await data_db.get_device(conn, device_id)
    return await _build_device_response(conn, device)


@router.get("/api/devices/{device_id}/risk-items", response_model=DeviceRiskItemsResponse)
async def get_device_risk_items(
    device_id: int,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> DeviceRiskItemsResponse:
    await require_device(device_id, user, conn)
    latest_risk = await _build_risk_assessment_response(conn, device_id)
    if latest_risk is None:
        return DeviceRiskItemsResponse(device_id=device_id, risk_items=[], latest_risk=None)
    rows = await data_db.get_risk_items(conn, latest_risk.scan_result_id)
    items = [
        RiskItemResponse(
            item_number=r["item_number"],
            raw_value=r["raw_value"],
            confidence=r["confidence"],
            scoring_rule_version=r["scoring_rule_version"],
            computed_at=r["computed_at"],
        )
        for r in rows
    ]
    return DeviceRiskItemsResponse(device_id=device_id, risk_items=items, latest_risk=latest_risk)
