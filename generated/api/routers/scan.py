"""Scan Router — 스캔 시작/조회/이력/취소.

backend_api.md 7번 섹션(Scan Lifecycle)과 Orchestrator 결정 사항을 구현한다.

- target_scope는 사용자가 입력하지 않는다. Home에 연결된 RPi의
  `rpi_agent_status.ip_address`에서 /24로 자동 유도한다(Orchestrator 결정 1).
  RPi가 한 번도 연결되지 않아 IP가 없으면 409로 거부한다.
- `status`가 RUNNING인 채로 `started_at` 이후 `SCAN_RUNNING_TIMEOUT_MINUTES`
  (기본 15분)를 넘기면 조회 시점에 지연 평가(lazy check)로 FAILED 전이한다
  (Orchestrator 결정 2 — 별도 스케줄러 없이 GET 조회 시점에 검사하는 방식을
  택했다. 이유: 이 프로젝트 규모에서 스캔 상태를 실제로 관찰하는 경로는
  프론트가 폴링하는 GET /api/scans/{scan_id}뿐이라, 그 경로에서 검사해도
  "무기한 RUNNING 방치"를 막는 목적을 동일하게 달성하면서 별도 백그라운드
  스케줄러 프로세스/의존성을 추가하지 않아도 된다).
"""

from __future__ import annotations

from datetime import datetime, timezone

import aiosqlite
from fastapi import APIRouter, Depends, status

from generated.shared import db as data_db
from generated.shared.models import ScanJobStatus

from ..dependencies import (
    SCAN_RUNNING_TIMEOUT_MINUTES,
    derive_target_scope_from_rpi_ip,
    get_conn,
    get_current_user,
    require_home,
    trigger_rpi_scan,
)
from ..errors import ConflictError, NotFoundApiError
from ..schemas import ScanListResponse, ScanResponse, ScanStartRequest

router = APIRouter(tags=["scan"])


def _to_response(row: aiosqlite.Row) -> ScanResponse:
    return ScanResponse(**dict(row))


async def _apply_running_timeout_if_needed(
    conn: aiosqlite.Connection, row: aiosqlite.Row
) -> aiosqlite.Row:
    if ScanJobStatus(row["status"]) != ScanJobStatus.RUNNING or row["started_at"] is None:
        return row
    started_at = datetime.fromisoformat(row["started_at"])
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=timezone.utc)
    elapsed_minutes = (datetime.now(timezone.utc) - started_at).total_seconds() / 60
    if elapsed_minutes <= SCAN_RUNNING_TIMEOUT_MINUTES:
        return row
    async with data_db.transaction(conn):
        await data_db.transition_scan_job_status(
            conn, row["scan_id"], ScanJobStatus.FAILED, error="scan timed out"
        )
    return await data_db.get_scan_job(conn, row["scan_id"])


async def _require_scan_job_owned(
    scan_id: str, user: aiosqlite.Row, conn: aiosqlite.Connection
) -> aiosqlite.Row:
    try:
        scan_job = await data_db.get_scan_job(conn, scan_id)
    except data_db.NotFoundError as exc:
        raise NotFoundApiError("scan not found") from exc
    await require_home(scan_job["home_id"], user, conn)
    return scan_job


@router.post(
    "/api/homes/{home_id}/scans", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED
)
async def start_scan(
    home_id: int,
    payload: ScanStartRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> ScanResponse:
    home = await require_home(home_id, user, conn)

    existing_jobs = await data_db.list_scan_jobs_by_home(conn, home_id)
    if any(j["status"] in (ScanJobStatus.QUEUED.value, ScanJobStatus.RUNNING.value) for j in existing_jobs):
        raise ConflictError("a scan is already in progress for this home")

    agent_status = await data_db.get_rpi_agent_status(conn, home_id)
    if agent_status is None or not agent_status["ip_address"]:
        raise ConflictError(
            "no RPi agent is registered for this home yet — connect the RPi agent first"
        )
    target_scope = derive_target_scope_from_rpi_ip(agent_status["ip_address"])

    async with data_db.transaction(conn):
        scan_id = await data_db.create_scan_job(
            conn,
            home_id=home_id,
            requested_by=user["id"],
            target_scope=target_scope,
            consent_snapshot=bool(home["active_probing_consent"]),
        )
        await data_db.transition_scan_job_status(conn, scan_id, ScanJobStatus.RUNNING)

    try:
        await trigger_rpi_scan(
            agent_status["ip_address"],
            scan_id=scan_id,
            target_scope=target_scope,
            active_probing_consent=bool(home["active_probing_consent"]),
        )
    except Exception as exc:  # noqa: BLE001 — 실패 시 반드시 FAILED로 남겨야 한다.
        async with data_db.transaction(conn):
            await data_db.transition_scan_job_status(
                conn, scan_id, ScanJobStatus.FAILED, error="failed to start scan on RPi agent"
            )
        raise

    scan_job = await data_db.get_scan_job(conn, scan_id)
    return _to_response(scan_job)


@router.get("/api/scans/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: str,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> ScanResponse:
    scan_job = await _require_scan_job_owned(scan_id, user, conn)
    scan_job = await _apply_running_timeout_if_needed(conn, scan_job)
    return _to_response(scan_job)


@router.get("/api/homes/{home_id}/scans", response_model=ScanListResponse)
async def list_home_scans(
    home_id: int,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> ScanListResponse:
    await require_home(home_id, user, conn)
    rows = await data_db.list_scan_jobs_by_home(conn, home_id)
    checked = [await _apply_running_timeout_if_needed(conn, r) for r in rows]
    return ScanListResponse(scans=[_to_response(r) for r in checked])


@router.post("/api/scans/{scan_id}/cancel", response_model=ScanResponse)
async def cancel_scan(
    scan_id: str,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> ScanResponse:
    """acceptance_criteria.md 3번 섹션이 요구하는 취소 흐름 — plan.md 4번 섹션
    표에는 별도로 나열되지 않았지만, ScanJobStatus.CANCELLED 전이는 이미
    models.py/db.py에 정의되어 있어 이를 노출하는 엔드포인트가 필요하다
    (gap으로 보고, models.py/schemas.py 재정의 없이 기존 전이만 노출).
    """
    scan_job = await _require_scan_job_owned(scan_id, user, conn)
    async with data_db.transaction(conn):
        await data_db.transition_scan_job_status(conn, scan_id, ScanJobStatus.CANCELLED)
    scan_job = await data_db.get_scan_job(conn, scan_id)
    return _to_response(scan_job)
