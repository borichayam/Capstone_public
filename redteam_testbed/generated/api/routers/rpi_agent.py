"""RPi Agent Router — RPi <-> Backend 내부 통신 + 사용자용 Agent 상태 조회.

`POST /api/rpi/scan-progress`, `POST /api/rpi/scan`은 `X-RPi-Internal-Token`으로만
인증한다(사용자 인증 아님). `GET /api/homes/{home_id}/agent-status`는 일반 사용자
엔드포인트로 소유권 검증을 거친다.

## analysis 모듈 호출 흐름 (backend_api.md 8번 섹션 "Scan" 흐름 구현)

RPi 결과 수신 → 기기별로 (1) DeviceInfo 변환 (2) 이전 open SecurityIssue 조회
(3) `analysis.analyze_device()` 호출 (4) 벤더 식별(`vendor_lookup.identify_device`)
(5) `data.save_scan_analysis_result()`로 단일 트랜잭션 저장 (6) 재검사 해결 판정
(`analysis.resolve_previous_issues()`) 후 `data.record_issue_resolution()`.

analysis가 아직 구현되지 않은 동안에는 `ServiceUnavailableError`가 발생하고,
그 경우 스캔은 `FAILED`로 전이한다(CLAUDE.md 8번 섹션: "analysis 실패 시
FAILED로 처리"와 동일하게 취급 — "모듈이 없음"도 "분석 실패"의 한 형태로 본다).
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

import aiosqlite
from fastapi import APIRouter, Depends, status

from generated.shared import db as data_db
from generated.shared.models import Confidence, DeviceType, IssueStatus, RiskLevel, ScanJobStatus, SecurityIssue

from ..dependencies import (
    RPI_HEALTH_POLL_INTERVAL_SECONDS,
    call_analyze_device,
    call_identify_device,
    call_resolve_previous_issues,
    get_conn,
    get_current_user,
    require_home,
    require_rpi_internal_token,
    rpi_result_to_device_info,
)
from ..errors import ApiError, ConflictError, NotFoundApiError
from ..schemas import (
    AgentStatusResponse,
    RpiScanProgressRequest,
    RpiScanResultRequest,
)

logger = logging.getLogger("safehome.api")

router = APIRouter(tags=["rpi"])

# rpi_agent_status가 이 시간(초) 안에 heartbeat를 받았으면 온라인으로 표시한다.
# uiux 표시용 파생값이며 별도 테이블/컬럼을 추가하지 않는다. reviewer NEEDS_FIXES
# 대응(plan.md 8-2): 실제 폴링 주기(`RPI_HEALTH_POLL_INTERVAL_SECONDS`)의 3배로
# 계산해, 폴링 간격이 바뀌어도 "최근성" 판정 기준이 자동으로 같이 움직이게 한다
# (고정값 하드코딩 금지 — 폴링 주기보다 짧으면 정상 폴링 중에도 offline으로
# 잘못 표시될 수 있어서다).
_AGENT_ONLINE_WINDOW_SECONDS = RPI_HEALTH_POLL_INTERVAL_SECONDS * 3


@router.post("/api/rpi/scan-progress", status_code=status.HTTP_202_ACCEPTED)
async def report_scan_progress(
    payload: RpiScanProgressRequest,
    _: None = Depends(require_rpi_internal_token),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> None:
    try:
        async with data_db.transaction(conn):
            await data_db.update_scan_stage(conn, payload.scan_id, payload.stage)
    except data_db.NotFoundError as exc:
        raise NotFoundApiError("scan not found") from exc
    return None


@router.post("/api/rpi/scan", status_code=status.HTTP_202_ACCEPTED)
async def submit_scan_result(
    payload: RpiScanResultRequest,
    _: None = Depends(require_rpi_internal_token),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> None:
    try:
        scan_job = await data_db.get_scan_job(conn, payload.scan_id)
    except data_db.NotFoundError as exc:
        raise NotFoundApiError("scan not found") from exc

    if ScanJobStatus(scan_job["status"]) != ScanJobStatus.RUNNING:
        # 이미 종료된 scan_id로 결과가 중복 도착한 경우 — 중복 저장을 막는다.
        raise ConflictError("scan is not in a running state")

    home_id = scan_job["home_id"]

    try:
        async with data_db.transaction(conn):
            await data_db.update_scan_stage(conn, payload.scan_id, "security_analysis")

        # 재검사 판정을 위해 이 Home의 현재 open 상태 Issue를 한 번에 조회해
        # 기기별로 메모리에서 필터링한다(data.py에 device_id 단건 조회 함수가
        # 없어 home 단위 조회 후 필터 — list_security_issues_for_home 재사용).
        open_issues_rows = await data_db.list_security_issues_for_home(
            conn, home_id, status=IssueStatus.OPEN
        )
        known_devices_by_mac = {
            d["mac"]: d for d in await data_db.get_devices(conn, home_id) if d["mac"]
        }

        for device_payload in payload.devices:
            device_info = rpi_result_to_device_info(device_payload)

            existing = known_devices_by_mac.get(device_payload.mac) if device_payload.mac else None
            device_type = DeviceType(existing["device_type"]) if existing else DeviceType.UNKNOWN

            async with data_db.transaction(conn):
                device_id = await data_db.upsert_device(
                    conn,
                    home_id,
                    device_payload.ip,
                    device_payload.mac,
                    device_payload.hostname,
                    device_type,
                )

            previous_open_issues = [
                _row_to_security_issue(r) for r in open_issues_rows if r["device_id"] == device_id
            ]

            analysis_result = await call_analyze_device(
                device_info,
                device_id=device_id,
                active_probing_consent=bool(scan_job["consent_snapshot"]),
                previous_open_issues=previous_open_issues,
            )

            vendor, model, firmware_version = await call_identify_device(device_info)
            async with data_db.transaction(conn):
                await data_db.update_device_identity(
                    conn, device_id, vendor=vendor, model=model, firmware_version=firmware_version
                )

                scan_result_id = await data_db.save_scan_analysis_result(
                    conn,
                    scan_id=payload.scan_id,
                    device_id=device_id,
                    device_info=analysis_result.device,
                    risk_items=analysis_result.risk_items,
                    security_issues=analysis_result.security_issues,
                    risk_score=analysis_result.risk_score,
                    risk_level=analysis_result.risk_level,
                    risk_calculation_version=analysis_result.risk_calculation_version,
                )

            if previous_open_issues:
                resolved_issue_ids = await call_resolve_previous_issues(
                    previous_open_issues, analysis_result.security_issues
                )
                redetected_ids = {
                    i.id
                    for i in previous_open_issues
                    if i.id not in resolved_issue_ids
                }
                async with data_db.transaction(conn):
                    for issue in previous_open_issues:
                        resolved = issue.id in resolved_issue_ids
                        await data_db.record_issue_resolution(
                            conn, issue.id, resolved, scan_result_id
                        )
                _ = redetected_ids  # 재탐지된 것은 unresolved 유지(별도 조치 없음)

        async with data_db.transaction(conn):
            await data_db.update_scan_stage(conn, payload.scan_id, "risk_calculation")
            await data_db.transition_scan_job_status(
                conn, payload.scan_id, ScanJobStatus.COMPLETED
            )
    except ApiError as exc:
        logger.warning("scan_analysis_failed scan_id=%s reason=%s", payload.scan_id, exc.detail)
        async with data_db.transaction(conn):
            await data_db.transition_scan_job_status(
                conn, payload.scan_id, ScanJobStatus.FAILED, error="analysis failed"
            )
        raise
    except Exception:
        logger.exception("scan_analysis_unexpected_error scan_id=%s", payload.scan_id)
        async with data_db.transaction(conn):
            await data_db.transition_scan_job_status(
                conn, payload.scan_id, ScanJobStatus.FAILED, error="internal analysis error"
            )
        raise

    return None


def _row_to_security_issue(row: aiosqlite.Row) -> SecurityIssue:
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


@router.get("/api/homes/{home_id}/agent-status", response_model=AgentStatusResponse)
async def get_agent_status(
    home_id: int,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> AgentStatusResponse:
    await require_home(home_id, user, conn)
    row = await data_db.get_rpi_agent_status(conn, home_id)
    if row is None:
        return AgentStatusResponse(
            home_id=home_id, ip_address=None, last_heartbeat_at=None, agent_version=None, online=False
        )
    online = False
    if row["last_heartbeat_at"]:
        last = datetime.fromisoformat(row["last_heartbeat_at"])
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        online = (datetime.now(timezone.utc) - last).total_seconds() <= _AGENT_ONLINE_WINDOW_SECONDS
    return AgentStatusResponse(
        home_id=home_id,
        ip_address=row["ip_address"],
        last_heartbeat_at=row["last_heartbeat_at"],
        agent_version=row["agent_version"],
        online=online,
    )
