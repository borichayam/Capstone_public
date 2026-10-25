"""RPi Agent Server — Backend의 스캔 트리거를 수신하는 내부 서버.

CLAUDE.md 5번 섹션: RPi와 Backend는 오직 JSON/HTTP로만 통신한다. 이 모듈은
generated/shared/, generated/api/의 Python 코드를 import하지 않는다.

인증 정책(고정, rpi_scanner.md 3번 섹션):
    GET  /health -> 인증 없음
    POST /scan   -> X-RPi-Internal-Token 헤더 필수 검증

POST /scan 처리 순서: 토큰 검증 -> target_scope 검증 -> scan_id 중복 확인 ->
스캔 실행(백그라운드, 즉시 202 반환).
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel

from . import scanner

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("safehome.rpi_scanner")

AGENT_VERSION = "0.1.0"

# ---------------------------------------------------------------------------
# 환경변수 (plan.md 9번 섹션 레지스트리) — 하드코딩하지 않는다.
# ---------------------------------------------------------------------------
RPI_INTERNAL_TOKEN = os.environ.get("RPI_INTERNAL_TOKEN", "")
FASTAPI_BASE_URL = os.environ.get("FASTAPI_BASE_URL", "")
IOT_INTERFACE = os.environ.get("RPI_IOT_INTERFACE", "wlan0")
_RETRY_ATTEMPTS = 3
_RETRY_BASE_DELAY_SECONDS = 2.0

# scan_id -> asyncio.Task, 동일 scan_id 중복 실행 방지용(rpi_scanner.md 3번 섹션).
_running_scans: dict[str, asyncio.Task] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not RPI_INTERNAL_TOKEN:
        logger.warning("startup_warning RPI_INTERNAL_TOKEN is not set — /scan will reject all requests")
    if not FASTAPI_BASE_URL:
        logger.warning("startup_warning FASTAPI_BASE_URL is not set — scan results cannot be delivered")
    logger.info("rpi_scanner_agent_started version=%s iface=%s", AGENT_VERSION, IOT_INTERFACE)
    yield


app = FastAPI(title="SafeHome RPi Scanner Agent", lifespan=lifespan)


class ScanRequest(BaseModel):
    scan_id: str
    target_scope: str
    active_probing_consent: bool = False


def _verify_internal_token(x_rpi_internal_token: str | None) -> None:
    if not RPI_INTERNAL_TOKEN or not x_rpi_internal_token or not hmac.compare_digest(
        x_rpi_internal_token, RPI_INTERNAL_TOKEN
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid or missing internal token")


@app.get("/health")
async def health() -> dict:
    """인증 불필요. 민감정보(토큰, 내부 IP 상세, 스캔 대상 목록)는 포함하지 않는다."""
    return {"status": "ok", "version": AGENT_VERSION}


@app.post("/scan", status_code=status.HTTP_202_ACCEPTED)
async def start_scan(
    payload: ScanRequest,
    x_rpi_internal_token: str | None = Header(default=None, alias="X-RPi-Internal-Token"),
) -> dict:
    # 1) 토큰 검증
    _verify_internal_token(x_rpi_internal_token)

    # 2) target_scope 검증 (rpi_scanner.md 3번 섹션 3중 검증)
    try:
        requested = ipaddress.ip_network(payload.target_scope, strict=False)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid target_scope CIDR")

    iface_network, _iface_ip = scanner.get_interface_network(IOT_INTERFACE)
    if iface_network is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{IOT_INTERFACE} has no usable IPv4 address right now",
        )
    if requested.prefixlen < iface_network.prefixlen:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="target_scope is broader than the connected subnet",
        )
    if not (requested == iface_network or requested.subnet_of(iface_network)):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="target_scope is not within the connected IoT subnet",
        )

    # 3) scan_id 중복 확인
    existing = _running_scans.get(payload.scan_id)
    if existing is not None and not existing.done():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="scan already running for this scan_id")

    # 4) 스캔 실행 — 즉시 202 반환, 실제 탐색은 백그라운드
    task = asyncio.create_task(
        _run_scan_background(payload.scan_id, str(requested), payload.active_probing_consent)
    )
    _running_scans[payload.scan_id] = task
    return {"accepted": True, "scan_id": payload.scan_id}


async def _report_progress(scan_id: str, stage: str) -> None:
    """진행 상황 보고 실패는 스캔을 중단시키지 않는다(rpi_scanner.md 9번 섹션)."""
    if not FASTAPI_BASE_URL:
        logger.warning("progress_report_skipped scan_id=%s stage=%s reason=no_base_url", scan_id, stage)
        return
    url = f"{FASTAPI_BASE_URL.rstrip('/')}/api/rpi/scan-progress"
    headers = {"X-RPi-Internal-Token": RPI_INTERNAL_TOKEN}
    body = {"scan_id": scan_id, "stage": stage}
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=body, headers=headers)
            if resp.status_code >= 400:
                logger.warning(
                    "progress_report_rejected scan_id=%s stage=%s status=%s", scan_id, stage, resp.status_code
                )
    except httpx.HTTPError:
        logger.warning("progress_report_failed scan_id=%s stage=%s", scan_id, stage, exc_info=True)


async def _submit_final_result(scan_id: str, devices: list[dict]) -> None:
    """최종 결과 전송. 전송 실패 시 제한된 횟수만 재시도하고 로컬에 저장하지 않는다."""
    if not FASTAPI_BASE_URL:
        logger.error("final_result_undeliverable scan_id=%s reason=no_base_url device_count=%d", scan_id, len(devices))
        return
    url = f"{FASTAPI_BASE_URL.rstrip('/')}/api/rpi/scan"
    headers = {"X-RPi-Internal-Token": RPI_INTERNAL_TOKEN}
    body = {"scan_id": scan_id, "devices": devices}

    delay = _RETRY_BASE_DELAY_SECONDS
    for attempt in range(1, _RETRY_ATTEMPTS + 1):
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, json=body, headers=headers)
            if resp.status_code < 400:
                logger.info("final_result_delivered scan_id=%s device_count=%d", scan_id, len(devices))
                return
            logger.warning(
                "final_result_rejected scan_id=%s status=%s attempt=%d body=%s",
                scan_id,
                resp.status_code,
                attempt,
                resp.text[:500],
            )
        except httpx.HTTPError:
            logger.warning("final_result_send_failed scan_id=%s attempt=%d", scan_id, attempt, exc_info=True)

        if attempt < _RETRY_ATTEMPTS:
            await asyncio.sleep(delay)
            delay *= 2

    logger.error("final_result_giving_up scan_id=%s device_count=%d — not persisted locally", scan_id, len(devices))


async def _run_scan_background(scan_id: str, target_scope: str, active_probing_consent: bool) -> None:
    try:
        # 1) check_network -> network_check
        await asyncio.to_thread(scanner.check_network, IOT_INTERFACE, target_scope)
        await _report_progress(scan_id, "network_check")

        # 2) discover_hosts -> device_discovery
        hosts = await asyncio.to_thread(scanner.discover_hosts, target_scope)
        await _report_progress(scan_id, "device_discovery")

        if not hosts:
            logger.info("scan_complete_no_hosts scan_id=%s target_scope=%s", scan_id, target_scope)
            await _submit_final_result(scan_id, [])
            return

        # 3) quick_port_scan + detailed_scan -> service_port_scan
        port_map = await asyncio.to_thread(scanner.quick_port_scan, hosts)
        detail_map = await asyncio.to_thread(scanner.detailed_scan, port_map)
        await _report_progress(scan_id, "service_port_scan")

        # 4/5/6/7) collect_tls / collect_auth_probe / build_device_result
        devices = []
        for host in hosts:
            device_result = await asyncio.to_thread(
                scanner.build_device_result,
                host,
                port_map.get(host, []),
                detail_map.get(host, {}),
                active_probing_consent,
            )
            devices.append(device_result)

        await _submit_final_result(scan_id, devices)

    except scanner.ScanError as exc:
        logger.error("scan_aborted scan_id=%s reason=%s", scan_id, exc)
    except Exception:
        logger.exception("scan_unexpected_error scan_id=%s", scan_id)
    finally:
        _running_scans.pop(scan_id, None)
