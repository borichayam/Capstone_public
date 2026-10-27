"""SafeHome Backend API — 인증/세션, DB 커넥션, Ownership 검증, 타 Agent 호출 어댑터.

backend_api.md 5번 섹션(인증/권한), 6번 섹션(RPi 내부 인증), 8번 섹션(Agent 연결)을
구현한다. 이 파일은 HTTP DTO를 재정의하지 않는다(DTO는 schemas.py에만 있다) —
여기 있는 것은 FastAPI Dependency와, 아직 존재하지 않는 analysis/guide/chatbot
모듈을 호출하는 얇은 어댑터뿐이다.

## 환경변수

`generated/plan.md` 9번 섹션 레지스트리에 등록된 값 + backend_api가 이번
구현에서 새로 필요해 추가한 값(JWT_SECRET/RPI_INTERNAL_TOKEN 외 나머지는
개발 편의를 위한 기본값을 두되, 운영 배포 시에는 반드시 명시적으로
설정해야 한다는 경고를 기동 시 로그로 남긴다 — 절대 하드코딩된 값을
운영에 그대로 쓰면 안 된다는 점을 코드 주석과 로그로 남겨둔다).
"""

from __future__ import annotations

import ipaddress
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator

import aiosqlite
import bcrypt
import httpx
import jwt
from fastapi import Depends, Header
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from generated.shared import db as data_db
from generated.shared.models import (
    ActionStep,
    AuthProbeMethod,
    DeviceInfo,
    PortInfo,
    SecurityIssue,
    ServiceInfo,
    TlsInfo,
    AuthProbeResult as DomainAuthProbeResult,
)

from .errors import (
    BadRequestError,
    ConflictError,
    NotFoundApiError,
    ServiceUnavailableError,
    UnauthorizedError,
    UpstreamUnavailableError,
)

logger = logging.getLogger("safehome.api")

# ---------------------------------------------------------------------------
# 환경변수 / 설정
# ---------------------------------------------------------------------------

_DEV_JWT_SECRET_PLACEHOLDER = "dev-insecure-secret-change-me"
_DEV_RPI_TOKEN_PLACEHOLDER = "dev-insecure-rpi-token-change-me"


def _warn_if_dev_default(env_name: str, value: str, placeholder: str) -> None:
    if value == placeholder:
        logger.warning(
            "%s is using an insecure development default — set a real value via "
            "environment variable before deploying.",
            env_name,
        )


JWT_SECRET = os.environ.get("JWT_SECRET", _DEV_JWT_SECRET_PLACEHOLDER)
_warn_if_dev_default("JWT_SECRET", JWT_SECRET, _DEV_JWT_SECRET_PLACEHOLDER)
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.environ.get("JWT_EXPIRE_MINUTES", "30"))
JWT_REMEMBER_EXPIRE_MINUTES = int(os.environ.get("JWT_REMEMBER_EXPIRE_MINUTES", str(60 * 24 * 30)))

RPI_INTERNAL_TOKEN = os.environ.get("RPI_INTERNAL_TOKEN", _DEV_RPI_TOKEN_PLACEHOLDER)
_warn_if_dev_default("RPI_INTERNAL_TOKEN", RPI_INTERNAL_TOKEN, _DEV_RPI_TOKEN_PLACEHOLDER)

# NEW(backend_api가 이번 구현에서 도입 — plan.md 9번 환경변수 레지스트리에 반영 필요):
RPI_AGENT_SCHEME = os.environ.get("RPI_AGENT_SCHEME", "http")
RPI_AGENT_PORT = int(os.environ.get("RPI_AGENT_PORT", "8088"))
RPI_HTTP_TIMEOUT_SECONDS = float(os.environ.get("RPI_HTTP_TIMEOUT_SECONDS", "5"))
SCAN_RUNNING_TIMEOUT_MINUTES = int(os.environ.get("SCAN_RUNNING_TIMEOUT_MINUTES", "15"))
CORS_ALLOWED_ORIGINS = os.environ.get("CORS_ALLOWED_ORIGINS", "*")
# plan.md 8-2(해결됨): Backend가 Home에 등록된 rpi_ip_address로 /health를 주기
# 폴링하는 간격(초). plan.md 9번 환경변수 레지스트리에 등록됨.
RPI_HEALTH_POLL_INTERVAL_SECONDS = float(os.environ.get("RPI_HEALTH_POLL_INTERVAL_SECONDS", "30"))


# ---------------------------------------------------------------------------
# 비밀번호 해시 (bcrypt) — 평문 저장 금지
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        # 해시 포맷이 깨진 경우도 "인증 실패"로만 취급한다(내부 상세 노출 금지).
        return False


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------


def create_access_token(user_id: int, *, remember_me: bool) -> tuple[str, int]:
    """반환값: (token, expires_in_seconds). remember_me 분기(backend_api.md 5번 섹션)."""
    expire_minutes = JWT_REMEMBER_EXPIRE_MINUTES if remember_me else JWT_EXPIRE_MINUTES
    now = datetime.now(timezone.utc)
    expire_at = now + timedelta(minutes=expire_minutes)
    payload = {"sub": str(user_id), "iat": int(now.timestamp()), "exp": int(expire_at.timestamp())}
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token, expire_minutes * 60


def decode_access_token(token: str) -> int:
    """유효하면 user_id(int)를 반환하고, 아니면 UnauthorizedError를 던진다."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError as exc:
        raise UnauthorizedError("token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise UnauthorizedError("invalid token") from exc
    try:
        return int(payload["sub"])
    except (KeyError, ValueError, TypeError) as exc:
        raise UnauthorizedError("invalid token") from exc


# ---------------------------------------------------------------------------
# DB 커넥션 Dependency
# ---------------------------------------------------------------------------


async def get_conn() -> AsyncIterator[aiosqlite.Connection]:
    async with data_db.get_connection() as conn:
        yield conn


# ---------------------------------------------------------------------------
# 인증 Dependency
# ---------------------------------------------------------------------------

_bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> aiosqlite.Row:
    if credentials is None or not credentials.credentials:
        raise UnauthorizedError("authentication required")
    user_id = decode_access_token(credentials.credentials)
    user = await data_db.get_user_by_id(conn, user_id)
    if user is None or user["deleted_at"] is not None:
        raise UnauthorizedError("authentication required")
    return user


async def require_rpi_internal_token(
    x_rpi_internal_token: str | None = Header(default=None, alias="X-RPi-Internal-Token"),
) -> None:
    """RPi -> Backend 내부 엔드포인트 전용(backend_api.md 6번 섹션).

    토큰 값 자체를 로그에 남기지 않는다. 상수시간 비교로 타이밍 공격을 줄인다.
    """
    import hmac

    if not x_rpi_internal_token or not hmac.compare_digest(
        x_rpi_internal_token, RPI_INTERNAL_TOKEN
    ):
        raise UnauthorizedError("invalid or missing internal token")


# ---------------------------------------------------------------------------
# Ownership 검증 체인 (User -> Home -> Device -> SecurityIssue/ActionStep/ScanResult)
# ---------------------------------------------------------------------------


async def require_home(
    home_id: int, user: aiosqlite.Row, conn: aiosqlite.Connection
) -> aiosqlite.Row:
    home = await data_db.get_home(conn, home_id)
    if home is None or home["owner_user_id"] != user["id"]:
        # 다른 사용자에게 존재 여부 자체를 알려주지 않기 위해 404로 통일한다.
        raise NotFoundApiError("home not found")
    return home


async def require_device(
    device_id: int, user: aiosqlite.Row, conn: aiosqlite.Connection
) -> tuple[aiosqlite.Row, aiosqlite.Row]:
    device = await data_db.get_device(conn, device_id)
    if device is None:
        raise NotFoundApiError("device not found")
    home = await data_db.get_home(conn, device["home_id"])
    if home is None or home["owner_user_id"] != user["id"]:
        raise NotFoundApiError("device not found")
    return device, home


async def require_issue(
    issue_id: str, user: aiosqlite.Row, conn: aiosqlite.Connection
) -> tuple[aiosqlite.Row, aiosqlite.Row, aiosqlite.Row]:
    issue = await data_db.get_security_issue(conn, issue_id)
    if issue is None:
        raise NotFoundApiError("security issue not found")
    device, home = await require_device(issue["device_id"], user, conn)
    return issue, device, home


async def get_action_step_by_id(
    conn: aiosqlite.Connection, step_id: int
) -> aiosqlite.Row | None:
    """data.py에 단건 조회 함수가 없어 backend_api가 최소한의 조회만 직접 수행한다.

    GAP(→ data Agent): `get_action_steps(issue_id)`(복수)만 있고 단건
    `get_action_step(step_id)`가 없다. ownership 체인 검증(step -> issue ->
    device -> home)에 단건 조회가 필요해 여기서 파라미터 바인딩된 조회만
    직접 실행한다 — 스키마나 커넥션 관리 방식을 새로 만들지 않는다.
    """
    cur = await conn.execute("SELECT * FROM action_steps WHERE id = ?", (step_id,))
    return await cur.fetchone()


async def require_action_step(
    step_id: int, user: aiosqlite.Row, conn: aiosqlite.Connection
) -> tuple[aiosqlite.Row, aiosqlite.Row, aiosqlite.Row, aiosqlite.Row]:
    step = await get_action_step_by_id(conn, step_id)
    if step is None:
        raise NotFoundApiError("action step not found")
    issue, device, home = await require_issue(step["issue_id"], user, conn)
    return step, issue, device, home


# ---------------------------------------------------------------------------
# GAP(→ data Agent): db.py에 없는 단일 필드 업데이트 헬퍼
#
# 아래 세 함수는 새 테이블/컬럼을 만들지 않고 기존 스키마의 단일 컬럼만
# 사용자 자신의 row에 한해(WHERE로 소유자 조건 포함) 갱신한다. 정식으로는
# `generated/shared/db.py`가 흡수해야 할 헬퍼들이라 backend_api 최종 보고에
# gap으로 남긴다 — Domain Model/스키마 자체를 바꾸는 게 아니므로 계약 게이트
# 대상은 아니다.
# ---------------------------------------------------------------------------


async def update_user_password_hash(
    conn: aiosqlite.Connection, user_id: int, password_hash: str
) -> None:
    await conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id)
    )


async def update_user_timezone(conn: aiosqlite.Connection, user_id: int, tz: str) -> None:
    await conn.execute("UPDATE users SET timezone = ? WHERE id = ?", (tz, user_id))


async def update_notification_settings(
    conn: aiosqlite.Connection, user_id: int, fields: dict[str, bool]
) -> None:
    if not fields:
        return
    allowed = {
        "notify_high_risk_found",
        "notify_new_device",
        "notify_scan_completed",
        "notify_rpi_agent_status",
    }
    set_clauses = []
    params: list[Any] = []
    for key, value in fields.items():
        if key not in allowed:
            continue
        set_clauses.append(f"{key} = ?")
        params.append(value)
    if not set_clauses:
        return
    params.append(user_id)
    await conn.execute(
        f"UPDATE notification_settings SET {', '.join(set_clauses)} WHERE user_id = ?",
        params,
    )


async def update_home_name(conn: aiosqlite.Connection, home_id: int, name: str) -> None:
    await conn.execute("UPDATE homes SET name = ? WHERE id = ?", (name, home_id))


# ---------------------------------------------------------------------------
# target_scope 검증/유도 (backend_api.md 11번 섹션 + Orchestrator 결정 1번)
# ---------------------------------------------------------------------------


def derive_target_scope_from_rpi_ip(rpi_ip: str) -> str:
    """Home에 연결된 RPi의 IP로부터 /24 target_scope를 유도한다.

    ipaddress.ip_network()로만 검증하고(정규식 금지, backend_api.md 11번 섹션),
    유도한 뒤에도 과도하게 넓은 prefix가 아닌지(< /24) 재확인한다. RPi 쪽의
    3중 검증(rpi_scanner.md 3번 섹션)이 최종 방어선으로 남아있지만, Backend도
    자체적으로 방어한다.
    """
    try:
        ip_obj = ipaddress.ip_address(rpi_ip)
    except ValueError as exc:
        raise BadRequestError("registered RPi IP address is invalid") from exc
    network = ipaddress.ip_network(f"{ip_obj}/24", strict=False)
    if network.prefixlen < 24:
        raise BadRequestError("derived scan target_scope is too broad")
    return str(network)


def validate_target_scope(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise BadRequestError("target_scope is not a valid CIDR") from exc
    if network.prefixlen < 24:
        raise BadRequestError("target_scope is broader than the allowed /24")
    return network


# ---------------------------------------------------------------------------
# RpiDeviceResult(HTTP DTO) -> DeviceInfo(Domain Model) 변환
# ---------------------------------------------------------------------------


def rpi_result_to_device_info(payload: "RpiDeviceResult") -> DeviceInfo:  # noqa: F821 (schemas 순환 회피용 문자열 힌트)
    ports = [PortInfo(port=p.port, protocol=p.protocol, state=p.state) for p in payload.ports]
    services = [
        ServiceInfo(
            port=s.port,
            service_name=s.service_name,
            product=s.product,
            version=s.version,
            raw_banner=s.raw_banner,
        )
        for s in payload.services
    ]
    tls = [
        TlsInfo(
            port=t.port,
            tls_version=t.tls_version,
            cipher_suites=list(t.cipher_suites),
            cert_subject_cn=t.cert_subject_cn,
            cert_issuer=t.cert_issuer,
            cert_valid_from=t.cert_valid_from,
            cert_valid_to=t.cert_valid_to,
            hostname_match=t.hostname_match,
        )
        for t in payload.tls
    ]
    auth_probe = DomainAuthProbeResult(
        method=AuthProbeMethod(payload.auth_probe.method),
        raw_result=payload.auth_probe.raw_result,
    )
    return DeviceInfo(
        ip=payload.ip,
        mac=payload.mac,
        hostname=payload.hostname,
        ports=ports,
        services=services,
        os_fingerprint=payload.os_fingerprint,
        os_cpe=payload.os_cpe,
        tls=tls,
        nse_findings=list(payload.nse_findings),
        auth_probe=auth_probe,
        scan_time=payload.scan_time,
    )


# ---------------------------------------------------------------------------
# 타 Agent(analysis/guide/chatbot) 호출 어댑터
#
# analysis/guide/chatbot은 아직 구현되지 않았다(이후 Phase). 여기서는 지연
# import(함수 내부 import)로 감싸 모듈이 없어도 backend_api 자체는 정상
# import/기동되게 하고, 실제 호출 시점에만 ServiceUnavailableError로
# 안전하게 실패하도록 한다. 아래 시그니처는 backend_api가 "이렇게 존재할
# 것"이라고 가정한 것이며, 최종 보고서에 명시해 해당 Agent가 이 모양대로
# 구현하거나, 다르게 구현할 경우 이 파일을 갱신해야 한다.
# ---------------------------------------------------------------------------


async def call_analyze_device(
    device_info: DeviceInfo,
    *,
    device_id: int,
    active_probing_consent: bool,
    previous_open_issues: list[SecurityIssue],
) -> Any:
    """가정 시그니처:

    generated/analyzer/vuln_analyzer.py::analyze_device(
        device_info: DeviceInfo, *, device_id: int,
        active_probing_consent: bool,
        previous_open_issues: list[SecurityIssue],
    ) -> AnalysisResult
    """
    try:
        from generated.analyzer.vuln_analyzer import analyze_device  # type: ignore
    except ImportError as exc:
        raise ServiceUnavailableError("analysis service unavailable") from exc
    return await _maybe_await(
        analyze_device(
            device_info,
            device_id=device_id,
            active_probing_consent=active_probing_consent,
            previous_open_issues=previous_open_issues,
        )
    )


async def call_resolve_previous_issues(
    previous_open_issues: list[SecurityIssue], new_security_issues: list[SecurityIssue]
) -> list[str]:
    """가정 시그니처:

    generated/analyzer/vuln_analyzer.py::resolve_previous_issues(
        previous_open_issues: list[SecurityIssue],
        new_security_issues: list[SecurityIssue],
    ) -> list[str]   # 재탐지되지 않아 resolved=True로 처리할 issue_id 목록

    동일성 키는 analysis.md 11번 섹션: (device_id, item_number, affected_port,
    affected_service) 완전 일치.
    """
    try:
        from generated.analyzer.vuln_analyzer import resolve_previous_issues  # type: ignore
    except ImportError as exc:
        raise ServiceUnavailableError("analysis service unavailable") from exc
    return await _maybe_await(resolve_previous_issues(previous_open_issues, new_security_issues))


async def call_identify_device(device_info: DeviceInfo) -> tuple[str | None, str | None, str | None]:
    """가정 시그니처:

    generated/analyzer/vendor_lookup.py::identify_device(device_info: DeviceInfo)
        -> tuple[vendor: str | None, model: str | None, firmware_version: str | None]
    """
    try:
        from generated.analyzer.vendor_lookup import identify_device  # type: ignore
    except ImportError as exc:
        raise ServiceUnavailableError("analysis service unavailable") from exc
    return await _maybe_await(identify_device(device_info))


async def call_build_action_plan(
    issue: SecurityIssue,
    *,
    device_vendor: str | None,
    device_model: str | None,
    device_type: str,
    related_issues: list[SecurityIssue],
) -> list[ActionStep]:
    """가정 시그니처:

    generated/guide/action_plan.py::build_action_plan(
        issue: SecurityIssue, *, device_vendor: str | None,
        device_model: str | None, device_type: str,
        related_issues: list[SecurityIssue],
    ) -> list[ActionStep]
    """
    try:
        from generated.guide.action_plan import build_action_plan  # type: ignore
    except ImportError as exc:
        raise ServiceUnavailableError("guide service unavailable") from exc
    return await _maybe_await(
        build_action_plan(
            issue,
            device_vendor=device_vendor,
            device_model=device_model,
            device_type=device_type,
            related_issues=related_issues,
        )
    )


async def call_stream_chat_response(
    *,
    user_id: int,
    message: str,
    device_id: int | None,
    device_context: dict | None,
    issue_id: str | None,
    issue_context: dict | None,
    step_id: int | None,
    step_context: dict | None,
):
    """가정 시그니처:

    generated/chatbot/chatbot.py::stream_chat_response(
        *, user_id: int, message: str,
        device_id: int | None, device_context: dict | None,
        issue_id: str | None, issue_context: dict | None,
        step_id: int | None, step_context: dict | None,
    ) -> AsyncIterator[str]   # 완성된 SSE "data: ...\n\n" 청크, 종료는 "data: [DONE]\n\n"

    Context 격리(같은 device_id는 세션 동안 유지, 다른 device_id는 별개
    대화)는 chatbot.md 4번 섹션에 따라 chatbot 자신이 (user_id, device_id)
    키로 관리한다 — backend_api는 검증된 id/컨텍스트만 넘긴다.
    """
    try:
        from generated.chatbot.chatbot import stream_chat_response  # type: ignore
    except ImportError as exc:
        raise ServiceUnavailableError("chatbot service unavailable") from exc
    return stream_chat_response(
        user_id=user_id,
        message=message,
        device_id=device_id,
        device_context=device_context,
        issue_id=issue_id,
        issue_context=issue_context,
        step_id=step_id,
        step_context=step_context,
    )


async def call_clear_chat_context(*, user_id: int, device_id: int | None) -> None:
    """가정 시그니처:

    generated/chatbot/chatbot.py::clear_context(*, user_id: int, device_id: int | None) -> None

    chatbot 모듈이 아직 없어도(또는 해당 컨텍스트가 이미 없어도) 삭제 요청
    자체는 멱등하게 성공 처리한다(204) — 없는 것을 지우는 것은 안전한 no-op.
    """
    try:
        from generated.chatbot.chatbot import clear_context  # type: ignore
    except ImportError:
        return
    await _maybe_await(clear_context(user_id=user_id, device_id=device_id))


async def _maybe_await(value: Any) -> Any:
    if hasattr(value, "__await__"):
        return await value
    return value


# ---------------------------------------------------------------------------
# RPi 호출 (Backend -> RPi)
# ---------------------------------------------------------------------------


_RPI_ALLOWED_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _ensure_rpi_destination_allowed(rpi_ip: str) -> None:
    """Internal-token-bearing requests may only target a private (RFC1918) IPv4 host."""
    try:
        ip_obj = ipaddress.ip_address(rpi_ip)
    except ValueError as exc:
        raise BadRequestError("registered RPi IP address is invalid") from exc
    if ip_obj.version != 4 or not any(ip_obj in net for net in _RPI_ALLOWED_NETWORKS):
        raise BadRequestError("registered RPi IP address is not an allowed private address")


def build_rpi_base_url(rpi_ip: str) -> str:
    _ensure_rpi_destination_allowed(rpi_ip)
    return f"{RPI_AGENT_SCHEME}://{rpi_ip}:{RPI_AGENT_PORT}"


async def trigger_rpi_scan(
    rpi_ip: str, *, scan_id: str, target_scope: str, active_probing_consent: bool
) -> None:
    """rpi_scanner.md 3번 섹션의 `POST /scan` 계약과 일치해야 한다.

    RPi는 202를 즉시 반환하고 실제 탐색은 백그라운드로 넘긴다 — 이 함수는
    트리거 호출 자체의 성공/실패만 판단한다. 실패하면 UpstreamUnavailableError.
    """
    url = f"{build_rpi_base_url(rpi_ip)}/scan"
    body = {
        "scan_id": scan_id,
        "target_scope": target_scope,
        "active_probing_consent": active_probing_consent,
    }
    headers = {"X-RPi-Internal-Token": RPI_INTERNAL_TOKEN}
    try:
        async with httpx.AsyncClient(timeout=RPI_HTTP_TIMEOUT_SECONDS) as client:
            resp = await client.post(url, json=body, headers=headers)
    except httpx.HTTPError as exc:
        logger.warning("rpi_trigger_failed scan_id=%s error=%s", scan_id, type(exc).__name__)
        raise UpstreamUnavailableError("could not reach RPi scanner") from exc
    if resp.status_code == 409:
        raise ConflictError("a scan is already running on the RPi for this scan_id")
    if resp.status_code == 400:
        raise BadRequestError("RPi rejected the scan target_scope")
    if resp.status_code >= 400:
        raise UpstreamUnavailableError("RPi scanner returned an error")


# ---------------------------------------------------------------------------
# RPi Health Polling (plan.md 8-2 해결안, main.py의 백그라운드 태스크가 사용)
#
# GAP(→ data Agent): db.py에는 "이 Home의 rpi_ip_address" 단건 조회/갱신
# 함수(get_home/update_home_rpi_ip_address)만 있고, "rpi_ip_address가 설정된
# 모든 Home"을 한 번에 나열하는 함수는 없다. 새 테이블/컬럼을 만들지 않고
# 기존 homes 테이블의 단일 컬럼만 읽는 조회라 backend_api가 최소한의
# 파라미터 없는 SELECT를 직접 실행한다(dependencies.py 상단 `get_action_step_by_id`와
# 동일한 GAP 처리 패턴) — Domain Model/스키마 자체를 바꾸는 게 아니므로 계약
# 게이트 대상은 아니다.
# ---------------------------------------------------------------------------


async def list_homes_with_rpi_ip_address(conn: aiosqlite.Connection) -> list[aiosqlite.Row]:
    """`rpi_ip_address`가 설정된 모든 Home을 반환한다(폴링 대상 목록).

    사용자 범위(ownership) 필터가 없는 시스템 전역 조회다 — 이 함수는 백그라운드
    폴링 태스크에서만 쓰이고, 사용자 요청 경로에서는 절대 쓰지 않는다.
    """
    cur = await conn.execute(
        "SELECT id, rpi_ip_address FROM homes WHERE rpi_ip_address IS NOT NULL"
    )
    return await cur.fetchall()


async def fetch_rpi_health_version(rpi_ip: str) -> str | None:
    """`GET {scheme}://{rpi_ip}:{RPI_AGENT_PORT}/health`를 호출해 version을 반환한다.

    실패(타임아웃/커넥션 에러/비정상 상태코드/파싱 실패)하면 예외를 그대로
    던진다 — 호출자(폴링 루프)가 Home 단위로 잡아서 넘어가야 한다(개별 Home
    실패가 다른 Home/다음 주기에 영향을 주면 안 된다는 요구사항).
    """
    url = f"{build_rpi_base_url(rpi_ip)}/health"
    async with httpx.AsyncClient(timeout=RPI_HTTP_TIMEOUT_SECONDS) as client:
        resp = await client.get(url)
    resp.raise_for_status()
    body = resp.json()
    if not isinstance(body, dict):
        raise ValueError("unexpected /health response shape")
    version = body.get("version")
    return str(version) if version is not None else None


async def poll_rpi_health_once() -> None:
    """등록된 모든 Home의 RPi `/health`를 한 차례 폴링하고 `rpi_agent_status`를 갱신한다.

    개별 Home 호출이 실패해도 예외를 삼키고 다음 Home으로 넘어간다 — 이 함수
    자체가 예외로 끝나는 일은 없다(main.py의 폴링 루프가 태스크 전체를 죽이지
    않기 위한 마지막 방어선이지만, 여기서도 한 번 더 방어한다).
    """
    async with data_db.get_connection() as conn:
        homes = await list_homes_with_rpi_ip_address(conn)

    for home_row in homes:
        home_id = home_row["id"]
        rpi_ip = home_row["rpi_ip_address"]
        try:
            version = await fetch_rpi_health_version(rpi_ip)
        except (httpx.HTTPError, ValueError, BadRequestError) as exc:
            logger.info(
                "rpi_health_poll_unreachable home_id=%s error=%s", home_id, type(exc).__name__
            )
            continue
        try:
            async with data_db.get_connection() as conn:
                async with data_db.transaction(conn):
                    await data_db.upsert_rpi_agent_status(conn, home_id, rpi_ip, version)
        except Exception:
            logger.exception("rpi_health_poll_store_failed home_id=%s", home_id)
