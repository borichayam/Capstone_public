"""SafeHome DB 계층 (data Agent).

aiosqlite 기반 비동기 커넥션 관리, 트랜잭션 경계, ScanJob 상태 전이,
StepProgress upsert, RpiAgentStatus 캐시 갱신, 감사 로그 기록을 제공한다.

이 모듈은 HTTP API(backend_api), 실제 네트워크 스캔(rpi_scanner), 위험도
판단(analysis), UI(frontend)를 구현하지 않는다 — 오직 영속화만 담당한다.

Note on datetime storage: Python 3.12+에서 sqlite3의 암묵적 datetime
어댑터/컨버터가 deprecated 되었고(3.14부터 자동 변환 제거), 이 모듈은
datetime을 항상 ISO-8601 문자열로 직접 변환해 bind한다(`_dt()`) —
sqlite3/aiosqlite 버전에 의존하지 않기 위함이다.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, AsyncIterator

import aiosqlite

from .models import (
    ActionStep,
    DeviceInfo,
    DeviceType,
    IssueStatus,
    RiskItemResult,
    RiskLevel,
    ScanJobStatus,
    SecurityIssue,
)

DEFAULT_DB_PATH = os.environ.get("SAFEHOME_DB_PATH", "safehome.db")
SCHEMA_PATH = Path(__file__).parent / "schema.sql"


class InvalidScanTransitionError(Exception):
    """허용되지 않는 ScanJob 상태 전이(역행·건너뛰기 포함)를 시도했을 때."""


class NotFoundError(Exception):
    """조회 대상 row가 없을 때."""


class InvalidRpiIpAddressError(Exception):
    """homes.rpi_ip_address에 유효한 IPv4 주소가 아닌 값을 저장하려 할 때."""


# ScanJobStatus 전이 규칙(data.md 6번 섹션):
#   QUEUED -> RUNNING -> (COMPLETED|FAILED)
#   CANCELLED는 QUEUED/RUNNING에서만 가능
#   COMPLETED/FAILED/CANCELLED는 종료 상태 — 더 이상 전이 불가
_ALLOWED_TRANSITIONS: dict[ScanJobStatus, set[ScanJobStatus]] = {
    ScanJobStatus.QUEUED: {ScanJobStatus.RUNNING, ScanJobStatus.CANCELLED},
    ScanJobStatus.RUNNING: {
        ScanJobStatus.COMPLETED,
        ScanJobStatus.FAILED,
        ScanJobStatus.CANCELLED,
    },
    ScanJobStatus.COMPLETED: set(),
    ScanJobStatus.FAILED: set(),
    ScanJobStatus.CANCELLED: set(),
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _dt(value: datetime | None) -> str | None:
    """datetime -> ISO-8601 문자열. sqlite3 암묵적 어댑터에 의존하지 않는다."""
    if value is None:
        return None
    return value.isoformat()


def _parse_dt(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value)


def _validate_ipv4_or_none(value: str | None) -> str | None:
    """최소한의 IPv4 형식 검증. None/빈 문자열은 "미설정"으로 취급해 NULL을 반환한다.

    과한 검증(IPv6, 사설망 대역 제한 등)은 하지 않는다 — plan.md 8-2 지시대로
    저장 계층은 형식만 확인하고, 실제 도달 가능성 확인(/health polling)은
    backend_api 책임이다.
    """
    if value is None or value == "":
        return None
    try:
        ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise InvalidRpiIpAddressError(f"invalid IPv4 address: {value!r}") from exc
    return value


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Object of type {type(obj)!r} is not JSON serializable")


def serialize_device_info(device: DeviceInfo) -> str:
    """DeviceInfo(및 중첩 PortInfo/ServiceInfo/TlsInfo/AuthProbeResult)를
    통째로 JSON 문자열로 직렬화한다(scan_results.raw_deviceinfo 저장용).
    """
    return json.dumps(dataclasses.asdict(device), default=_json_default, ensure_ascii=False)


def deserialize_device_info(raw: str) -> dict:
    """raw_deviceinfo JSON을 dict로 되돌린다.

    DeviceInfo dataclass/Enum 복원(문자열 -> Enum, ISO 문자열 -> datetime)은
    호출자(analysis/backend_api)가 자신의 필요에 맞게 수행한다 — data는
    저장 포맷의 왕복(round-trip) 가능성만 보장한다.
    """
    return json.loads(raw)


# ---------------------------------------------------------------------------
# 커넥션 / 트랜잭션
# ---------------------------------------------------------------------------


async def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """스키마가 없을 때만 schema.sql을 실행한다. 기존 데이터는 지우지 않는다."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = await aiosqlite.connect(db_path)
    try:
        await conn.execute("PRAGMA foreign_keys = ON")
        cur = await conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
        )
        row = await cur.fetchone()
        if row is None:
            await conn.executescript(schema_sql)
            await conn.commit()
    finally:
        await conn.close()


@asynccontextmanager
async def get_connection(db_path: str = DEFAULT_DB_PATH) -> AsyncIterator[aiosqlite.Connection]:
    """단일 커넥션을 열고 FK 제약을 켠 채로 넘겨준다.

    커밋/롤백은 호출자 책임이다 — 여러 테이블에 걸친 작업은
    `async with transaction(conn):` 블록으로 감싼다.
    """
    conn = await aiosqlite.connect(db_path)
    conn.row_factory = aiosqlite.Row
    try:
        await conn.execute("PRAGMA foreign_keys = ON")
        yield conn
    finally:
        await conn.close()


@asynccontextmanager
async def transaction(conn: aiosqlite.Connection) -> AsyncIterator[aiosqlite.Connection]:
    """명시적 트랜잭션 경계. 블록이 정상 종료되면 commit, 예외가 나면 rollback."""
    try:
        yield conn
        await conn.commit()
    except Exception:
        await conn.rollback()
        raise


# ---------------------------------------------------------------------------
# Users / Auth
# ---------------------------------------------------------------------------


async def create_user(
    conn: aiosqlite.Connection,
    email: str,
    password_hash: str,
    timezone_: str = "Asia/Seoul",
) -> int:
    """users row 생성 + notification_settings 기본값 생성.

    password_hash는 반드시 이미 해시된 값이어야 한다(평문 저장 금지,
    data.md 8번 섹션) — 해싱 자체는 backend_api 책임이다.
    """
    now = _dt(_utcnow())
    cur = await conn.execute(
        "INSERT INTO users (email, password_hash, timezone, deleted_at, created_at) "
        "VALUES (?, ?, ?, NULL, ?)",
        (email, password_hash, timezone_, now),
    )
    user_id = cur.lastrowid
    await conn.execute(
        "INSERT INTO notification_settings (user_id) VALUES (?)", (user_id,)
    )
    return user_id


async def get_user_by_email(conn: aiosqlite.Connection, email: str) -> aiosqlite.Row | None:
    """활성 계정(soft-delete 되지 않은)만 조회한다."""
    cur = await conn.execute(
        "SELECT * FROM users WHERE email = ? AND deleted_at IS NULL", (email,)
    )
    return await cur.fetchone()


async def get_user_by_id(conn: aiosqlite.Connection, user_id: int) -> aiosqlite.Row | None:
    cur = await conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return await cur.fetchone()


async def soft_delete_user(conn: aiosqlite.Connection, user_id: int) -> None:
    """회원 탈퇴 — row를 지우지 않고 deleted_at만 채운다. audit_log에 기록한다."""
    await conn.execute(
        "UPDATE users SET deleted_at = ? WHERE id = ?", (_dt(_utcnow()), user_id)
    )
    await record_audit_log(conn, user_id, "ACCOUNT_DELETED")


async def generate_password_reset_token(
    conn: aiosqlite.Connection, user_id: int, ttl: timedelta = timedelta(hours=1)
) -> str:
    """추측 불가능한 무작위 토큰을 생성한다(`secrets.token_urlsafe`).

    토큰 값 자체를 로그로 남기지 않는다 — 호출자도 동일 원칙을 지켜야 한다.
    """
    token = secrets.token_urlsafe(32)
    expires_at = _utcnow() + ttl
    await conn.execute(
        "INSERT INTO password_reset_tokens (token, user_id, expires_at, used) "
        "VALUES (?, ?, ?, 0)",
        (token, user_id, _dt(expires_at)),
    )
    return token


async def consume_password_reset_token(conn: aiosqlite.Connection, token: str) -> int:
    """유효하고 미사용인 토큰이면 사용 처리하고 user_id를 반환한다.

    존재하지 않거나 이미 사용됐거나 만료된 토큰은 모두 동일하게
    NotFoundError로 취급한다(오라클 공격 방지를 위해 사유를 구분해 노출하지 않음).
    """
    cur = await conn.execute(
        "SELECT user_id, expires_at, used FROM password_reset_tokens WHERE token = ?",
        (token,),
    )
    row = await cur.fetchone()
    if row is None or row["used"]:
        raise NotFoundError("invalid or already used password reset token")
    if _parse_dt(row["expires_at"]) < _utcnow():
        raise NotFoundError("expired password reset token")
    await conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE token = ?", (token,))
    return row["user_id"]


# ---------------------------------------------------------------------------
# Homes
# ---------------------------------------------------------------------------


async def create_home(
    conn: aiosqlite.Connection,
    owner_user_id: int,
    name: str,
    active_probing_consent: bool = False,
    *,
    rpi_ip_address: str | None = None,
) -> int:
    """`rpi_ip_address`는 keyword-only 선택 인자다 — 기존 위치 인자 호출부

    (`create_home(conn, user_id, name)`)는 그대로 동작한다. 보통 Home 생성
    시점에는 RPi IP를 모르고 이후 Settings에서 `update_home_rpi_ip_address`로
    채우는 흐름(plan.md 8-2)이 기본이지만, 필요하면 생성 시점에도 넣을 수
    있게 열어둔다.
    """
    rpi_ip_address = _validate_ipv4_or_none(rpi_ip_address)
    cur = await conn.execute(
        "INSERT INTO homes (owner_user_id, name, active_probing_consent, rpi_ip_address, "
        "created_at) VALUES (?, ?, ?, ?, ?)",
        (owner_user_id, name, active_probing_consent, rpi_ip_address, _dt(_utcnow())),
    )
    return cur.lastrowid


async def get_home(conn: aiosqlite.Connection, home_id: int) -> aiosqlite.Row | None:
    cur = await conn.execute("SELECT * FROM homes WHERE id = ?", (home_id,))
    return await cur.fetchone()


async def list_homes_by_owner(conn: aiosqlite.Connection, owner_user_id: int) -> list[aiosqlite.Row]:
    cur = await conn.execute(
        "SELECT * FROM homes WHERE owner_user_id = ? ORDER BY created_at", (owner_user_id,)
    )
    return await cur.fetchall()


async def update_home_consent(conn: aiosqlite.Connection, home_id: int, consent: bool) -> None:
    """`active_probing_consent` 갱신. Ownership 검증은 backend_api 책임이다."""
    await conn.execute(
        "UPDATE homes SET active_probing_consent = ? WHERE id = ?", (consent, home_id)
    )


async def update_home_rpi_ip_address(
    conn: aiosqlite.Connection, home_id: int, rpi_ip_address: str | None
) -> None:
    """사용자가 Settings 화면에서 입력한 RPi IP를 저장한다(plan.md 8-2 하이브리드 방식).

    빈 문자열/None을 넘기면 NULL로 지운다(재설정 허용). 형식 검증만 하고
    실제 도달 가능성 확인이나 `/health` polling, `rpi_agent_status` 갱신은
    backend_api 책임이다(`upsert_rpi_agent_status` 참고). Ownership 검증도
    backend_api 책임이다.
    """
    rpi_ip_address = _validate_ipv4_or_none(rpi_ip_address)
    await conn.execute(
        "UPDATE homes SET rpi_ip_address = ? WHERE id = ?", (rpi_ip_address, home_id)
    )


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------


async def get_devices(
    conn: aiosqlite.Connection,
    home_id: int,
    *,
    search: str | None = None,
    device_type: DeviceType | str | None = None,
) -> list[aiosqlite.Row]:
    """home_id를 필수 인자로 강제해 필터 누락 실수를 막는다(data.md 6번 섹션).

    search는 ip/hostname/display_name에 대한 부분 일치, device_type은 정확
    일치 필터다(DEV-02/03). Home 소유권 검증 자체는 backend_api 책임이며,
    이 함수는 항상 home_id로 필터링한다는 것만 시그니처로 강제한다.
    """
    query = "SELECT * FROM devices WHERE home_id = ?"
    params: list[Any] = [home_id]
    if search:
        like = f"%{search}%"
        query += " AND (ip LIKE ? OR hostname LIKE ? OR display_name LIKE ?)"
        params += [like, like, like]
    if device_type:
        value = device_type.value if isinstance(device_type, DeviceType) else device_type
        query += " AND device_type = ?"
        params.append(value)
    query += " ORDER BY last_seen_at DESC"
    cur = await conn.execute(query, params)
    return await cur.fetchall()


async def get_device(conn: aiosqlite.Connection, device_id: int) -> aiosqlite.Row | None:
    cur = await conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,))
    return await cur.fetchone()


async def upsert_device(
    conn: aiosqlite.Connection,
    home_id: int,
    ip: str,
    mac: str | None,
    hostname: str | None,
    device_type: DeviceType | str,
) -> int:
    """스캔/수동 등록으로 발견된 기기를 기존 row와 매칭하거나 새로 만든다.

    매칭 우선순위: mac이 있으면 mac으로 우선 매칭하고, 없으면(라우팅된 서브넷
    등 DeviceInfo.mac이 nullable인 경우) mac이 NULL인 동일 ip row로 매칭한다.
    """
    now = _dt(_utcnow())
    dtype = device_type.value if isinstance(device_type, DeviceType) else device_type

    row = None
    if mac:
        cur = await conn.execute(
            "SELECT id FROM devices WHERE home_id = ? AND mac = ?", (home_id, mac)
        )
        row = await cur.fetchone()
    if row is None:
        cur = await conn.execute(
            "SELECT id FROM devices WHERE home_id = ? AND ip = ? AND mac IS NULL",
            (home_id, ip),
        )
        row = await cur.fetchone()

    if row is not None:
        device_id = row["id"]
        await conn.execute(
            "UPDATE devices SET ip = ?, mac = COALESCE(?, mac), "
            "hostname = COALESCE(?, hostname), last_seen_at = ? WHERE id = ?",
            (ip, mac, hostname, now, device_id),
        )
        return device_id

    cur = await conn.execute(
        "INSERT INTO devices (home_id, ip, mac, hostname, device_type, first_seen_at, "
        "last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (home_id, ip, mac, hostname, dtype, now, now),
    )
    return cur.lastrowid


async def update_device_identity(
    conn: aiosqlite.Connection,
    device_id: int,
    *,
    vendor: str | None = None,
    model: str | None = None,
    firmware_version: str | None = None,
) -> None:
    """analysis의 벤더 식별 최종 확정값만 기록한다(data.md 5-1번 섹션).

    후보군/근거 같은 중간 결과는 여기 저장하지 않는다 — analysis 내부 구조로만 다룬다.
    """
    await conn.execute(
        "UPDATE devices SET vendor = ?, model = ?, firmware_version = ? WHERE id = ?",
        (vendor, model, firmware_version, device_id),
    )


async def update_device_display_name(
    conn: aiosqlite.Connection, device_id: int, display_name: str
) -> None:
    await conn.execute(
        "UPDATE devices SET display_name = ? WHERE id = ?", (display_name, device_id)
    )


# ---------------------------------------------------------------------------
# ScanJob lifecycle
# ---------------------------------------------------------------------------


async def create_scan_job(
    conn: aiosqlite.Connection,
    home_id: int,
    requested_by: int,
    target_scope: str,
    consent_snapshot: bool,
) -> str:
    """새 스캔을 QUEUED 상태로 만든다. scan_id는 예측 불가능한 랜덤 값이다."""
    scan_id = f"scan_{uuid.uuid4().hex}"
    await conn.execute(
        "INSERT INTO scan_jobs (scan_id, home_id, requested_by, target_scope, status, "
        "stage, consent_snapshot, error, created_at, started_at, finished_at) "
        "VALUES (?, ?, ?, ?, ?, NULL, ?, NULL, ?, NULL, NULL)",
        (
            scan_id,
            home_id,
            requested_by,
            target_scope,
            ScanJobStatus.QUEUED.value,
            consent_snapshot,
            _dt(_utcnow()),
        ),
    )
    return scan_id


async def get_scan_job(conn: aiosqlite.Connection, scan_id: str) -> aiosqlite.Row:
    cur = await conn.execute("SELECT * FROM scan_jobs WHERE scan_id = ?", (scan_id,))
    row = await cur.fetchone()
    if row is None:
        raise NotFoundError(f"scan_job not found: {scan_id}")
    return row


async def list_scan_jobs_by_home(conn: aiosqlite.Connection, home_id: int) -> list[aiosqlite.Row]:
    cur = await conn.execute(
        "SELECT * FROM scan_jobs WHERE home_id = ? ORDER BY created_at DESC", (home_id,)
    )
    return await cur.fetchall()


async def transition_scan_job_status(
    conn: aiosqlite.Connection,
    scan_id: str,
    new_status: ScanJobStatus,
    *,
    error: str | None = None,
) -> None:
    """QUEUED -> RUNNING -> (COMPLETED|FAILED); CANCELLED는 QUEUED/RUNNING에서만.

    허용되지 않는 역행·건너뛰기는 InvalidScanTransitionError로 거부한다.
    status=COMPLETED로의 전이는 risk_items/security_issues/risk_assessments가
    이미 저장된 뒤에만 호출자(backend_api)가 호출해야 한다 — 이 함수 자체는
    그 순서를 강제하지 않으므로 호출 순서는 호출자 책임이다.
    """
    row = await get_scan_job(conn, scan_id)
    current = ScanJobStatus(row["status"])
    if new_status not in _ALLOWED_TRANSITIONS.get(current, set()):
        raise InvalidScanTransitionError(
            f"{current.value} -> {new_status.value} is not an allowed ScanJob transition"
        )

    now = _utcnow()
    fields = ["status = ?"]
    params: list[Any] = [new_status.value]
    if new_status == ScanJobStatus.RUNNING and row["started_at"] is None:
        fields.append("started_at = ?")
        params.append(_dt(now))
    if new_status in (ScanJobStatus.COMPLETED, ScanJobStatus.FAILED, ScanJobStatus.CANCELLED):
        fields.append("finished_at = ?")
        params.append(_dt(now))
    if error is not None:
        fields.append("error = ?")
        params.append(error)
    params.append(scan_id)
    await conn.execute(f"UPDATE scan_jobs SET {', '.join(fields)} WHERE scan_id = ?", params)


async def update_scan_stage(conn: aiosqlite.Connection, scan_id: str, stage: str) -> None:
    """stage는 정보성 필드로 완료 판정에 쓰지 않는다(CLAUDE.md 8번 섹션).

    network_check/device_discovery/service_port_scan은 rpi_scanner가,
    security_analysis/risk_calculation은 backend_api가 analysis 호출 과정에서
    갱신한다(rpi_scanner는 뒤 두 단계를 보고하지 않는다). 실제 이벤트가
    발생했을 때만 호출해야 하며, 타이머로 임의 채우지 않는 것은 호출자
    (rpi_scanner API 핸들러/backend_api) 책임이다. RUNNING 상태가 아닐 때
    호출하면 거부한다.
    """
    row = await get_scan_job(conn, scan_id)
    if ScanJobStatus(row["status"]) != ScanJobStatus.RUNNING:
        raise InvalidScanTransitionError(
            f"cannot update stage while scan_job status is {row['status']}"
        )
    await conn.execute("UPDATE scan_jobs SET stage = ? WHERE scan_id = ?", (stage, scan_id))


# ---------------------------------------------------------------------------
# Scan results + Risk + SecurityIssue (단일 트랜잭션 저장)
# ---------------------------------------------------------------------------


async def save_scan_analysis_result(
    conn: aiosqlite.Connection,
    *,
    scan_id: str,
    device_id: int,
    device_info: DeviceInfo,
    risk_items: list[RiskItemResult],
    security_issues: list[SecurityIssue],
    risk_score: float,
    risk_level: RiskLevel,
    risk_calculation_version: str,
) -> int:
    """scan_results + risk_items + risk_assessments + security_issues를
    저장한다. 부분 저장을 막기 위해 반드시 `async with transaction(conn):`
    블록 **안에서** 호출한다 — 이 함수 자체는 commit/rollback을 하지 않는다.

    Returns:
        생성된 scan_results.id.
    """
    now = _dt(_utcnow())

    cur = await conn.execute(
        "INSERT INTO scan_results (scan_id, device_id, raw_deviceinfo, scanned_at) "
        "VALUES (?, ?, ?, ?)",
        (scan_id, device_id, serialize_device_info(device_info), _dt(device_info.scan_time)),
    )
    scan_result_id = cur.lastrowid

    for item in risk_items:
        await conn.execute(
            "INSERT INTO risk_items (scan_result_id, item_number, raw_value, confidence, "
            "scoring_rule_version, computed_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                scan_result_id,
                item.item_number,
                item.raw_value,
                item.confidence.value,
                item.scoring_rule_version,
                now,
            ),
        )

    await conn.execute(
        "INSERT INTO risk_assessments (device_id, scan_result_id, risk_score, risk_level, "
        "risk_calculation_version, assessed_at) VALUES (?, ?, ?, ?, ?, ?)",
        (device_id, scan_result_id, risk_score, risk_level.value, risk_calculation_version, now),
    )

    for issue in security_issues:
        await conn.execute(
            "INSERT INTO security_issues (id, device_id, scan_result_id, item_number, title, "
            "severity, confidence, description, possible_impacts, evidence, detection_method, "
            "affected_port, affected_service, detected_at, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                issue.id,
                issue.device_id,
                scan_result_id,
                issue.item_number,
                issue.title,
                issue.severity.value,
                issue.confidence.value,
                issue.description,
                json.dumps(issue.possible_impacts, ensure_ascii=False),
                issue.evidence,
                issue.detection_method,
                issue.affected_port,
                issue.affected_service,
                _dt(issue.detected_at),
                issue.status.value,
            ),
        )

    return scan_result_id


async def get_latest_risk_assessment(
    conn: aiosqlite.Connection, device_id: int
) -> aiosqlite.Row | None:
    cur = await conn.execute(
        "SELECT * FROM risk_assessments WHERE device_id = ? ORDER BY assessed_at DESC LIMIT 1",
        (device_id,),
    )
    return await cur.fetchone()


async def get_risk_items(conn: aiosqlite.Connection, scan_result_id: int) -> list[aiosqlite.Row]:
    cur = await conn.execute(
        "SELECT * FROM risk_items WHERE scan_result_id = ? ORDER BY item_number",
        (scan_result_id,),
    )
    return await cur.fetchall()


async def list_security_issues_for_home(
    conn: aiosqlite.Connection,
    home_id: int,
    *,
    severity: RiskLevel | str | None = None,
    status: IssueStatus | str | None = None,
) -> list[aiosqlite.Row]:
    """Risk List 조회. security_issues에는 home_id가 없으므로 devices를 조인해
    home_id 필수 필터를 강제한다(다른 Home의 문제가 섞이지 않도록).
    """
    query = (
        "SELECT si.* FROM security_issues si "
        "JOIN devices d ON si.device_id = d.id "
        "WHERE d.home_id = ?"
    )
    params: list[Any] = [home_id]
    if severity:
        value = severity.value if isinstance(severity, RiskLevel) else severity
        query += " AND si.severity = ?"
        params.append(value)
    if status:
        value = status.value if isinstance(status, IssueStatus) else status
        query += " AND si.status = ?"
        params.append(value)
    query += " ORDER BY si.detected_at DESC"
    cur = await conn.execute(query, params)
    return await cur.fetchall()


async def get_security_issue(conn: aiosqlite.Connection, issue_id: str) -> aiosqlite.Row | None:
    cur = await conn.execute("SELECT * FROM security_issues WHERE id = ?", (issue_id,))
    return await cur.fetchone()


# ---------------------------------------------------------------------------
# ActionStep / StepProgress / IssueResolution
# ---------------------------------------------------------------------------


async def save_action_steps(conn: aiosqlite.Connection, action_steps: list[ActionStep]) -> None:
    """guide가 만든 ActionStep 목록을 저장한다(정의는 guide, 저장은 data)."""
    for step in action_steps:
        await conn.execute(
            "INSERT INTO action_steps (issue_id, step_order, title, description, "
            "estimated_minutes, difficulty, priority) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                step.issue_id,
                step.step_order,
                step.title,
                step.description,
                step.estimated_minutes,
                step.difficulty,
                step.priority.value,
            ),
        )


async def get_action_steps(conn: aiosqlite.Connection, issue_id: str) -> list[aiosqlite.Row]:
    cur = await conn.execute(
        "SELECT * FROM action_steps WHERE issue_id = ? ORDER BY step_order", (issue_id,)
    )
    return await cur.fetchall()


async def upsert_step_progress(
    conn: aiosqlite.Connection, step_id: int, user_id: int, completed: bool
) -> None:
    """(step_id, user_id) UNIQUE 제약을 이용한 upsert.

    StepProgress는 게이트 없는 사용자 자가보고다(AGENTS.md 3번 섹션) —
    IssueResolution과 독립된 생명주기이며 이 함수가 IssueResolution에
    영향을 주지 않는다.
    """
    completed_at = _dt(_utcnow()) if completed else None
    await conn.execute(
        "INSERT INTO step_progress (step_id, user_id, completed, completed_at) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT(step_id, user_id) DO UPDATE SET "
        "completed = excluded.completed, completed_at = excluded.completed_at",
        (step_id, user_id, completed, completed_at),
    )


async def get_step_progress(
    conn: aiosqlite.Connection, step_id: int, user_id: int
) -> aiosqlite.Row | None:
    cur = await conn.execute(
        "SELECT * FROM step_progress WHERE step_id = ? AND user_id = ?", (step_id, user_id)
    )
    return await cur.fetchone()


async def record_issue_resolution(
    conn: aiosqlite.Connection,
    issue_id: str,
    resolved: bool,
    verified_scan_result_id: int | None,
) -> None:
    """IssueResolution은 오직 analysis의 재검사 판정 결과로만 생성된다
    (CLAUDE.md 10번 섹션 절대 금지 4번). 이 함수는 그 판정을 저장하는
    역할만 하며, 호출 시점 자체를 검증하지는 않는다 — StepProgress 완료
    표시 경로(POST /api/action-steps/{step_id}/progress)에서 이 함수를
    호출하지 않는 것은 backend_api의 책임이다.

    resolved=true면 연결된 security_issues.status도 RESOLVED로 함께 갱신한다.
    """
    await conn.execute(
        "INSERT INTO issue_resolutions (issue_id, verified_scan_result_id, resolved, "
        "resolved_at) VALUES (?, ?, ?, ?)",
        (issue_id, verified_scan_result_id, resolved, _dt(_utcnow())),
    )
    if resolved:
        await conn.execute(
            "UPDATE security_issues SET status = ? WHERE id = ?",
            (IssueStatus.RESOLVED.value, issue_id),
        )


async def get_latest_issue_resolution(
    conn: aiosqlite.Connection, issue_id: str
) -> aiosqlite.Row | None:
    cur = await conn.execute(
        "SELECT * FROM issue_resolutions WHERE issue_id = ? ORDER BY resolved_at DESC LIMIT 1",
        (issue_id,),
    )
    return await cur.fetchone()


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------


async def create_notification(
    conn: aiosqlite.Connection,
    user_id: int,
    home_id: int | None,
    type_: str,
    message: str,
    related_entity_id: str | None = None,
) -> int:
    cur = await conn.execute(
        "INSERT INTO notifications (user_id, home_id, type, message, related_entity_id, "
        "is_read, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)",
        (user_id, home_id, type_, message, related_entity_id, _dt(_utcnow())),
    )
    return cur.lastrowid


async def list_notifications(conn: aiosqlite.Connection, user_id: int) -> list[aiosqlite.Row]:
    cur = await conn.execute(
        "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC", (user_id,)
    )
    return await cur.fetchall()


async def mark_notification_read(
    conn: aiosqlite.Connection, notification_id: int, user_id: int
) -> None:
    """user_id도 함께 조건에 걸어 다른 사용자의 알림을 실수로 갱신하지 않는다."""
    await conn.execute(
        "UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?",
        (notification_id, user_id),
    )


# ---------------------------------------------------------------------------
# RpiAgentStatus
# ---------------------------------------------------------------------------


async def upsert_rpi_agent_status(
    conn: aiosqlite.Connection,
    home_id: int,
    ip_address: str | None,
    agent_version: str | None,
) -> None:
    """backend_api가 RPi `/health` 폴링 결과로 갱신하는 캐시.

    data는 이 갱신 함수만 제공한다(data.md 6번 섹션) — 폴링 스케줄이나
    연결 판정(마지막 heartbeat 기준 online/offline)은 backend_api 책임이다.
    """
    await conn.execute(
        "INSERT INTO rpi_agent_status (home_id, ip_address, last_heartbeat_at, agent_version) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT(home_id) DO UPDATE SET "
        "ip_address = excluded.ip_address, "
        "last_heartbeat_at = excluded.last_heartbeat_at, "
        "agent_version = excluded.agent_version",
        (home_id, ip_address, _dt(_utcnow()), agent_version),
    )


async def get_rpi_agent_status(conn: aiosqlite.Connection, home_id: int) -> aiosqlite.Row | None:
    cur = await conn.execute("SELECT * FROM rpi_agent_status WHERE home_id = ?", (home_id,))
    return await cur.fetchone()


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


async def record_audit_log(
    conn: aiosqlite.Connection,
    user_id: int | None,
    action_type: str,
    detail: str | None = None,
) -> None:
    """계정 탈퇴, RPi 토큰 회전, scoring rule 변경처럼 감사가 필요한 변경을 기록한다.

    detail에 Secret(토큰 값, 비밀번호, Wi-Fi Key 등)을 담지 않는 것은 호출자 책임이다.
    """
    await conn.execute(
        "INSERT INTO audit_log (user_id, action_type, detail, created_at) VALUES (?, ?, ?, ?)",
        (user_id, action_type, detail, _dt(_utcnow())),
    )
