"""SafeHome Backend API — HTTP Request/Response DTO 유일한 정의처.

CLAUDE.md 5번 섹션: "HTTP DTO의 유일한 기준은 generated/api/schemas.py다."
다른 Router/모듈은 여기 정의된 것과 동일한 HTTP DTO를 재정의하지 않는다.

Domain Model(`generated/shared/models.py`)과 이 파일의 DTO는 다른 계층이다.
`risk_score`/`risk_level`은 여기서도 재계산하지 않고, `display_score`/
`display_level`만 UI 표시용으로 별도 파생한다(4번 섹션 "표시용 Risk 변환").
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from generated.shared.models import (
    ActionPriority,
    AuthProbeMethod,
    Confidence,
    DeviceType,
    IssueStatus,
    RiskLevel,
    ScanJobStatus,
)

# ---------------------------------------------------------------------------
# 공통
# ---------------------------------------------------------------------------


class ErrorResponse(BaseModel):
    detail: str


# risk_score(0~9.60) -> display_score(0~100) 변환 상수 (backend_api.md 4번 섹션)
RISK_SCORE_MAX = 9.60
DISPLAY_SCORE_MAX = 100.0

_DISPLAY_LEVEL_MAP: dict[RiskLevel, str] = {
    RiskLevel.LOW: "safe",
    RiskLevel.MEDIUM: "warning",
    RiskLevel.HIGH: "danger",
    RiskLevel.CRITICAL: "danger",
}


def compute_display_score(risk_score: float) -> float:
    """`display_score = risk_score * (100 / 9.60)`. 원본 risk_score는 건드리지 않는다."""
    return round(risk_score * (DISPLAY_SCORE_MAX / RISK_SCORE_MAX), 2)


def compute_display_level(risk_level: RiskLevel) -> str:
    return _DISPLAY_LEVEL_MAP[risk_level]


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


class SignupRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    # NOTE(backend_api -> data): plan.md 4번 섹션은 signup 입력에 "name"을
    # 포함하지만 users 테이블(schema.sql/models.py 어디에도)에 name 컬럼이
    # 없다. 없는 컬럼에 임의로 쓸 수 없으므로 이 필드는 받지 않는다 — data
    # Agent가 컬럼을 추가하거나 plan.md에서 필드를 빼는 결정이 필요하다
    # (Orchestrator에 보고, 8번 섹션 계열 gap).


class UserResponse(BaseModel):
    id: int
    email: str
    timezone: str
    created_at: datetime


class UserUpdateRequest(BaseModel):
    # `name` 필드는 SignupRequest와 동일한 이유로 지원하지 않는다(위 NOTE 참고).
    timezone: str | None = None


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    remember_me: bool = False


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds


class PasswordResetRequestRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    token: str
    new_password: str = Field(min_length=8, max_length=128)


class NotificationSettingsResponse(BaseModel):
    notify_high_risk_found: bool
    notify_new_device: bool
    notify_scan_completed: bool
    notify_rpi_agent_status: bool


class NotificationSettingsUpdateRequest(BaseModel):
    notify_high_risk_found: bool | None = None
    notify_new_device: bool | None = None
    notify_scan_completed: bool | None = None
    notify_rpi_agent_status: bool | None = None


# ---------------------------------------------------------------------------
# Homes
# ---------------------------------------------------------------------------


class HomeCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class HomeUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    active_probing_consent: bool | None = None
    # plan.md 8-2(해결됨): 사용자가 Settings에서 RPi IP를 직접 입력/수정한다.
    # 빈 문자열("")이나 null을 보내면 값을 지운다(data.update_home_rpi_ip_address의
    # None/"" -> NULL 클리어 동작과 대응) — "필드를 생략" vs "명시적으로 지움"을
    # 구분해야 하므로 이 필드는 sentinel 없이 `exclude_unset`으로 라우터에서 구분한다.
    rpi_ip_address: str | None = None


class HomeResponse(BaseModel):
    id: int
    name: str
    active_probing_consent: bool
    rpi_ip_address: str | None = None
    created_at: datetime


# ---------------------------------------------------------------------------
# RPi Agent status
# ---------------------------------------------------------------------------


class AgentStatusResponse(BaseModel):
    home_id: int
    ip_address: str | None
    last_heartbeat_at: datetime | None
    agent_version: str | None
    online: bool  # backend_api가 last_heartbeat_at 기준으로 판정(표시 파생값)


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------


class RiskAssessmentResponse(BaseModel):
    """risk_assessments 1 row -> 표시용 변환 포함 응답.

    risk_score/risk_level은 analysis 원본 그대로이고, display_score/
    display_level만 backend_api가 추가로 파생한다(원본 변형 없음).
    """

    device_id: int
    scan_result_id: int
    risk_score: float
    risk_level: RiskLevel
    display_score: float
    display_level: str
    risk_calculation_version: str
    assessed_at: datetime


class DeviceResponse(BaseModel):
    id: int
    home_id: int
    ip: str
    mac: str | None
    hostname: str | None
    device_type: DeviceType
    vendor: str | None
    model: str | None
    firmware_version: str | None
    display_name: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    latest_risk: RiskAssessmentResponse | None = None


class DeviceCreateRequest(BaseModel):
    """수동 기기 등록(backend_api.md 8-8 결정 반영)."""

    ip: str
    mac: str | None = None
    hostname: str | None = None
    device_type: DeviceType = DeviceType.UNKNOWN
    display_name: str | None = None

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        import ipaddress

        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("ip must be a valid IPv4/IPv6 address") from exc
        return value


class DeviceUpdateRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=200)


class RiskItemResponse(BaseModel):
    item_number: int
    raw_value: float
    confidence: Confidence
    scoring_rule_version: str
    computed_at: datetime


class DeviceRiskItemsResponse(BaseModel):
    device_id: int
    risk_items: list[RiskItemResponse]
    latest_risk: RiskAssessmentResponse | None


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------


class ScanStartRequest(BaseModel):
    """`target_scope`는 사용자가 입력하지 않는다 — Orchestrator 결정(plan.md 8-1)에
    따라 Home에 연결된 RPi의 `rpi_agent_status.ip_address`로부터 /24로 자동
    유도한다. 이 요청 바디는 현재 추가 필드가 없다(향후 확장 여지만 남겨둔다).
    """

    model_config = ConfigDict(extra="forbid")


class ScanResponse(BaseModel):
    scan_id: str
    home_id: int
    status: ScanJobStatus
    stage: str | None
    target_scope: str
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanListResponse(BaseModel):
    scans: list[ScanResponse]


# ---------------------------------------------------------------------------
# RPi <-> Backend 내부 계약 (rpi_scanner.md 5번 섹션 RpiDeviceResult와 대응)
# ---------------------------------------------------------------------------


class RpiPortInfo(BaseModel):
    port: int
    protocol: str
    state: str


class RpiServiceInfo(BaseModel):
    port: int
    service_name: str
    product: str | None = None
    version: str | None = None
    raw_banner: str | None = None


class RpiTlsInfo(BaseModel):
    port: int
    tls_version: str | None = None
    cipher_suites: list[str] = Field(default_factory=list)
    cert_subject_cn: str | None = None
    cert_issuer: str | None = None
    cert_valid_from: datetime | None = None
    cert_valid_to: datetime | None = None
    hostname_match: bool | None = None


class RpiAuthProbeResult(BaseModel):
    method: AuthProbeMethod
    raw_result: str


class RpiDeviceResult(BaseModel):
    """rpi_scanner가 `POST /api/rpi/scan`으로 보내는 기기 1개 관측 결과.

    NOTE(backend_api -> rpi_scanner): rpi_scanner.md 5번 섹션의 예시 JSON에는
    `scan_time`이 빠져 있지만 `DeviceInfo.scan_time: datetime`은 필수 필드다.
    이 스키마는 `scan_time`을 필수로 요구하므로, rpi_scanner 구현 시 반드시
    포함해야 한다(관측이 끝난 시각, ISO-8601 문자열).
    """

    ip: str
    mac: str | None = None
    hostname: str | None = None
    ports: list[RpiPortInfo] = Field(default_factory=list)
    services: list[RpiServiceInfo] = Field(default_factory=list)
    os_fingerprint: str | None = None
    os_cpe: str | None = None
    tls: list[RpiTlsInfo] = Field(default_factory=list)
    nse_findings: list[str] = Field(default_factory=list)
    auth_probe: RpiAuthProbeResult
    scan_time: datetime


class RpiScanResultRequest(BaseModel):
    scan_id: str
    devices: list[RpiDeviceResult] = Field(default_factory=list)


class RpiScanProgressRequest(BaseModel):
    scan_id: str
    stage: str

    @field_validator("stage")
    @classmethod
    def _validate_stage(cls, value: str) -> str:
        allowed = {"network_check", "device_discovery", "service_port_scan"}
        if value not in allowed:
            raise ValueError(
                f"stage must be one of {sorted(allowed)} when reported by rpi_scanner "
                "(security_analysis/risk_calculation are backend_api-only stages)"
            )
        return value


# ---------------------------------------------------------------------------
# Security Issues / Risk List / Risk Detail
# ---------------------------------------------------------------------------


class DeviceBrief(BaseModel):
    id: int
    ip: str
    display_name: str | None
    hostname: str | None
    device_type: DeviceType
    vendor: str | None
    model: str | None


class SecurityIssueResponse(BaseModel):
    id: str
    device_id: int
    device: DeviceBrief | None = None
    item_number: int
    title: str
    severity: RiskLevel
    display_severity: str  # severity를 safe/warning/danger로 표시 변환(파생값)
    confidence: Confidence
    description: str
    possible_impacts: list[str]
    evidence: str
    detection_method: str | None
    affected_port: int | None
    affected_service: str | None
    detected_at: datetime
    status: IssueStatus


class SecurityIssueListResponse(BaseModel):
    issues: list[SecurityIssueResponse]


class IssueResolutionResponse(BaseModel):
    issue_id: str
    resolved: bool
    verified_scan_result_id: int | None
    resolved_at: datetime


# ---------------------------------------------------------------------------
# Guide / Action Plan
# ---------------------------------------------------------------------------


class StepProgressResponse(BaseModel):
    step_id: int
    user_id: int
    completed: bool
    completed_at: datetime | None


class ActionStepResponse(BaseModel):
    id: int
    issue_id: str
    step_order: int
    title: str
    description: str
    estimated_minutes: int | None
    difficulty: str | None
    priority: ActionPriority
    my_progress: StepProgressResponse | None = None


class ActionPlanResponse(BaseModel):
    issue_id: str
    steps: list[ActionStepResponse]


class StepProgressUpdateRequest(BaseModel):
    completed: bool


# ---------------------------------------------------------------------------
# Chatbot
# ---------------------------------------------------------------------------


class ChatbotMessageRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    device_id: int | None = None
    issue_id: str | None = None
    step_id: int | None = None


class ChatbotContextDeleteRequest(BaseModel):
    device_id: int | None = None


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------


class NotificationResponse(BaseModel):
    id: int
    user_id: int
    home_id: int | None
    type: str
    message: str
    related_entity_id: str | None
    is_read: bool
    created_at: datetime


class NotificationListResponse(BaseModel):
    notifications: list[NotificationResponse]


class NotificationUpdateRequest(BaseModel):
    is_read: bool
