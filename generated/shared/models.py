"""SafeHome Domain Model — 유일한 정의처.

CLAUDE.md 5번 섹션: "도메인 모델의 유일한 정의처는 generated/shared/models.py다."
다른 Agent(backend_api의 schemas.py, analysis, guide, chatbot, frontend)는
여기 정의된 DeviceInfo, CVEInfo, AnalysisResult, RiskItemResult,
SecurityIssue, DeviceType, RiskLevel 등을 재정의하지 않는다
(CLAUDE.md 10번 섹션, 절대 금지 1번).

원칙: 관측값과 판단값을 분리한다.
    - DeviceInfo: rpi_scanner가 스캔에서 그대로 얻은 관측값만 담는다.
      has_default_creds 같은 판단이 섞인 필드를 두지 않는다.
    - RiskItemResult / SecurityIssue / AnalysisResult: analysis가 계산한
      점수·등급·판단값만 담는다.

RiskItemResult(8개 고정, 점수 엔진용 카테고리 채점)와 SecurityIssue(같은
item_number 안에 여러 개 가능한 개별 발견 건, 화면·가이드용)는 서로 다른
모델이며 대체 관계가 아니다(AGENTS.md 3번 섹션).

## models.py <-> schema.sql 매핑 (data.md 4번 섹션 "매핑" 표와 동일하게 유지할 것)

| 유형                        | 대상                                                                                     | 저장 방식 |
|-----------------------------|------------------------------------------------------------------------------------------|-----------|
| Enum -> 컬럼 값              | DeviceType, ScanJobStatus, Confidence, AuthProbeMethod, RiskLevel, IssueStatus, ActionPriority | TEXT 컬럼에 enum의 .value 문자열로 저장 |
| dataclass -> 전용 테이블(정규화) | RiskItemResult->risk_items, SecurityIssue->security_issues, ActionStep->action_steps      | 1 row = dataclass 1개 |
| dataclass -> JSON 직렬화(비정규화) | DeviceInfo(PortInfo/ServiceInfo/TlsInfo/AuthProbeResult 포함), SecurityIssue.possible_impacts | 통째로 JSON 문자열로 저장 |
| dataclass -> 저장 대상 아님(런타임 조합) | AnalysisResult                                                                     | 테이블 없음 — 여러 테이블을 조인해 API 응답 시점에 조립 |

새 dataclass를 추가했다면 이 표도 함께 갱신한다(data.md 9번 완료 조건).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


# ---------------------------------------------------------------------------
# Enums (컬럼 값으로 TEXT 저장 — .value 문자열 사용)
# ---------------------------------------------------------------------------


class DeviceType(str, Enum):
    CCTV = "cctv"
    SMART_SPEAKER = "smart_speaker"
    SMART_PLUG = "smart_plug"
    SMART_APPLIANCE = "smart_appliance"
    ROUTER = "router"
    UNKNOWN = "unknown"


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScanJobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    UNKNOWN = "unknown"


class AuthProbeMethod(str, Enum):
    ACTIVE = "active"    # Home 동의 있음 — 실제 로그인 시도 등 능동 테스트 수행
    PASSIVE = "passive"  # Home 동의 없음 — 배너/서비스 정보 기반 간접 추론만 수행


class AuthProbeOutcome(str, Enum):
    """기본 계정 점검의 '사실적 결과'(판단·점수 아님). scanner가 관측 사실로
    채우고, 점수화(raw_value)는 analysis가 이 값을 보고 매핑한다.

    LOGIN_FAILED는 "안전함"이 아니라 "이번에 시험한 계정으로 로그인되지
    않음"을 뜻한다. AUTH_REQUIRED_NOT_TESTED는 인증이 필요하다는 사실만
    확인했을 뿐(예: 401/RTSP 401), 실제 로그인은 시도하지 않았거나 할 수
    없었던 상태다 — 기본 계정 미사용의 증거가 아니다.
    """

    LOGIN_SUCCEEDED = "login_succeeded"                # 기본/취약 계정으로 로그인 성공
    LOGIN_FAILED = "login_failed"                      # 시험한 계정으로 로그인 실패
    AUTH_REQUIRED_NOT_TESTED = "auth_required_not_tested"  # 인증 요구만 확인(시도 전/불가)
    NOT_PERFORMED = "not_performed"                    # 점검 불가·미실시(동의 없음/대상 서비스 없음 등)


class IssueStatus(str, Enum):
    OPEN = "open"
    RESOLVED = "resolved"     # 재검사로 검증된 해결 (자가보고와 다름)


class ActionPriority(str, Enum):
    REQUIRED = "required"       # 필수
    RECOMMENDED = "recommended"  # 권장


# ---------------------------------------------------------------------------
# 관측값 (rpi_scanner 산출물) — 판단/점수 필드 없음
# ---------------------------------------------------------------------------


@dataclass
class PortInfo:
    port: int
    protocol: str
    state: str


@dataclass
class ServiceInfo:
    port: int
    service_name: str
    product: str | None
    version: str | None
    raw_banner: str | None


@dataclass
class TlsInfo:
    port: int
    tls_version: str | None
    cipher_suites: list[str]
    cert_subject_cn: str | None
    cert_issuer: str | None
    cert_valid_from: datetime | None
    cert_valid_to: datetime | None
    hostname_match: bool | None


@dataclass
class AuthProbeResult:
    method: AuthProbeMethod
    raw_result: str       # 시도 로그 또는 배너 기반 추론 근거, 판단값 아님
    # 사실적 결과 구분(판단/점수 아님). 과거에 저장된 raw_deviceinfo JSON에는
    # 이 필드가 없으므로 역직렬화 호환을 위해 기본값을 둔다.
    outcome: AuthProbeOutcome = AuthProbeOutcome.NOT_PERFORMED


@dataclass
class DeviceInfo:
    """rpi_scanner가 채우는 순수 관측값(판단/점수 필드 없음).

    ip/mac/hostname 등은 스캔에서 얻은 그대로의 값이며, "이 기기가 위험하다"는
    판단은 여기 담기지 않는다(예: has_default_creds 같은 필드 금지).

    mac은 nullable이다 — 라우팅된 서브넷 등에서는 nmap이 MAC을 얻지 못하는
    경우가 있다. schema.sql의 devices.mac도 반드시 nullable로 맞춘다.
    """

    ip: str
    mac: str | None
    hostname: str | None
    ports: list[PortInfo]
    services: list[ServiceInfo]
    os_fingerprint: str | None
    os_cpe: str | None
    tls: list[TlsInfo]
    nse_findings: list[str]              # NSE vuln 스크립트 원시 출력, 해석 안 함
    auth_probe: AuthProbeResult
    scan_time: datetime


# ---------------------------------------------------------------------------
# 판단값 (analysis 산출물)
# ---------------------------------------------------------------------------


@dataclass
class CVEInfo:
    cve_id: str
    description: str
    cvss_score: float
    cvss_vector: str
    published_date: str


@dataclass
class RiskItemResult:
    """8개 항목 중 하나의 채점 결과(점수 엔진용). analysis가 채운다.

    RiskItemResult != SecurityIssue: 이건 가중합 계산을 위한 카테고리 채점
    단위이고, 화면에 보이는 개별 문제는 SecurityIssue다.
    """

    item_number: int             # 1~8, 고정
    raw_value: float             # 0 | 0.5 | 1
    confidence: Confidence
    scoring_rule_version: str    # 산정식 바뀌면 이 값만 올리고 과거 값은 보존


@dataclass
class SecurityIssue:
    """실제 발견된 문제 1건(화면·가이드용). 같은 item_number 안에 여러 개 가능.

    다른 모든 Agent(guide/chatbot/frontend)가 참조하는 canonical output이다.
    """

    id: str                      # 예: "CONFIG-0021" 형식의 사람이 읽는 문제 ID
    device_id: int
    item_number: int             # 1~8, 어느 채점 항목에 속하는지
    title: str                   # "Telnet 서비스가 활성화되어 있어요"
    severity: RiskLevel          # 이 건 자체의 심각도(4단계) — item_number의 raw_value와는 별개 축
    confidence: Confidence
    description: str             # 왜 위험한가
    possible_impacts: list[str]  # 발생 가능한 피해 목록
    evidence: str                # 발견 근거
    detection_method: str | None  # 기술 정보: 탐지 방법
    affected_port: int | None
    affected_service: str | None
    detected_at: datetime
    status: IssueStatus


@dataclass
class ActionStep:
    """SecurityIssue 하나의 해결 단계. guide가 생성."""

    issue_id: str
    step_order: int
    title: str
    description: str
    estimated_minutes: int | None
    difficulty: str | None        # "쉬움"/"보통"/"어려움" 등
    priority: ActionPriority


@dataclass
class AnalysisResult:
    """저장 대상 아님 — 런타임 조합 결과. schema.sql에 전용 테이블이 없다."""

    device: DeviceInfo
    cves: list[CVEInfo]
    risk_items: list[RiskItemResult]     # 8개
    security_issues: list[SecurityIssue]  # N개
    risk_score: float                    # 가중합
    risk_level: RiskLevel
    risk_calculation_version: str
