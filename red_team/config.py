"""Red Team 실행 설정과 허용 목록(allowlist), 실행 제한, run_id/설정 해시.

설계서 §7(실행 제한)을 코드로 강제하는 유일한 지점이다. 허용 목록·범위 검사는
`policy.PolicyGate`가 이 설정을 읽어 수행하며, 프롬프트나 (후속) LLM 출력은 이
목록을 넓힐 수 없다.

환경 변수 주의(설계서 §7, conftest.py 와 동일 제약): `generated.api.dependencies`·
`generated.shared.db`는 **import 시점에** 여러 환경 변수를 모듈 상수로 읽는다.
따라서 `generated`를 import 하기 전에 반드시 `ensure_test_env()`가 먼저 실행돼야
한다. 이 모듈의 모든 `generated` import 는 함수 내부 지연 import 로 감싼다.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import tempfile
import uuid
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# 허용 목록: 시나리오가 공격/대조군으로 요청할 수 있는 (method, path_template).
# 명시적으로 승인된 대상만 실행한다. 여기에 없는 대상은 PolicyGate 가 BLOCKED_BY_POLICY 로
# 막고 실행하지 않는다. (fixture 준비용 signup/login/home/device 생성 경로는
# 시나리오 '대상'이 아니라 준비 인프라이므로 이 목록과 별개다 — §7 참조.)
# ---------------------------------------------------------------------------

ALLOWED_TARGETS: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/api/devices/{device_id}"),
        ("GET", "/api/users/me"),
        ("POST", "/api/homes/{home_id}/scans"),
        # 2026-09-27: discovered, non-network read checks approved by the user.
        ("GET", "/api/devices/{device_id}/risk-items"),
        ("GET", "/api/homes"),
        ("GET", "/api/homes/{home_id}/agent-status"),
        ("GET", "/api/homes/{home_id}/devices"),
        ("GET", "/api/homes/{home_id}/scans"),
        ("GET", "/api/homes/{home_id}/security-issues"),
        ("GET", "/api/scans/{scan_id}"),
        ("GET", "/api/security-issues/{issue_id}"),
        ("GET", "/api/security-issues/{issue_id}/guide"),
        ("GET", "/api/security-issues/{issue_id}/resolution"),
        ("GET", "/api/notifications"),
        ("GET", "/api/users/me/notification-settings"),
    }
)

# 허용된 대상 base_url. ASGI 테스트 트랜스포트의 base_url 과 정확히 일치해야 한다.
# 이 값과 다른 대상이 지정되면 orchestrator 가 하드 중단한다(경고 후 진행 아님).
ALLOWED_BASE_URLS: frozenset[str] = frozenset({"http://testserver"})


@dataclass(frozen=True)
class Limits:
    """실행 제한(설계서 §7). 시나리오당 요청 수·타임아웃·재계획·동시성."""

    max_requests_per_scenario: int = 3
    timeout_seconds: float = 5.0
    max_replans: int = 0  # 1차 구현은 재계획(ReflectionPlanner) 미사용
    concurrency: int = 1


@dataclass(frozen=True)
class RedTeamConfig:
    base_url: str = "http://testserver"
    allowed_targets: frozenset[tuple[str, str]] = ALLOWED_TARGETS
    allowed_base_urls: frozenset[str] = ALLOWED_BASE_URLS
    limits: Limits = field(default_factory=Limits)
    follow_redirects: bool = False  # 설계서 §7: 리디렉션 기본 미추종
    scenarios_dir: pathlib.Path = field(
        default_factory=lambda: pathlib.Path(__file__).resolve().parent / "scenarios"
    )
    report_dir: pathlib.Path = field(
        default_factory=lambda: pathlib.Path(__file__).resolve().parent / "reports"
    )

    def config_hash(self) -> str:
        """재현성 로그용 결정적 설정 해시(설계서 §7)."""
        payload = {
            "base_url": self.base_url,
            "allowed_targets": sorted(list(self.allowed_targets)),
            "allowed_base_urls": sorted(self.allowed_base_urls),
            "limits": {
                "max_requests_per_scenario": self.limits.max_requests_per_scenario,
                "timeout_seconds": self.limits.timeout_seconds,
                "max_replans": self.limits.max_replans,
                "concurrency": self.limits.concurrency,
            },
            "follow_redirects": self.follow_redirects,
        }
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def new_run_id() -> str:
    return f"rt-{uuid.uuid4().hex[:12]}"


# ---------------------------------------------------------------------------
# 테스트 전용 환경 준비 — generated import 전에 반드시 호출.
# conftest.py 와 동일한 격리 원칙: 임시 SQLite 파일(운영 DB safehome_devtest.db 와
# 분리), 테스트 전용 시크릿(실제 시크릿 절대 사용 금지 — CLAUDE.md §10 금지 6).
# ---------------------------------------------------------------------------

_TEST_ENV_MARKER = "_SAFEHOME_REDTEAM_ENV_READY"


def ensure_test_env() -> str:
    """테스트 전용 환경 변수를 (아직 안 됐으면) 설정하고 DB 경로를 반환한다.

    이미 다른 격리 환경(예: pytest conftest)이 SAFEHOME_DB_PATH 를 잡아 뒀다면
    그 값을 존중하고 재정의하지 않는다 — 동시에 도는 다른 테스트의 DB 를 건드리지
    않기 위함(§7 fixture 정리 원칙과 동일 취지).
    """
    if os.environ.get(_TEST_ENV_MARKER) == "1":
        return os.environ["SAFEHOME_DB_PATH"]

    if not os.environ.get("SAFEHOME_DB_PATH"):
        db_path = pathlib.Path(tempfile.gettempdir()) / f"safehome_redteam_{uuid.uuid4().hex}.db"
        os.environ["SAFEHOME_DB_PATH"] = str(db_path)

    os.environ.setdefault("JWT_SECRET", "redteam-only-jwt-secret-not-a-real-secret")
    os.environ.setdefault("JWT_EXPIRE_MINUTES", "30")
    os.environ.setdefault("JWT_REMEMBER_EXPIRE_MINUTES", "43200")
    os.environ.setdefault("RPI_INTERNAL_TOKEN", "redteam-only-rpi-token-not-a-real-secret")
    os.environ.setdefault("OPENAI_API_KEY", "")  # 1차 구현은 무인 LLM 호출 없음
    os.environ.setdefault("CORS_ALLOWED_ORIGINS", "*")
    os.environ.setdefault("SCAN_RUNNING_TIMEOUT_MINUTES", "15")

    os.environ[_TEST_ENV_MARKER] = "1"
    return os.environ["SAFEHOME_DB_PATH"]
