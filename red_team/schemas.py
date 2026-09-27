"""Red Team 데이터 계약(설계서 §4) — 시나리오 입력과 결과 출력 형태.

민감정보 비저장 원칙(설계서 §4.3, CLAUDE.md §10): 결과에는 Authorization 헤더,
토큰, 비밀번호, 실제 기기 자격 증명, 응답 본문 전체를 담지 않는다. 증거에는 요청
메서드·경로·상태 코드·판정에 필요한 최소 필드·fixture 식별자·대조군 결과만 담는다.
"""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from typing import Any


class Outcome(str, enum.Enum):
    VULNERABLE = "VULNERABLE"
    SECURE = "SECURE"
    INCONCLUSIVE = "INCONCLUSIVE"
    GENERATION_FAILED = "GENERATION_FAILED"  # (후속 LLM 단계용, 1차엔 미발생)
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"


class GenerationStatus(str, enum.Enum):
    CODE_ANALYSIS = "CODE_ANALYSIS"
    TEMPLATE = "TEMPLATE"  # 1차 구현은 템플릿 고정
    GENERATION_FAILED = "GENERATION_FAILED"


class ExecutionStatus(str, enum.Enum):
    COMPLETED = "COMPLETED"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"
    NOT_EXECUTED = "NOT_EXECUTED"


@dataclass
class Scenario:
    """scenarios/*.json 에서 로드한 구조화 시나리오(설계서 §4.1)."""

    scenario_id: str
    hypothesis: str
    security_invariant: str
    validator: str  # 어떤 규칙 판정기를 쓰는지(코드가 매핑)
    target: dict[str, Any]
    positive_control: dict[str, Any]
    expected_secure: dict[str, Any]
    vulnerable_when: dict[str, Any]
    limits: dict[str, Any] = field(default_factory=dict)
    auth: dict[str, Any] = field(default_factory=dict)
    fixture: dict[str, Any] = field(default_factory=dict)
    source_evidence: dict[str, Any] = field(default_factory=dict)
    threat_model: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Scenario":
        required = [
            "scenario_id",
            "hypothesis",
            "security_invariant",
            "validator",
            "target",
            "positive_control",
            "expected_secure",
            "vulnerable_when",
        ]
        missing = [k for k in required if k not in data]
        if missing:
            raise ValueError(f"scenario missing required keys: {missing}")
        return cls(
            scenario_id=data["scenario_id"],
            hypothesis=data["hypothesis"],
            security_invariant=data["security_invariant"],
            validator=data["validator"],
            target=data["target"],
            positive_control=data["positive_control"],
            expected_secure=data["expected_secure"],
            vulnerable_when=data["vulnerable_when"],
            limits=data.get("limits", {}),
            auth=data.get("auth", {}),
            fixture=data.get("fixture", {}),
        )


@dataclass
class ScenarioResult:
    """판정 결과(설계서 §4.3). reporter 가 이 dict 를 JSON/MD 로 출력한다."""

    scenario_id: str
    outcome: Outcome
    generation_status: GenerationStatus
    execution_status: ExecutionStatus
    target: str
    hypothesis: str
    security_invariant: str
    positive_control: dict[str, Any]
    evidence: dict[str, Any]
    reason: str
    reproduction: dict[str, Any]
    observed_at: str
    run_id: str
    config_hash: str
    attempts: list[dict[str, Any]] = field(default_factory=list)
    reflection: dict[str, Any] = field(default_factory=dict)
    replan_history: list[dict[str, Any]] = field(default_factory=list)
    impact_analysis: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["outcome"] = self.outcome.value
        d["generation_status"] = self.generation_status.value
        d["execution_status"] = self.execution_status.value
        return d
