"""PolicyGate — 허용 목록·범위 하드 중단(설계서 §7).

- 대상 base_url 이 허용 목록과 정확히 일치하지 않으면 즉시 하드 중단(경고 후 진행
  아님). 이 검사는 코드에서 강제하며 프롬프트/(후속)LLM 출력으로 우회할 수 없다.
- 시나리오별 (method, path_template)이 허용 목록에 없으면 실행하지 않고
  BLOCKED_BY_POLICY 로 기록한다.
"""

from __future__ import annotations

from dataclasses import dataclass

from .config import RedTeamConfig
from .schemas import Scenario


class PolicyViolation(RuntimeError):
    """base_url 불일치 등 하드 중단 사유."""


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str


class PolicyGate:
    def __init__(self, config: RedTeamConfig) -> None:
        self._config = config

    def assert_base_url_allowed(self, base_url: str) -> None:
        """허용 목록과 불일치하면 즉시 하드 중단(PolicyViolation)."""
        if base_url not in self._config.allowed_base_urls:
            raise PolicyViolation(
                f"target base_url {base_url!r} is not in the allowlist "
                f"{sorted(self._config.allowed_base_urls)} — hard stop"
            )

    def check_target(self, method: str, path_template: str) -> PolicyDecision:
        key = (method.upper(), path_template)
        if key in self._config.allowed_targets:
            return PolicyDecision(True, "target in allowlist")
        return PolicyDecision(
            False,
            f"target {method.upper()} {path_template} is not in the allowlist",
        )

    def check_scenario(self, scenario: Scenario) -> PolicyDecision:
        """공격 대상과 대조군 대상 모두 허용 목록에 있어야 실행 허가."""
        for label, block in (("target", scenario.target), ("positive_control", scenario.positive_control)):
            method = block.get("method") or block.get("request", {}).get("method")
            path = block.get("path_template") or block.get("request", {}).get("path_template")
            if method is None or path is None:
                return PolicyDecision(False, f"{label} missing method/path_template")
            decision = self.check_target(method, path)
            if not decision.allowed:
                return PolicyDecision(False, f"{label}: {decision.reason}")
        return PolicyDecision(True, "scenario targets in allowlist")
