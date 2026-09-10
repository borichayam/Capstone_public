"""Guide Agent — 규칙 기반 보안 가이드와 Action Plan(LLM 미사용).

CLAUDE.md/guide.md 참고. `build_action_plan`이 backend_api가 호출하는 진입점이다
(generated/api/dependencies.py::call_build_action_plan 참고).
"""

from .action_plan import build_action_plan

__all__ = ["build_action_plan"]
