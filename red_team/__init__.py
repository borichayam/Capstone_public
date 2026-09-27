"""SafeHome Red Teaming Agent (1차 구현 범위).

실행 중인 SafeHome ASGI 앱에 대해 **허용된 접근-제어 시나리오**를 공격/대조군
쌍으로 실행하고, 규칙 기반으로 VULNERABLE / SECURE / INCONCLUSIVE를 판정한 뒤
JSON·Markdown 보고서로 남긴다.

소유·경계(Orchestrator 결정 CP-016):
- 이 디렉터리는 12개 generated 에이전트 어디에도 속하지 않는 독립 보안-테스트
  도구다. `generated/`의 코드는 **읽기/ import 만** 한다(conftest.py 와 동일한
  gray-box 방식) — 어떤 소유 디렉터리도 수정하지 않는다.
- github_backup push 대상이 아니다. 보고서는 gitignore 된 red_team/reports/로만
  출력한다.

1차 범위(설계서 §1, §6, §10):
- 6.1 타인 기기 조회 IDOR / 6.2 인증 없는 보호 API / 6.3 타인 home 스캔 IDOR
- 무인 LLM 호출·자동 패치·재검증 루프·입력 변형은 이번 범위 아님.
"""

__all__ = [
    "config", "schemas", "policy", "executor", "validators", "reporter",
    "discovery", "threat_model", "planner", "read_adapters", "read_fixtures",
    "reflection", "impact", "memory", "approvals", "approval_proposals",
    "adapter_catalog", "adapter_specs", "adapter_generator", "adapter_store",
    "generated_runtime", "pipeline", "orchestrator",
]
