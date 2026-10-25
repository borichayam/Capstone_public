"""엔드투엔드 실행 테스트 — 세 시나리오를 실제 SafeHome ASGI 앱에 대해 실행하고,
대조군 성립 + 규칙 판정 + 보고서 생성까지 파이프라인 전체를 검증한다.

격리 테스트베드는 일부 소유권 검사를 의도적으로 약화한 복제본이다. 이 테스트는
결과를 미리 주입하지 않고 실제 대조군과 공격 요청으로 두 취약 경로와 한 방어
경로를 구분하는지 검증한다.
"""

from __future__ import annotations

import pytest

from red_team.config import RedTeamConfig
from red_team.orchestrator import run
from red_team.reporter import write_json_report, write_markdown_report
from red_team.schemas import Outcome

pytestmark = pytest.mark.asyncio


async def test_all_three_scenarios_run_and_report_observed_outcomes(tmp_path):
    config = RedTeamConfig(report_dir=tmp_path)
    results, run_id, config_hash = await run(config)

    by_id = {r.scenario_id: r for r in results}
    assert set(by_id) == {"RT-IDOR-001", "RT-AUTHZ-002", "RT-IDOR-003"}

    expected = {
        "RT-IDOR-001": Outcome.VULNERABLE,
        "RT-AUTHZ-002": Outcome.SECURE,
        "RT-IDOR-003": Outcome.VULNERABLE,
    }
    for scenario_id, result in by_id.items():
        assert result.outcome is expected[scenario_id], f"{scenario_id}: {result.reason}"
        assert result.generation_status.value == "TEMPLATE"
        assert result.execution_status.value == "COMPLETED"
        # 대조군이 실제로 성립했는지 확인(단순 부재 404 와 구분).
        assert result.positive_control.get("status") in (200, 202)

    # 6.3: 대조군이 관찰한 유도 스코프가 /24 이며 그보다 넓지 않아야 한다(부가 증거).
    scan_pc = by_id["RT-IDOR-003"].positive_control
    assert scan_pc["observed_target_scope"] == "192.168.99.0/24"
    assert scan_pc["scope_not_broader_than_slash24"] is True

    # 민감정보 비저장: 증거에 토큰/Authorization/비밀번호가 없어야 한다.
    for result in results:
        blob = str(result.to_dict()).lower()
        assert "authorization" not in blob
        assert "bearer" not in blob
        assert "password" not in blob

    # 보고서 생성 검증.
    json_path = write_json_report(results, run_id, config_hash, tmp_path)
    md_path = write_markdown_report(results, run_id, config_hash, tmp_path)
    assert json_path.exists() and json_path.stat().st_size > 0
    assert md_path.exists() and md_path.stat().st_size > 0
