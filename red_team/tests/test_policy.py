"""PolicyGate 단위 테스트(설계서 §7) — 허용 목록·범위 하드 중단."""

from __future__ import annotations

import pytest

from red_team.config import RedTeamConfig
from red_team.policy import PolicyGate, PolicyViolation
from red_team.schemas import Scenario


def _scenario(target_method, target_path, pc_method, pc_path) -> Scenario:
    return Scenario.from_dict(
        {
            "scenario_id": "RT-TEST-999",
            "hypothesis": "h",
            "security_invariant": "i",
            "validator": "idor_device_read",
            "target": {"method": target_method, "path_template": target_path, "actor": "user_a"},
            "positive_control": {"method": pc_method, "path_template": pc_path, "actor": "user_b"},
            "expected_secure": {"allowed_statuses": [404]},
            "vulnerable_when": {"status": 200},
        }
    )


def test_allowed_target_passes():
    gate = PolicyGate(RedTeamConfig())
    assert gate.check_target("GET", "/api/devices/{device_id}").allowed is True


def test_unlisted_target_is_blocked():
    gate = PolicyGate(RedTeamConfig())
    decision = gate.check_target("POST", "/api/not-a-discovered-route")
    assert decision.allowed is False


def test_scenario_with_unlisted_target_is_blocked():
    gate = PolicyGate(RedTeamConfig())
    scenario = _scenario("GET", "/api/admin/secrets", "GET", "/api/devices/{device_id}")
    assert gate.check_scenario(scenario).allowed is False


def test_scenario_with_all_allowed_targets_passes():
    gate = PolicyGate(RedTeamConfig())
    scenario = _scenario(
        "GET", "/api/devices/{device_id}", "GET", "/api/devices/{device_id}"
    )
    assert gate.check_scenario(scenario).allowed is True


def test_base_url_mismatch_is_hard_stop():
    gate = PolicyGate(RedTeamConfig())
    gate.assert_base_url_allowed("http://testserver")  # allowed, no raise
    with pytest.raises(PolicyViolation):
        gate.assert_base_url_allowed("http://192.168.0.5:8000")
