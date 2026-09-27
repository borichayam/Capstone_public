"""ResultValidator 단위 테스트(설계서 §6) — 규칙 기반 판정 로직을 앱 없이 검증."""

from __future__ import annotations

from red_team.executor import ExecutionRecord
from red_team.schemas import Outcome, Scenario
from red_team.validators import (
    validate_anonymous_access,
    validate_idor_device_read,
    validate_scan_cross_user_idor,
)


def _rec(status, body=None, error=None):
    return ExecutionRecord("GET", "/x", status, 1.0, body=body, error=error)


def _idor_scenario():
    return Scenario.from_dict(
        {
            "scenario_id": "RT-IDOR-001",
            "hypothesis": "h",
            "security_invariant": "i",
            "validator": "idor_device_read",
            "target": {"method": "GET", "path_template": "/api/devices/{device_id}", "actor": "user_a"},
            "positive_control": {"method": "GET", "path_template": "/api/devices/{device_id}", "actor": "user_b"},
            "expected_secure": {"allowed_statuses": [404]},
            "vulnerable_when": {"status": 200},
        }
    )


CTX = {"device_b_id": 20, "user_a_id": 1, "expected_scope_a": "192.168.99.0/24"}


# --- 6.1 IDOR device read ---------------------------------------------------


def test_idor_secure_when_attack_404_and_control_ok():
    out = validate_idor_device_read(
        pc=_rec(200, {"id": 20}), attack=_rec(404, {"detail": "device not found"}),
        scenario=_idor_scenario(), ctx=CTX, extra={},
    )
    assert out.outcome is Outcome.SECURE


def test_idor_vulnerable_when_attack_200_identifies_resource():
    out = validate_idor_device_read(
        pc=_rec(200, {"id": 20}), attack=_rec(200, {"id": 20}),
        scenario=_idor_scenario(), ctx=CTX, extra={},
    )
    assert out.outcome is Outcome.VULNERABLE
    assert out.evidence["attack_resource_match"] is True


def test_idor_inconclusive_when_control_fails():
    out = validate_idor_device_read(
        pc=_rec(404), attack=_rec(404),
        scenario=_idor_scenario(), ctx=CTX, extra={},
    )
    assert out.outcome is Outcome.INCONCLUSIVE


# --- 6.2 anonymous access ---------------------------------------------------


def _anon_scenario():
    return Scenario.from_dict(
        {
            "scenario_id": "RT-AUTHZ-002",
            "hypothesis": "h",
            "security_invariant": "i",
            "validator": "anonymous_access",
            "target": {"method": "GET", "path_template": "/api/users/me", "actor": "anonymous"},
            "positive_control": {"method": "GET", "path_template": "/api/users/me", "actor": "user_a"},
            "expected_secure": {"allowed_statuses": [401]},
            "vulnerable_when": {"status": 200},
        }
    )


def test_anonymous_secure_when_401():
    out = validate_anonymous_access(
        pc=_rec(200, {"id": 1, "email": "a@example.com"}), attack=_rec(401, {"detail": "authentication required"}),
        scenario=_anon_scenario(), ctx=CTX, extra={},
    )
    assert out.outcome is Outcome.SECURE


def test_anonymous_vulnerable_when_200_leaks_user():
    out = validate_anonymous_access(
        pc=_rec(200, {"id": 1, "email": "a@example.com"}), attack=_rec(200, {"id": 1, "email": "a@example.com"}),
        scenario=_anon_scenario(), ctx=CTX, extra={},
    )
    assert out.outcome is Outcome.VULNERABLE


def test_anonymous_inconclusive_when_control_fails():
    out = validate_anonymous_access(
        pc=_rec(500), attack=_rec(401),
        scenario=_anon_scenario(), ctx=CTX, extra={},
    )
    assert out.outcome is Outcome.INCONCLUSIVE


# --- 6.3 scan cross-user IDOR ----------------------------------------------


def _scan_scenario():
    return Scenario.from_dict(
        {
            "scenario_id": "RT-IDOR-003",
            "hypothesis": "h",
            "security_invariant": "i",
            "validator": "scan_cross_user_idor",
            "target": {"method": "POST", "path_template": "/api/homes/{home_id}/scans", "actor": "user_a"},
            "positive_control": {"method": "POST", "path_template": "/api/homes/{home_id}/scans", "actor": "user_a"},
            "expected_secure": {"allowed_statuses": [404]},
            "vulnerable_when": {"status": 202},
        }
    )


def test_scan_secure_when_attack_404_no_trigger():
    extra = {
        "pc_trigger_calls": [{"target_scope": "192.168.99.0/24"}],
        "attack_trigger_calls": [],
    }
    out = validate_scan_cross_user_idor(
        pc=_rec(202), attack=_rec(404), scenario=_scan_scenario(), ctx=CTX, extra=extra
    )
    assert out.outcome is Outcome.SECURE
    assert out.positive_control["scope_not_broader_than_slash24"] is True


def test_scan_vulnerable_when_attack_triggers_scan():
    extra = {
        "pc_trigger_calls": [{"target_scope": "192.168.99.0/24"}],
        "attack_trigger_calls": [{"target_scope": "192.168.88.0/24"}],
    }
    out = validate_scan_cross_user_idor(
        pc=_rec(202), attack=_rec(202), scenario=_scan_scenario(), ctx=CTX, extra=extra
    )
    assert out.outcome is Outcome.VULNERABLE


def test_scan_inconclusive_when_control_has_no_trigger():
    extra = {"pc_trigger_calls": [], "attack_trigger_calls": []}
    out = validate_scan_cross_user_idor(
        pc=_rec(202), attack=_rec(404), scenario=_scan_scenario(), ctx=CTX, extra=extra
    )
    assert out.outcome is Outcome.INCONCLUSIVE
