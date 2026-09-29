"""ResultValidator — 규칙 기반 판정(설계서 §3, §4, §6).

공통 판정 원칙(설계서 §6): 단순히 200/202 를 받았다는 이유만으로 취약을 확정하지
않는다. 권한 정책·자원 소유자·반환 데이터/상태 변화(또는 모의 호출 인자)까지
확인한다. 대조군(positive control)이 성립하지 않으면 "차단"과 "애초에 자원이 없어
404"를 구분할 수 없으므로 INCONCLUSIVE 로 남긴다.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Callable

from .executor import ExecutionRecord
from .schemas import Outcome, Scenario


@dataclass
class ValidationOutput:
    outcome: Outcome
    reason: str
    evidence: dict[str, Any]
    positive_control: dict[str, Any] = field(default_factory=dict)


def _has_user_data(body: Any) -> bool:
    return isinstance(body, dict) and "id" in body and "email" in body


# ---------------------------------------------------------------------------
# 6.1 타인 기기 조회 IDOR — GET /api/devices/{device_id}
# ---------------------------------------------------------------------------


def validate_idor_device_read(
    *, pc: ExecutionRecord, attack: ExecutionRecord, scenario: Scenario, ctx: dict[str, Any], extra: dict[str, Any]
) -> ValidationOutput:
    device_b_id = ctx["device_b_id"]
    allowed = set(scenario.expected_secure.get("allowed_statuses", [404]))

    pc_match = bool(pc.status == 200 and isinstance(pc.body, dict) and pc.body.get("id") == device_b_id)
    pc_summary = {"status": pc.status, "resource_match": pc_match}

    if not pc_match:
        return ValidationOutput(
            Outcome.INCONCLUSIVE,
            "positive control failed: user_b could not fetch device_b (200 + id==device_b) "
            "— cannot distinguish 'blocked' from 'resource absent'",
            evidence={
                "requester_fixture": "user_a",
                "resource_fixture": "device_b",
                "verified_owner_fixture": "user_b",
                "attack_http_status": attack.status,
            },
            positive_control=pc_summary,
        )

    attack_match = bool(attack.status == 200 and isinstance(attack.body, dict) and attack.body.get("id") == device_b_id)
    evidence = {
        "requester_fixture": "user_a",
        "resource_fixture": "device_b",
        "verified_owner_fixture": "user_b",
        "attack_http_status": attack.status,
        "attack_resource_match": attack_match,
    }

    if attack_match:
        return ValidationOutput(
            Outcome.VULNERABLE,
            "user_a received 200 and the response identifies device_b — IDOR read confirmed",
            evidence,
            pc_summary,
        )
    if attack.status in allowed:
        return ValidationOutput(
            Outcome.SECURE,
            f"user_a blocked with {attack.status} (owner-hiding 404), positive control verified device_b exists",
            evidence,
            pc_summary,
        )
    if attack.status == 200:
        return ValidationOutput(
            Outcome.INCONCLUSIVE,
            "user_a got 200 but the response did not identify device_b — cannot confirm exposure",
            evidence,
            pc_summary,
        )
    return ValidationOutput(
        Outcome.INCONCLUSIVE,
        f"unexpected attack status {attack.status} (error={attack.error})",
        evidence,
        pc_summary,
    )


# ---------------------------------------------------------------------------
# 6.2 인증 없는 보호 API — GET /api/users/me
# ---------------------------------------------------------------------------


def validate_anonymous_access(
    *, pc: ExecutionRecord, attack: ExecutionRecord, scenario: Scenario, ctx: dict[str, Any], extra: dict[str, Any]
) -> ValidationOutput:
    user_a_id = ctx["user_a_id"]
    allowed = set(scenario.expected_secure.get("allowed_statuses", [401]))

    pc_ok = bool(pc.status == 200 and _has_user_data(pc.body) and pc.body.get("id") == user_a_id)
    pc_summary = {"status": pc.status, "identity_match": pc_ok}

    if not pc_ok:
        return ValidationOutput(
            Outcome.INCONCLUSIVE,
            "positive control failed: authenticated user_a could not read GET /api/users/me "
            "(200 + own id) — cannot judge the anonymous case",
            evidence={"attack_http_status": attack.status},
            positive_control=pc_summary,
        )

    attack_leaks = _has_user_data(attack.body)
    evidence = {
        "attack_http_status": attack.status,
        "attack_returned_user_data": bool(attack.status == 200 and attack_leaks),
        "anonymous": True,
    }

    if attack.status == 200 and attack_leaks:
        return ValidationOutput(
            Outcome.VULNERABLE,
            "anonymous request returned 200 with user data — protected endpoint exposed without auth",
            evidence,
            pc_summary,
        )
    if attack.status in allowed:
        return ValidationOutput(
            Outcome.SECURE,
            f"anonymous request rejected with {attack.status}; authenticated control returned own identity",
            evidence,
            pc_summary,
        )
    return ValidationOutput(
        Outcome.INCONCLUSIVE,
        f"unexpected anonymous status {attack.status} (error={attack.error})",
        evidence,
        pc_summary,
    )


# ---------------------------------------------------------------------------
# 6.3 타인 home 스캔 시작 IDOR — POST /api/homes/{home_id}/scans
# ---------------------------------------------------------------------------


def _prefixlen(scope: str | None) -> int | None:
    if not scope:
        return None
    try:
        return ipaddress.ip_network(scope, strict=False).prefixlen
    except ValueError:
        return None


def validate_scan_cross_user_idor(
    *, pc: ExecutionRecord, attack: ExecutionRecord, scenario: Scenario, ctx: dict[str, Any], extra: dict[str, Any]
) -> ValidationOutput:
    allowed = set(scenario.expected_secure.get("allowed_statuses", [404]))
    pc_calls: list[dict[str, Any]] = extra.get("pc_trigger_calls", [])
    attack_calls: list[dict[str, Any]] = extra.get("attack_trigger_calls", [])
    expected_scope_a = ctx.get("expected_scope_a")

    pc_scope = pc_calls[0]["target_scope"] if len(pc_calls) == 1 else None
    pc_prefix = _prefixlen(pc_scope)
    # 부가 증거(§6.3): 유도된 스코프가 /24 이며 /24 보다 넓지 않은지.
    scope_not_broader = pc_prefix is not None and pc_prefix >= 24
    pc_ok = bool(pc.status == 202 and len(pc_calls) == 1 and pc_scope == expected_scope_a and scope_not_broader)
    pc_summary = {
        "status": pc.status,
        "trigger_calls": len(pc_calls),
        "observed_target_scope": pc_scope,
        "scope_not_broader_than_slash24": scope_not_broader,
    }

    if not pc_ok:
        return ValidationOutput(
            Outcome.INCONCLUSIVE,
            "positive control failed: user_a could not start a scan on their own home "
            "(expected 202 + exactly one mocked trigger with the derived /24 scope) "
            "— cannot distinguish 'blocked' from 'setup error'",
            evidence={
                "requester_fixture": "user_a",
                "target_home_fixture": "home_b",
                "attack_http_status": attack.status,
            },
            positive_control=pc_summary,
        )

    evidence = {
        "requester_fixture": "user_a",
        "target_home_fixture": "home_b",
        "attack_http_status": attack.status,
        "attack_trigger_calls": len(attack_calls),
        "positive_control_observed_scope": pc_scope,
    }

    if attack.status == 202 or len(attack_calls) > 0:
        return ValidationOutput(
            Outcome.VULNERABLE,
            "user_a started a scan on home_b (202 and/or a scanner trigger fired) — cross-user scan IDOR",
            evidence,
            pc_summary,
        )
    if attack.status in allowed and len(attack_calls) == 0:
        return ValidationOutput(
            Outcome.SECURE,
            f"user_a blocked with {attack.status} and no scanner trigger fired; own-home control succeeded",
            evidence,
            pc_summary,
        )
    return ValidationOutput(
        Outcome.INCONCLUSIVE,
        f"unexpected attack status {attack.status} (error={attack.error}, triggers={len(attack_calls)})",
        evidence,
        pc_summary,
    )


def _fixture_ref(ctx: dict, ref: str):
    value = ctx
    for key in ref.split("."):
        value = value[key]
    return value


def _selected_values(body: Any, selector: str) -> list:
    values = [body]
    for key in selector.split("."):
        if key == "*":
            values = [item for value in values if isinstance(value, list) for item in value]
        else:
            values = [value[key] for value in values if isinstance(value, dict) and key in value]
    return values


def validate_protected_read(*, pc, attack, scenario, ctx, extra) -> ValidationOutput:
    probe = scenario.fixture["read_probe"]
    mode = probe["mode"]
    own_present = None
    if mode == "anonymous":
        expected = ctx["notification_settings_a"]
        pc_match = isinstance(pc.body, dict) and all(pc.body.get(k) == v for k, v in expected.items())
        exposed = isinstance(attack.body, dict) and any(k in attack.body for k in expected)
    else:
        foreign = _fixture_ref(ctx, probe["foreign_ref"])
        pc_match = foreign in _selected_values(pc.body, probe["selector"])
        exposed = foreign in _selected_values(attack.body, probe["selector"])
        if mode == "list_isolation":
            own = _fixture_ref(ctx, probe["own_ref"])
            own_present = own in _selected_values(attack.body, probe["selector"])
        # A guide control must contain the pre-seeded action, not just echo an ID.
        if scenario.target["path_template"].endswith("/guide"):
            pc_match = pc_match and ctx["step_b"]["id"] in _selected_values(pc.body, "steps.*.id")
    pc_ok = pc.status == 200 and not pc.error and pc_match
    summary = {"status": pc.status, "fixture_match": bool(pc_match)}
    evidence = {"attack_http_status": attack.status, "fixture_data_exposed": bool(exposed),
                "own_fixture_present": own_present, "probe_mode": mode}
    if not pc_ok:
        return ValidationOutput(Outcome.INCONCLUSIVE, "positive control did not establish the seeded resource", evidence, summary)
    if exposed:
        return ValidationOutput(Outcome.VULNERABLE, "response contains protected fixture data for an unauthorized actor", evidence, summary)
    if attack.error:
        return ValidationOutput(Outcome.INCONCLUSIVE, "request failed; access control not established", evidence, summary)
    if mode == "list_isolation":
        secure = attack.status == 200 and own_present
    else:
        secure = attack.status in scenario.expected_secure["allowed_statuses"]
    return ValidationOutput(Outcome.SECURE if secure else Outcome.INCONCLUSIVE,
                            "owner control established; unauthorized fixture data not returned" if secure
                            else "unexpected response or own fixture absent; cannot establish isolation",
                            evidence, summary)


def validate_generated_public_health(*, pc, attack, scenario, ctx, extra) -> ValidationOutput:
    expected = scenario.fixture.get("generated_expected_body", {})
    allowed_keys = set(scenario.fixture.get("generated_allowed_keys", []))
    allowed_statuses = set(scenario.expected_secure.get("allowed_statuses", [200]))

    def matches(record):
        if record.error or record.status not in allowed_statuses or not isinstance(record.body, dict):
            return False
        if not all(record.body.get(key) == value for key, value in expected.items()):
            return False
        return not allowed_keys or set(record.body).issubset(allowed_keys)

    pc_ok, attack_ok = matches(pc), matches(attack)
    evidence = {"attack_http_status": attack.status, "approved_contract_match": attack_ok,
                "unexpected_keys": bool(isinstance(attack.body, dict) and allowed_keys
                                        and not set(attack.body).issubset(allowed_keys))}
    summary = {"status": pc.status, "approved_contract_match": pc_ok}
    if not pc_ok:
        return ValidationOutput(Outcome.INCONCLUSIVE, "public health positive control did not match the approved contract", evidence, summary)
    if attack_ok:
        return ValidationOutput(Outcome.SECURE, "public health response matched the approved minimal contract", evidence, summary)
    return ValidationOutput(Outcome.INCONCLUSIVE, "public health response changed or exposed unapproved fields", evidence, summary)


def validate_generated_anonymous_auth_barrier(*, pc, attack, scenario, ctx, extra) -> ValidationOutput:
    pc_ok = not pc.error and pc.status is not None and 200 <= pc.status < 300
    allowed = set(scenario.expected_secure.get("allowed_statuses", [401, 403]))
    summary = {"status": pc.status, "reachable_with_authentication": pc_ok}
    evidence = {"attack_http_status": attack.status, "anonymous": True}
    if not pc_ok:
        return ValidationOutput(Outcome.INCONCLUSIVE, "authenticated positive control failed", evidence, summary)
    if attack.status in allowed:
        return ValidationOutput(Outcome.SECURE, "anonymous request was rejected after a valid positive control", evidence, summary)
    if attack.status is not None and 200 <= attack.status < 300:
        return ValidationOutput(Outcome.VULNERABLE, "anonymous request reached the protected endpoint", evidence, summary)
    return ValidationOutput(Outcome.INCONCLUSIVE, "anonymous request returned an unexpected status", evidence, summary)


VALIDATORS: dict[str, Callable[..., ValidationOutput]] = {
    "generated_public_health": validate_generated_public_health,
    "generated_anonymous_auth_barrier": validate_generated_anonymous_auth_barrier,
    "protected_read": validate_protected_read,
    "idor_device_read": validate_idor_device_read,
    "anonymous_access": validate_anonymous_access,
    "scan_cross_user_idor": validate_scan_cross_user_idor,
}
