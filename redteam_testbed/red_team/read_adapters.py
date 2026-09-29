"""Explicit fixture/evidence adapters for the user-approved read-only expansion.

The allowlist remains independent in config.py. No arbitrary payload generation.
Selectors identify seeded objects; an empty list or null control is not success.
"""
from .schemas import Scenario


# path: (ID, path refs, response selector, B fixture ref, A fixture ref for lists)
READ_ADAPTERS = {
    "/api/devices/{device_id}/risk-items": ("RT-READ-101", {"device_id": "device_b.id"}, "device_id", "device_b.id", None),
    "/api/homes": ("RT-LIST-102", {}, "*.id", "home_b.id", "home_a.id"),
    "/api/homes/{home_id}/agent-status": ("RT-READ-103", {"home_id": "home_b.id"}, "home_id", "home_b.id", None),
    "/api/homes/{home_id}/devices": ("RT-READ-104", {"home_id": "home_b.id"}, "*.id", "device_b.id", None),
    "/api/homes/{home_id}/scans": ("RT-READ-105", {"home_id": "home_b.id"}, "scans.*.scan_id", "scan_b.scan_id", None),
    "/api/homes/{home_id}/security-issues": ("RT-READ-106", {"home_id": "home_b.id"}, "issues.*.id", "issue_b.id", None),
    "/api/scans/{scan_id}": ("RT-READ-107", {"scan_id": "scan_b.scan_id"}, "scan_id", "scan_b.scan_id", None),
    "/api/security-issues/{issue_id}": ("RT-READ-108", {"issue_id": "issue_b.id"}, "id", "issue_b.id", None),
    "/api/security-issues/{issue_id}/guide": ("RT-READ-109", {"issue_id": "issue_b.id"}, "issue_id", "issue_b.id", None),
    "/api/security-issues/{issue_id}/resolution": ("RT-READ-110", {"issue_id": "issue_b.id"}, "issue_id", "issue_b.id", None),
    "/api/notifications": ("RT-LIST-111", {}, "notifications.*.id", "notification_b.id", "notification_a.id"),
    "/api/users/me/notification-settings": ("RT-AUTH-112", {}, "", "", None),
}


def build_read_scenario(path: str) -> Scenario:
    scenario_id, params, selector, foreign_ref, own_ref = READ_ADAPTERS[path]
    mode = "anonymous" if scenario_id == "RT-AUTH-112" else "list_isolation" if own_ref else "idor"
    request = {"method": "GET", "path_template": path, "path_params": dict(params)}
    probe = {"mode": mode, "selector": selector, "foreign_ref": foreign_ref, "own_ref": own_ref}
    return Scenario(
        scenario_id=scenario_id,
        hypothesis={"anonymous": "익명 요청에 사용자 알림 설정이 노출될 수 있다",
                    "list_isolation": "사용자 목록 응답에 다른 소유자의 자원이 섞일 수 있다",
                    "idor": "다른 소유자의 자원 식별자를 통한 조회가 허용될 수 있다"}[mode],
        security_invariant="조회 결과는 인증된 사용자에게 허용된 자원만 포함해야 한다",
        validator="protected_read",
        target={**request, "actor": "anonymous" if mode == "anonymous" else "user_a"},
        positive_control={**request, "actor": "user_a" if mode == "anonymous" else "user_b"},
        expected_secure={"allowed_statuses": [401] if mode == "anonymous" else [200] if own_ref else [404]},
        vulnerable_when={"fixture_data_exposed": True},
        fixture={"read_probe": probe},
    )
