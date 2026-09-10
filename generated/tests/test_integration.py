"""Cross-cutting integration tests — acceptance_criteria.md (whole document),
CLAUDE.md §13 Final Gate items.

Exercises the full chain: signup/login -> Home -> Scan trigger -> RPi
progress/result (real analysis) -> Risk List -> Risk Detail -> Guide ->
Action Plan -> StepProgress -> Re-scan -> IssueResolution, plus the
display_score/display_level transform and the RiskItemResult vs
SecurityIssue distinction, in one continuous flow per acceptance_criteria.md
§5/§6/§7/§8/§11/§12.

`trigger_rpi_scan` is the only faked boundary (see test_scan.py docstring).
"""

from __future__ import annotations

import datetime as dt

import pytest

from .conftest import TEST_RPI_TOKEN, auth_headers

pytestmark = pytest.mark.asyncio

RPI_HEADERS = {"X-RPi-Internal-Token": TEST_RPI_TOKEN}


def _device_payload(ip: str, **overrides) -> dict:
    payload = {
        "ip": ip,
        "mac": None,
        "hostname": None,
        "ports": [{"port": 23, "protocol": "tcp", "state": "open"}],
        "services": [
            {"port": 23, "service_name": "telnet", "product": None, "version": None, "raw_banner": None}
        ],
        "os_fingerprint": None,
        "os_cpe": None,
        "tls": [],
        "nse_findings": [],
        "auth_probe": {"method": "passive", "raw_result": "no login attempted"},
        "scan_time": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    payload.update(overrides)
    return payload


async def test_full_flow_scan_to_guide_to_step_progress_to_rescan_resolution(
    client, signed_up_user, home_with_agent, monkeypatch
):
    headers = auth_headers(signed_up_user["token"])

    async def _fake_trigger(*args, **kwargs):
        return None

    monkeypatch.setattr("generated.api.routers.scan.trigger_rpi_scan", _fake_trigger)

    # 1) Trigger scan -> QUEUED/RUNNING (status is the only lifecycle truth).
    start = await client.post(f"/api/homes/{home_with_agent['id']}/scans", json={}, headers=headers)
    assert start.status_code == 202
    scan_id = start.json()["scan_id"]
    assert start.json()["status"] == "running"

    # 2) RPi reports the 3 observation stages in order; status stays RUNNING.
    for stage in ("network_check", "device_discovery", "service_port_scan"):
        prog = await client.post(
            "/api/rpi/scan-progress", json={"scan_id": scan_id, "stage": stage}, headers=RPI_HEADERS
        )
        assert prog.status_code == 202
    mid = await client.get(f"/api/scans/{scan_id}", headers=headers)
    assert mid.json()["status"] == "running"
    assert mid.json()["stage"] == "service_port_scan"

    # 3) RPi submits final result -> real analysis runs -> COMPLETED only
    #    after risk_items/security_issues/risk_assessments are persisted.
    result = await client.post(
        "/api/rpi/scan",
        json={"scan_id": scan_id, "devices": [_device_payload("192.168.99.70")]},
        headers=RPI_HEADERS,
    )
    assert result.status_code == 202

    final = await client.get(f"/api/scans/{scan_id}", headers=headers)
    assert final.json()["status"] == "completed"
    assert final.json()["stage"] == "risk_calculation"

    # 4) Device + exactly 8 RiskItemResult (score engine) with a display
    #    transform layered on top, original risk_score/level untouched.
    devices = (await client.get(f"/api/homes/{home_with_agent['id']}/devices", headers=headers)).json()
    device = devices[0]
    risk_items_resp = await client.get(f"/api/devices/{device['id']}/risk-items", headers=headers)
    risk_items_body = risk_items_resp.json()
    assert len(risk_items_body["risk_items"]) == 8
    latest = risk_items_body["latest_risk"]
    assert latest["display_score"] == pytest.approx(latest["risk_score"] * (100 / 9.60), abs=0.01)
    expected_display_level = {"low": "safe", "medium": "warning", "high": "danger", "critical": "danger"}[
        latest["risk_level"]
    ]
    assert latest["display_level"] == expected_display_level

    # 5) Risk List -> Risk Detail (SecurityIssue is a *different* thing from
    #    the 8 RiskItemResult rows above — there can be fewer or more).
    risk_list = (await client.get(f"/api/homes/{home_with_agent['id']}/security-issues", headers=headers)).json()["issues"]
    assert len(risk_list) >= 1
    telnet_issue = next(i for i in risk_list if i["affected_service"] == "telnet")
    detail = await client.get(f"/api/security-issues/{telnet_issue['id']}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["evidence"]  # Risk Detail carries technical evidence

    # 6) Guide -> Action Plan.
    guide = await client.get(f"/api/security-issues/{telnet_issue['id']}/guide", headers=headers)
    assert guide.status_code == 200
    steps = guide.json()["steps"]
    assert len(steps) >= 1
    assert [s["step_order"] for s in steps] == list(range(1, len(steps) + 1))

    # 7) StepProgress: self-report, no gate, does not touch IssueResolution.
    step_id = steps[0]["id"]
    progress = await client.post(
        f"/api/action-steps/{step_id}/progress", json={"completed": True}, headers=headers
    )
    assert progress.status_code == 200
    resolution_before = await client.get(
        f"/api/security-issues/{telnet_issue['id']}/resolution", headers=headers
    )
    assert resolution_before.json() is None
    still_open = await client.get(f"/api/security-issues/{telnet_issue['id']}", headers=headers)
    assert still_open.json()["status"] == "open"

    # 8) Re-scan: telnet gone -> IssueResolution.resolved via analysis only.
    start2 = await client.post(f"/api/homes/{home_with_agent['id']}/scans", json={}, headers=headers)
    scan_id_2 = start2.json()["scan_id"]
    await client.post(
        "/api/rpi/scan",
        json={"scan_id": scan_id_2, "devices": [_device_payload("192.168.99.70", services=[], ports=[])]},
        headers=RPI_HEADERS,
    )
    resolution_after = await client.get(
        f"/api/security-issues/{telnet_issue['id']}/resolution", headers=headers
    )
    assert resolution_after.status_code == 200
    assert resolution_after.json()["resolved"] is True
    resolved_issue = await client.get(f"/api/security-issues/{telnet_issue['id']}", headers=headers)
    assert resolved_issue.json()["status"] == "resolved"

    # StepProgress row from step 7 is untouched/independent of this resolution.
    step_check = await client.get(f"/api/security-issues/{telnet_issue['id']}/guide", headers=headers)
    same_step = next(s for s in step_check.json()["steps"] if s["id"] == step_id)
    assert same_step["my_progress"]["completed"] is True


async def test_unknown_confidence_item_is_not_displayed_as_safe(
    client, signed_up_user, home_with_agent, monkeypatch
):
    """A device with literally nothing observable (no services/tls/os
    fingerprint) should still produce 8 RiskItemResult rows, several of
    which are `confidence=unknown` — the API must expose that literally,
    never silently upgrading it to a "safe" looking value."""
    headers = auth_headers(signed_up_user["token"])

    async def _fake_trigger(*args, **kwargs):
        return None

    monkeypatch.setattr("generated.api.routers.scan.trigger_rpi_scan", _fake_trigger)

    start = await client.post(f"/api/homes/{home_with_agent['id']}/scans", json={}, headers=headers)
    scan_id = start.json()["scan_id"]
    empty_device = _device_payload("192.168.99.80", services=[], ports=[], tls=[])
    await client.post("/api/rpi/scan", json={"scan_id": scan_id, "devices": [empty_device]}, headers=RPI_HEADERS)

    devices = (await client.get(f"/api/homes/{home_with_agent['id']}/devices", headers=headers)).json()
    device_id = devices[0]["id"]
    risk_items = (await client.get(f"/api/devices/{device_id}/risk-items", headers=headers)).json()["risk_items"]

    confidences = {i["item_number"]: i["confidence"] for i in risk_items}
    # item 1 (protocol) and item 3 (credentials) have no evidence at all here
    # -> UNKNOWN, exposed as the literal string, not coerced to "confirmed".
    assert confidences[1] == "unknown"
    assert confidences[3] == "unknown"


async def test_frontend_backend_dto_field_names_match_openapi_contract(client, signed_up_user, home):
    """A lightweight DTO-shape contract check standing in for full
    frontend<->backend integration (frontend build/typecheck already
    verified separately per tester.md §14) — the fields the frontend
    (`generated/frontend/lib/api.ts`) expects on core responses are exactly
    what schemas.py defines and the live API actually returns."""
    headers = auth_headers(signed_up_user["token"])
    resp = await client.get("/api/homes", headers=headers)
    assert resp.status_code == 200
    home_dto = resp.json()[0]
    assert set(home_dto.keys()) == {
        "id",
        "name",
        "active_probing_consent",
        "rpi_ip_address",
        "created_at",
    }


async def test_empty_state_security_issues_list_is_empty_not_error(client, signed_up_user, home):
    """Loading/Empty/Error states (tester.md §12): a Home with no scans yet
    must return an empty list, not a 404/500."""
    headers = auth_headers(signed_up_user["token"])
    resp = await client.get(f"/api/homes/{home['id']}/security-issues", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["issues"] == []
