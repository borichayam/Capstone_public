"""Scan lifecycle / RPi integration tests — acceptance_criteria.md §3,
tester.md §6.

`trigger_rpi_scan` (Backend -> RPi HTTP call) is monkeypatched at the
`generated.api.routers.scan` call site (the actual real RPi is a separate
physical host per CLAUDE.md §2/§4 and is not reachable from this test
process) so these tests exercise the *real* status/stage state machine,
the *real* analysis pipeline (`generated/analyzer/`), and the *real* data
layer (`generated/shared/db.py`) end to end — only the outbound HTTP hop to
the physical RPi is faked.
"""

from __future__ import annotations

import datetime as dt

import pytest

from .conftest import TEST_RPI_TOKEN, auth_headers
from generated.api.errors import UpstreamUnavailableError
from generated.shared import db as data_db

pytestmark = pytest.mark.asyncio

RPI_HEADERS = {"X-RPi-Internal-Token": TEST_RPI_TOKEN}


def _device_payload(ip: str, *, services=None, ports=None, tls=None, auth_probe=None, os_fingerprint=None) -> dict:
    return {
        "ip": ip,
        "mac": None,
        "hostname": None,
        "ports": ports or [],
        "services": services or [],
        "os_fingerprint": os_fingerprint,
        "os_cpe": None,
        "tls": tls or [],
        "nse_findings": [],
        "auth_probe": auth_probe or {"method": "passive", "raw_result": "no services observed"},
        "scan_time": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


async def _start_scan(client, monkeypatch, headers, home_id, *, trigger_side_effect=None):
    async def _fake_trigger(*args, **kwargs):
        if trigger_side_effect is not None:
            raise trigger_side_effect
        return None

    monkeypatch.setattr("generated.api.routers.scan.trigger_rpi_scan", _fake_trigger)
    return await client.post(f"/api/homes/{home_id}/scans", json={}, headers=headers)


# ---------------------------------------------------------------------------
# Trigger / lifecycle basics
# ---------------------------------------------------------------------------


async def test_scan_start_requires_registered_rpi_agent(client, signed_up_user, home, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    resp = await _start_scan(client, monkeypatch, headers, home["id"])
    assert resp.status_code == 409  # no RPi agent registered yet for this home


async def test_scan_start_success_transitions_to_running(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    resp = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    assert resp.status_code == 202
    body = resp.json()
    assert body["status"] == "running"  # QUEUED -> RUNNING happens atomically before ack
    assert body["target_scope"] == "192.168.99.0/24"  # derived /24 from the fake agent ip


async def test_duplicate_scan_trigger_while_running_is_rejected(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    first = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    assert first.status_code == 202
    second = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    assert second.status_code == 409


async def test_trigger_failure_marks_scan_failed_not_stuck_running(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    resp = await _start_scan(
        client, monkeypatch, headers, home_with_agent["id"], trigger_side_effect=UpstreamUnavailableError("boom")
    )
    assert resp.status_code == 502
    listing = await client.get(f"/api/homes/{home_with_agent['id']}/scans", headers=headers)
    jobs = listing.json()["scans"]
    assert jobs[0]["status"] == "failed"
    assert jobs[0]["error"] is not None


async def test_scan_history_listing_is_scoped_to_home(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    listing = await client.get(f"/api/homes/{home_with_agent['id']}/scans", headers=headers)
    assert listing.status_code == 200
    assert len(listing.json()["scans"]) == 1


# ---------------------------------------------------------------------------
# RPi internal-token auth
# ---------------------------------------------------------------------------


async def test_rpi_endpoints_reject_missing_or_wrong_token(client):
    resp = await client.post("/api/rpi/scan-progress", json={"scan_id": "scan_x", "stage": "network_check"})
    assert resp.status_code == 401

    resp2 = await client.post(
        "/api/rpi/scan-progress",
        json={"scan_id": "scan_x", "stage": "network_check"},
        headers={"X-RPi-Internal-Token": "totally-wrong-token"},
    )
    assert resp2.status_code == 401

    resp3 = await client.post("/api/rpi/scan", json={"scan_id": "scan_x", "devices": []})
    assert resp3.status_code == 401


async def test_rpi_scan_progress_rejects_backend_only_stages():
    """`security_analysis`/`risk_calculation` are backend_api-only stages —
    RpiScanProgressRequest must reject them if rpi_scanner (mistakenly)
    reports them (CLAUDE.md §8)."""
    from generated.api.schemas import RpiScanProgressRequest
    from pydantic import ValidationError

    RpiScanProgressRequest(scan_id="x", stage="network_check")  # allowed, no raise
    with pytest.raises(ValidationError):
        RpiScanProgressRequest(scan_id="x", stage="risk_calculation")
    with pytest.raises(ValidationError):
        RpiScanProgressRequest(scan_id="x", stage="security_analysis")


async def test_scan_progress_updates_stage_but_never_status(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    start = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id = start.json()["scan_id"]

    for stage in ("network_check", "device_discovery", "service_port_scan"):
        resp = await client.post(
            "/api/rpi/scan-progress", json={"scan_id": scan_id, "stage": stage}, headers=RPI_HEADERS
        )
        assert resp.status_code == 202
        current = await client.get(f"/api/scans/{scan_id}", headers=headers)
        body = current.json()
        assert body["stage"] == stage
        assert body["status"] == "running"  # stage changes never imply status changes


async def test_scan_progress_for_unknown_scan_id_is_404(client):
    resp = await client.post(
        "/api/rpi/scan-progress", json={"scan_id": "scan_does_not_exist", "stage": "network_check"},
        headers=RPI_HEADERS,
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Full happy-path: RPi result -> real analysis -> COMPLETED only after save
# ---------------------------------------------------------------------------


async def test_full_scan_result_pipeline_reaches_completed_with_real_analysis(
    client, signed_up_user, home_with_agent, monkeypatch
):
    headers = auth_headers(signed_up_user["token"])
    start = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id = start.json()["scan_id"]

    # A device exposing Telnet (plaintext + unnecessary port) — deterministic
    # finding that does not require any network access (no `product` field
    # set, so cve_matcher.build_cpe_candidates() returns [] and never makes
    # an NVD call; see cve_matcher.match_cves docstring).
    payload = {
        "scan_id": scan_id,
        "devices": [
            _device_payload(
                "192.168.99.50",
                services=[{"port": 23, "service_name": "telnet", "product": None, "version": None, "raw_banner": None}],
            )
        ],
    }
    result = await client.post("/api/rpi/scan", json=payload, headers=RPI_HEADERS)
    assert result.status_code == 202

    final = await client.get(f"/api/scans/{scan_id}", headers=headers)
    body = final.json()
    assert body["status"] == "completed"
    assert body["stage"] == "risk_calculation"

    devices = await client.get(f"/api/homes/{home_with_agent['id']}/devices", headers=headers)
    device_list = devices.json()
    assert len(device_list) == 1
    device = device_list[0]
    assert device["ip"] == "192.168.99.50"
    assert device["latest_risk"] is not None

    risk_items = await client.get(f"/api/devices/{device['id']}/risk-items", headers=headers)
    items_body = risk_items.json()
    assert len(items_body["risk_items"]) == 8
    assert {i["item_number"] for i in items_body["risk_items"]} == set(range(1, 9))

    issues = await client.get(f"/api/homes/{home_with_agent['id']}/security-issues", headers=headers)
    issues_body = issues.json()["issues"]
    assert any(i["affected_service"] == "telnet" and i["item_number"] == 1 for i in issues_body)
    # display_severity is a derived, safe/warning/danger label, never raw enum leakage.
    assert all(i["display_severity"] in ("safe", "warning", "danger") for i in issues_body)


async def test_duplicate_final_result_submission_is_rejected(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    start = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id = start.json()["scan_id"]
    payload = {"scan_id": scan_id, "devices": []}

    first = await client.post("/api/rpi/scan", json=payload, headers=RPI_HEADERS)
    assert first.status_code == 202
    second = await client.post("/api/rpi/scan", json=payload, headers=RPI_HEADERS)
    assert second.status_code == 409  # scan_job is no longer RUNNING


async def test_analysis_failure_marks_scan_failed_not_completed(
    client, signed_up_user, home_with_agent, monkeypatch
):
    headers = auth_headers(signed_up_user["token"])
    start = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id = start.json()["scan_id"]

    async def _boom(*args, **kwargs):
        raise RuntimeError("simulated analysis crash")

    monkeypatch.setattr("generated.api.routers.rpi_agent.call_analyze_device", _boom)

    payload = {"scan_id": scan_id, "devices": [_device_payload("192.168.99.51")]}
    resp = await client.post("/api/rpi/scan", json=payload, headers=RPI_HEADERS)
    assert resp.status_code == 500

    final = await client.get(f"/api/scans/{scan_id}", headers=headers)
    body = final.json()
    assert body["status"] == "failed"
    assert body["status"] != "completed"


async def test_scan_stuck_running_past_timeout_is_lazily_marked_failed(
    client, signed_up_user, home_with_agent, monkeypatch, conn
):
    headers = auth_headers(signed_up_user["token"])
    start = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id = start.json()["scan_id"]

    # Simulate the scan having started 30 minutes ago (default timeout: 15m).
    stale = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=30)).isoformat()
    await conn.execute("UPDATE scan_jobs SET started_at = ? WHERE scan_id = ?", (stale, scan_id))
    await conn.commit()

    resp = await client.get(f"/api/scans/{scan_id}", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["status"] == "failed"
    assert "timed out" in (resp.json()["error"] or "")


# ---------------------------------------------------------------------------
# Cancel
# ---------------------------------------------------------------------------


async def test_cancel_running_scan_succeeds_and_is_terminal(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    start = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id = start.json()["scan_id"]

    cancel = await client.post(f"/api/scans/{scan_id}/cancel", headers=headers)
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"

    # No resurrecting a terminal state.
    cancel_again = await client.post(f"/api/scans/{scan_id}/cancel", headers=headers)
    assert cancel_again.status_code == 409


async def test_completed_scan_cannot_be_cancelled(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    start = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id = start.json()["scan_id"]
    await client.post("/api/rpi/scan", json={"scan_id": scan_id, "devices": []}, headers=RPI_HEADERS)

    resp = await client.post(f"/api/scans/{scan_id}/cancel", headers=headers)
    assert resp.status_code == 409


# ---------------------------------------------------------------------------
# target_scope validation (backend_api pure functions)
# ---------------------------------------------------------------------------


async def test_validate_target_scope_rejects_broad_and_invalid_cidrs():
    # `async def` only so the module-wide `pytestmark = pytest.mark.asyncio`
    # applies cleanly (no pytest-asyncio warning) — the function under test
    # itself is plain sync.
    from generated.api.dependencies import validate_target_scope
    from generated.api.errors import BadRequestError

    validate_target_scope("192.168.4.0/24")  # accepted, no raise

    for bad in ("10.0.0.0/8", "172.16.0.0/16", "0.0.0.0/0", "not-a-cidr"):
        with pytest.raises(BadRequestError):
            validate_target_scope(bad)


async def test_derive_target_scope_from_rpi_ip_produces_slash_24():
    from generated.api.dependencies import derive_target_scope_from_rpi_ip

    assert derive_target_scope_from_rpi_ip("192.168.4.55") == "192.168.4.0/24"


# ---------------------------------------------------------------------------
# scan_jobs status transition guard (data layer)
# ---------------------------------------------------------------------------


async def test_scan_job_status_transitions_are_enforced_at_the_data_layer(conn, signed_up_user, home_with_agent):
    from generated.shared.db import InvalidScanTransitionError
    from generated.shared.models import ScanJobStatus

    async with data_db.transaction(conn):
        scan_id = await data_db.create_scan_job(
            conn,
            home_id=home_with_agent["id"],
            requested_by=signed_up_user["user_id"],
            target_scope="192.168.99.0/24",
            consent_snapshot=False,
        )

    # QUEUED -> COMPLETED (skipping RUNNING) must be rejected.
    with pytest.raises(InvalidScanTransitionError):
        async with data_db.transaction(conn):
            await data_db.transition_scan_job_status(conn, scan_id, ScanJobStatus.COMPLETED)

    async with data_db.transaction(conn):
        await data_db.transition_scan_job_status(conn, scan_id, ScanJobStatus.RUNNING)
        await data_db.transition_scan_job_status(conn, scan_id, ScanJobStatus.FAILED)

    # FAILED is terminal — no transition out of it, in either direction.
    with pytest.raises(InvalidScanTransitionError):
        async with data_db.transaction(conn):
            await data_db.transition_scan_job_status(conn, scan_id, ScanJobStatus.RUNNING)


# ---------------------------------------------------------------------------
# Re-scan -> IssueResolution via the real RPi endpoint + real analysis
# ---------------------------------------------------------------------------


async def test_rescan_resolves_issue_once_finding_disappears(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])

    # Scan 1: telnet exposed.
    start1 = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id_1 = start1.json()["scan_id"]
    payload1 = {
        "scan_id": scan_id_1,
        "devices": [
            _device_payload(
                "192.168.99.60",
                services=[{"port": 23, "service_name": "telnet", "product": None, "version": None, "raw_banner": None}],
            )
        ],
    }
    await client.post("/api/rpi/scan", json=payload1, headers=RPI_HEADERS)

    issues = (await client.get(f"/api/homes/{home_with_agent['id']}/security-issues", headers=headers)).json()["issues"]
    telnet_issue = next(i for i in issues if i["affected_service"] == "telnet" and i["item_number"] == 2)
    assert telnet_issue["status"] == "open"

    # Scan 2 (re-scan): telnet no longer present on that device.
    start2 = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id_2 = start2.json()["scan_id"]
    payload2 = {"scan_id": scan_id_2, "devices": [_device_payload("192.168.99.60")]}
    resp2 = await client.post("/api/rpi/scan", json=payload2, headers=RPI_HEADERS)
    assert resp2.status_code == 202

    resolution = await client.get(f"/api/security-issues/{telnet_issue['id']}/resolution", headers=headers)
    assert resolution.status_code == 200
    assert resolution.json()["resolved"] is True

    issue_after = await client.get(f"/api/security-issues/{telnet_issue['id']}", headers=headers)
    assert issue_after.json()["status"] == "resolved"


async def test_rescan_keeps_issue_open_if_redetected(client, signed_up_user, home_with_agent, monkeypatch):
    headers = auth_headers(signed_up_user["token"])
    telnet_service = {"port": 23, "service_name": "telnet", "product": None, "version": None, "raw_banner": None}

    start1 = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id_1 = start1.json()["scan_id"]
    await client.post(
        "/api/rpi/scan",
        json={"scan_id": scan_id_1, "devices": [_device_payload("192.168.99.61", services=[telnet_service])]},
        headers=RPI_HEADERS,
    )
    issues = (await client.get(f"/api/homes/{home_with_agent['id']}/security-issues", headers=headers)).json()["issues"]
    telnet_issue = next(i for i in issues if i["affected_service"] == "telnet" and i["affected_port"] == 23 and i["item_number"] == 2)

    start2 = await _start_scan(client, monkeypatch, headers, home_with_agent["id"])
    scan_id_2 = start2.json()["scan_id"]
    await client.post(
        "/api/rpi/scan",
        json={"scan_id": scan_id_2, "devices": [_device_payload("192.168.99.61", services=[telnet_service])]},
        headers=RPI_HEADERS,
    )

    resolution = await client.get(f"/api/security-issues/{telnet_issue['id']}/resolution", headers=headers)
    assert resolution.status_code == 200
    assert resolution.json() is None or resolution.json()["resolved"] is False

    issue_after = await client.get(f"/api/security-issues/{telnet_issue['id']}", headers=headers)
    assert issue_after.json()["status"] == "open"
