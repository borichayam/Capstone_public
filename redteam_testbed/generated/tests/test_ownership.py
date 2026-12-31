"""Ownership / IDOR tests — acceptance_criteria.md §2.

Verifies the User -> Home -> Device -> SecurityIssue/ActionStep/ScanResult
ownership chain is enforced server-side for every level, and that a
different user cannot read or mutate another user's resources by guessing
or reusing ids.
"""

from __future__ import annotations

import pytest

from .conftest import auth_headers
from generated.shared import db as data_db
from generated.shared.models import (
    ActionPriority,
    ActionStep,
    Confidence,
    DeviceInfo,
    IssueStatus,
    RiskItemResult,
    RiskLevel,
    SecurityIssue,
)
import datetime as dt

pytestmark = pytest.mark.asyncio


def _empty_device_info(ip: str) -> DeviceInfo:
    from generated.shared.models import AuthProbeMethod, AuthProbeResult

    return DeviceInfo(
        ip=ip,
        mac=None,
        hostname=None,
        ports=[],
        services=[],
        os_fingerprint=None,
        os_cpe=None,
        tls=[],
        nse_findings=[],
        auth_probe=AuthProbeResult(method=AuthProbeMethod.PASSIVE, raw_result="no services observed"),
        scan_time=dt.datetime.now(dt.timezone.utc),
    )


async def _seed_issue_and_step(conn, *, home_id: int, requested_by: int, device_id: int) -> tuple[str, int]:
    """Seed one full chain (scan_job -> scan_result -> security_issue ->
    action_step) directly through the `data` layer (no HTTP endpoint creates
    a SecurityIssue outside the RPi/analysis pipeline, so ownership tests
    need to seed one to exercise the deeper ownership chain).
    """
    async with data_db.transaction(conn):
        scan_id = await data_db.create_scan_job(
            conn, home_id=home_id, requested_by=requested_by, target_scope="192.168.77.0/24", consent_snapshot=False
        )

    issue = SecurityIssue(
        id=f"TEST-{device_id}-{scan_id[-6:]}",
        device_id=device_id,
        item_number=2,
        title="Telnet exposed",
        severity=RiskLevel.HIGH,
        confidence=Confidence.CONFIRMED,
        description="desc",
        possible_impacts=["impact"],
        evidence="evidence",
        detection_method="scan",
        affected_port=23,
        affected_service="telnet",
        detected_at=dt.datetime.now(dt.timezone.utc),
        status=IssueStatus.OPEN,
    )
    risk_items = [
        RiskItemResult(item_number=n, raw_value=0.0, confidence=Confidence.CONFIRMED, scoring_rule_version="draft-v1")
        for n in range(1, 9)
    ]
    async with data_db.transaction(conn):
        await data_db.save_scan_analysis_result(
            conn,
            scan_id=scan_id,
            device_id=device_id,
            device_info=_empty_device_info("192.168.77.5"),
            risk_items=risk_items,
            security_issues=[issue],
            risk_score=1.0,
            risk_level=RiskLevel.LOW,
            risk_calculation_version="draft-v1",
        )
        await data_db.save_action_steps(
            conn,
            [
                ActionStep(
                    issue_id=issue.id,
                    step_order=1,
                    title="Do the thing",
                    description="desc",
                    estimated_minutes=5,
                    difficulty="쉬움",
                    priority=ActionPriority.REQUIRED,
                )
            ],
        )
    steps = await data_db.get_action_steps(conn, issue.id)
    return issue.id, steps[0]["id"]


async def test_user_cannot_list_another_users_home_devices(client, signed_up_user, second_user, home):
    resp = await client.get(
        f"/api/homes/{home['id']}/devices", headers=auth_headers(second_user["token"])
    )
    assert resp.status_code in (403, 404)


async def test_user_cannot_patch_another_users_home(client, second_user, home):
    resp = await client.patch(
        f"/api/homes/{home['id']}", json={"name": "hijacked"}, headers=auth_headers(second_user["token"])
    )
    assert resp.status_code in (403, 404)


async def test_owner_can_access_own_home(client, signed_up_user, home):
    resp = await client.get("/api/homes", headers=auth_headers(signed_up_user["token"]))
    assert resp.status_code == 200
    assert any(h["id"] == home["id"] for h in resp.json())


async def test_user_cannot_access_another_users_device(client, signed_up_user, second_user, home):
    create = await client.post(
        f"/api/homes/{home['id']}/devices",
        json={"ip": "192.168.77.5"},
        headers=auth_headers(signed_up_user["token"]),
    )
    assert create.status_code == 201
    device_id = create.json()["id"]

    resp = await client.get(
        f"/api/devices/{device_id}", headers=auth_headers(second_user["token"])
    )
    assert resp.status_code in (403, 404)

    resp2 = await client.patch(
        f"/api/devices/{device_id}",
        json={"display_name": "hijacked"},
        headers=auth_headers(second_user["token"]),
    )
    assert resp2.status_code in (403, 404)


async def test_user_cannot_access_another_users_security_issue_or_action_step(
    client, signed_up_user, second_user, home, conn
):
    create = await client.post(
        f"/api/homes/{home['id']}/devices",
        json={"ip": "192.168.77.6"},
        headers=auth_headers(signed_up_user["token"]),
    )
    device_id = create.json()["id"]
    issue_id, step_id = await _seed_issue_and_step(
        conn, home_id=home["id"], requested_by=signed_up_user["user_id"], device_id=device_id
    )

    other_headers = auth_headers(second_user["token"])

    issue_resp = await client.get(f"/api/security-issues/{issue_id}", headers=other_headers)
    assert issue_resp.status_code in (403, 404)

    guide_resp = await client.get(f"/api/security-issues/{issue_id}/guide", headers=other_headers)
    assert guide_resp.status_code in (403, 404)

    progress_resp = await client.post(
        f"/api/action-steps/{step_id}/progress", json={"completed": True}, headers=other_headers
    )
    assert progress_resp.status_code in (403, 404)

    # The owner, by contrast, can access all of the above.
    owner_headers = auth_headers(signed_up_user["token"])
    assert (await client.get(f"/api/security-issues/{issue_id}", headers=owner_headers)).status_code == 200
    assert (await client.get(f"/api/security-issues/{issue_id}/guide", headers=owner_headers)).status_code == 200
    assert (
        await client.post(
            f"/api/action-steps/{step_id}/progress", json={"completed": True}, headers=owner_headers
        )
    ).status_code == 200


async def test_client_supplied_home_id_in_body_cannot_bypass_ownership(client, signed_up_user, second_user, home):
    """Even if a malicious client tries to smuggle another user's home_id via
    the request body/target device creation, the server must re-derive
    ownership from the authenticated user + path, not trust client input.
    """
    resp = await client.post(
        f"/api/homes/{home['id']}/devices",
        json={"ip": "10.0.0.5", "hostname": "spoofed"},
        headers=auth_headers(second_user["token"]),
    )
    # second_user does not own `home`, so device creation under that home
    # must be rejected regardless of what's in the JSON body.
    assert resp.status_code in (403, 404)


async def test_notifications_are_isolated_per_user(client, signed_up_user, second_user, conn):
    note_id = await data_db.create_notification(
        conn, signed_up_user["user_id"], None, "SCAN_COMPLETED", "your scan finished"
    )
    await conn.commit()

    other_list = await client.get("/api/notifications", headers=auth_headers(second_user["token"]))
    assert other_list.status_code == 200
    assert all(n["id"] != note_id for n in other_list.json()["notifications"])

    other_patch = await client.patch(
        f"/api/notifications/{note_id}", json={"is_read": True}, headers=auth_headers(second_user["token"])
    )
    assert other_patch.status_code == 404

    owner_list = await client.get("/api/notifications", headers=auth_headers(signed_up_user["token"]))
    assert any(n["id"] == note_id for n in owner_list.json()["notifications"])
