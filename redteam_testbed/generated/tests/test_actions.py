"""StepProgress / IssueResolution tests — acceptance_criteria.md §7-§8.

Verifies the two independent lifecycles never collapse into one: a user's
self-reported "completed" toggle (StepProgress) must never, by itself,
create or flip an IssueResolution — only analysis's Re-scan judgement
(exercised here via `generated.shared.db.record_issue_resolution`, the same
function `POST /api/rpi/scan`'s handler calls after `resolve_previous_issues`)
may do that.
"""

from __future__ import annotations

import datetime as dt

import pytest

from .conftest import auth_headers
from generated.shared import db as data_db
from generated.shared.models import (
    ActionPriority,
    ActionStep,
    AuthProbeMethod,
    AuthProbeResult,
    Confidence,
    DeviceInfo,
    IssueStatus,
    RiskItemResult,
    RiskLevel,
    SecurityIssue,
)

pytestmark = pytest.mark.asyncio


def _device_info() -> DeviceInfo:
    return DeviceInfo(
        ip="192.168.88.5",
        mac=None,
        hostname=None,
        ports=[],
        services=[],
        os_fingerprint=None,
        os_cpe=None,
        tls=[],
        nse_findings=[],
        auth_probe=AuthProbeResult(method=AuthProbeMethod.PASSIVE, raw_result="none"),
        scan_time=dt.datetime.now(dt.timezone.utc),
    )


async def _seed_issue_with_steps(conn, *, home_id: int, requested_by: int, device_id: int) -> tuple[str, list[int]]:
    async with data_db.transaction(conn):
        scan_id = await data_db.create_scan_job(
            conn, home_id=home_id, requested_by=requested_by, target_scope="192.168.88.0/24", consent_snapshot=False
        )

    issue = SecurityIssue(
        id=f"ACT-{device_id}",
        device_id=device_id,
        item_number=3,
        title="Weak credentials",
        severity=RiskLevel.HIGH,
        confidence=Confidence.CONFIRMED,
        description="d",
        possible_impacts=["p"],
        evidence="e",
        detection_method=None,
        affected_port=None,
        affected_service=None,
        detected_at=dt.datetime.now(dt.timezone.utc),
        status=IssueStatus.OPEN,
    )
    risk_items = [
        RiskItemResult(item_number=n, raw_value=0.0, confidence=Confidence.CONFIRMED, scoring_rule_version="draft-v1")
        for n in range(1, 9)
    ]
    async with data_db.transaction(conn):
        scan_result_id = await data_db.save_scan_analysis_result(
            conn,
            scan_id=scan_id,
            device_id=device_id,
            device_info=_device_info(),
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
                    title="Step one",
                    description="d1",
                    estimated_minutes=5,
                    difficulty="쉬움",
                    priority=ActionPriority.REQUIRED,
                ),
                ActionStep(
                    issue_id=issue.id,
                    step_order=2,
                    title="Step two",
                    description="d2",
                    estimated_minutes=5,
                    difficulty="쉬움",
                    priority=ActionPriority.REQUIRED,
                ),
            ],
        )
    steps = await data_db.get_action_steps(conn, issue.id)
    return issue.id, [s["id"] for s in steps], scan_result_id


async def test_marking_step_complete_persists_and_is_freely_toggleable(client, signed_up_user, home, conn):
    headers = auth_headers(signed_up_user["token"])
    dev = await client.post(f"/api/homes/{home['id']}/devices", json={"ip": "192.168.88.5"}, headers=headers)
    device_id = dev.json()["id"]
    issue_id, step_ids, _ = await _seed_issue_with_steps(
        conn, home_id=home["id"], requested_by=signed_up_user["user_id"], device_id=device_id
    )
    step_id = step_ids[0]

    complete = await client.post(f"/api/action-steps/{step_id}/progress", json={"completed": True}, headers=headers)
    assert complete.status_code == 200
    body = complete.json()
    assert body["completed"] is True
    assert body["completed_at"] is not None

    # No gate: user can freely flip it back to incomplete.
    incomplete = await client.post(
        f"/api/action-steps/{step_id}/progress", json={"completed": False}, headers=headers
    )
    assert incomplete.status_code == 200
    assert incomplete.json()["completed"] is False
    assert incomplete.json()["completed_at"] is None

    # Re-checking is idempotent-ish (upsert), not append-only duplicate rows.
    row = await data_db.get_step_progress(conn, step_id, signed_up_user["user_id"])
    assert row is not None


async def test_completing_all_steps_does_not_create_issue_resolution(client, signed_up_user, home, conn):
    headers = auth_headers(signed_up_user["token"])
    dev = await client.post(f"/api/homes/{home['id']}/devices", json={"ip": "192.168.88.6"}, headers=headers)
    device_id = dev.json()["id"]
    issue_id, step_ids, _ = await _seed_issue_with_steps(
        conn, home_id=home["id"], requested_by=signed_up_user["user_id"], device_id=device_id
    )

    for step_id in step_ids:
        resp = await client.post(f"/api/action-steps/{step_id}/progress", json={"completed": True}, headers=headers)
        assert resp.status_code == 200

    # acceptance_criteria.md §7/§8: StepProgress completion alone must NOT
    # flip IssueResolution or security_issues.status.
    resolution = await client.get(f"/api/security-issues/{issue_id}/resolution", headers=headers)
    assert resolution.status_code == 200
    assert resolution.json() is None

    issue_detail = await client.get(f"/api/security-issues/{issue_id}", headers=headers)
    assert issue_detail.json()["status"] == "open"


async def test_issue_resolution_is_only_created_via_the_analysis_rescan_path(
    client, signed_up_user, home, conn
):
    headers = auth_headers(signed_up_user["token"])
    dev = await client.post(f"/api/homes/{home['id']}/devices", json={"ip": "192.168.88.7"}, headers=headers)
    device_id = dev.json()["id"]
    issue_id, step_ids, scan_result_id = await _seed_issue_with_steps(
        conn, home_id=home["id"], requested_by=signed_up_user["user_id"], device_id=device_id
    )

    # There is no user-facing endpoint to create/mutate an IssueResolution —
    # confirm this structurally via the published OpenAPI contract: only GET
    # is exposed for the resolution path.
    from generated.api.main import app

    openapi = app.openapi()
    resolution_path = openapi["paths"].get(f"/api/security-issues/{{issue_id}}/resolution", None)
    if resolution_path is None:
        # FastAPI keys paths by template, not the interpolated issue_id.
        resolution_path = openapi["paths"]["/api/security-issues/{issue_id}/resolution"]
    assert set(resolution_path.keys()) == {"get"}

    # The only legitimate writer is the same function
    # `POST /api/rpi/scan`'s handler calls after analysis's
    # resolve_previous_issues() — exercised directly here to prove the write
    # path itself works and updates security_issues.status.
    async with data_db.transaction(conn):
        await data_db.record_issue_resolution(conn, issue_id, True, scan_result_id)

    resolution = await client.get(f"/api/security-issues/{issue_id}/resolution", headers=headers)
    assert resolution.status_code == 200
    body = resolution.json()
    assert body["resolved"] is True

    issue_detail = await client.get(f"/api/security-issues/{issue_id}", headers=headers)
    assert issue_detail.json()["status"] == "resolved"


async def test_other_users_step_id_cannot_be_progressed(client, signed_up_user, second_user, home, conn):
    headers = auth_headers(signed_up_user["token"])
    dev = await client.post(f"/api/homes/{home['id']}/devices", json={"ip": "192.168.88.8"}, headers=headers)
    device_id = dev.json()["id"]
    _issue_id, step_ids, _ = await _seed_issue_with_steps(
        conn, home_id=home["id"], requested_by=signed_up_user["user_id"], device_id=device_id
    )

    other_headers = auth_headers(second_user["token"])
    resp = await client.post(
        f"/api/action-steps/{step_ids[0]}/progress", json={"completed": True}, headers=other_headers
    )
    assert resp.status_code in (403, 404)

    # Owner's own progress row is untouched by the rejected attempt.
    row = await data_db.get_step_progress(conn, step_ids[0], second_user["user_id"])
    assert row is None
