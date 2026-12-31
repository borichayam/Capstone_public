import json

import pytest

from red_team.config import ALLOWED_TARGETS, RedTeamConfig
from red_team.executor import ExecutionRecord
from red_team.planner import build_plan
from red_team.read_adapters import READ_ADAPTERS, build_read_scenario
from red_team.schemas import Outcome
from red_team.validators import validate_protected_read


def record(status, body, error=None):
    return ExecutionRecord("GET", "/", status, 0, body, error)


def validate(path, pc, attack, ctx):
    return validate_protected_read(pc=pc, attack=attack, scenario=build_read_scenario(path), ctx=ctx, extra={})


def test_approved_expansion_has_adapters_and_preserves_non_read_exclusions():
    plan = build_plan(RedTeamConfig())
    assert len(ALLOWED_TARGETS) == 36
    assert len(plan.scenarios) == 17
    assert {(s.target["method"], s.target["path_template"]) for s in plan.scenarios} <= ALLOWED_TARGETS
    assert len(READ_ADAPTERS) == 12
    assert sum(c["status"] == "APPROVED_PENDING_ADAPTER" for c in plan.report["candidates"]) == 20
    for key in (("DELETE", "/api/users/me"), ("POST", "/api/chatbot/messages"),
                ("POST", "/api/rpi/scan"), ("POST", "/scan")):
        assert key in ALLOWED_TARGETS
        assert all((s.target["method"], s.target["path_template"]) != key for s in plan.scenarios)


@pytest.mark.parametrize("status,body,expected", [
    (404, {"detail": "not found"}, Outcome.SECURE),
    (200, {"device_id": 20}, Outcome.VULNERABLE),
    (404, {"device_id": 20}, Outcome.VULNERABLE),
    (200, {"device_id": 21}, Outcome.INCONCLUSIVE),
    (500, {}, Outcome.INCONCLUSIVE),
])
def test_read_requires_fixture_identity_and_detects_error_body_leaks(status, body, expected):
    result = validate("/api/devices/{device_id}/risk-items", record(200, {"device_id": 20}),
                      record(status, body), {"device_b": {"id": 20}})
    assert result.outcome is expected


@pytest.mark.parametrize("pc_body", [None, {}, {"device_id": 999}])
def test_bad_control_is_never_secure(pc_body):
    result = validate("/api/devices/{device_id}/risk-items", record(200, pc_body), record(404, {}),
                      {"device_b": {"id": 20}})
    assert result.outcome is Outcome.INCONCLUSIVE


@pytest.mark.parametrize("body,expected", [
    ([{"id": 1}], Outcome.SECURE),
    ([{"id": 1}, {"id": 2}], Outcome.VULNERABLE),
    ([], Outcome.INCONCLUSIVE),
    ({}, Outcome.INCONCLUSIVE),
])
def test_list_isolation_requires_own_resource_and_excludes_foreign_resource(body, expected):
    result = validate("/api/homes", record(200, [{"id": 2}]), record(200, body),
                      {"home_a": {"id": 1}, "home_b": {"id": 2}})
    assert result.outcome is expected


def test_empty_guide_is_not_a_valid_positive_control():
    result = validate("/api/security-issues/{issue_id}/guide",
                      record(200, {"issue_id": "test", "steps": []}), record(404, {}),
                      {"issue_b": {"id": "test"}, "step_b": {"id": 3}})
    assert result.outcome is Outcome.INCONCLUSIVE


def test_anonymous_settings_requires_content_and_never_saves_body():
    settings = {"notify_new_device": False}
    ctx = {"notification_settings_a": settings}
    path = "/api/users/me/notification-settings"
    assert validate(path, record(200, settings), record(401, {}), ctx).outcome is Outcome.SECURE
    result = validate(path, record(200, settings), record(200, {**settings, "secret": "sentinel-sensitive-value"}), ctx)
    assert result.outcome is Outcome.VULNERABLE
    assert "sentinel-sensitive-value" not in json.dumps(result.evidence)
    assert validate(path, record(200, {}), record(401, {}), ctx).outcome is Outcome.INCONCLUSIVE


@pytest.mark.asyncio
async def test_extended_fixture_cleanup_and_unrelated_rows_preserved():
    import httpx
    from red_team.config import ensure_test_env, new_run_id
    from red_team.fixtures import build_fixtures, teardown_fixtures
    from generated.shared import db
    from generated.api.main import app

    path = ensure_test_env()
    await db.init_db(path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        unrelated = await build_fixtures(client, new_run_id(), path, extended_reads=True)
        current = await build_fixtures(client, new_run_id(), path, extended_reads=True)
        try:
            await teardown_fixtures(current, path)
            async with db.get_connection(path) as conn:
                assert await db.get_security_issue(conn, current.read_context["issue_b"]["id"]) is None
                assert await db.get_security_issue(conn, unrelated.read_context["issue_b"]["id"]) is not None
                for table, key, value in (("users", "id", current.user_b["user_id"]),
                                           ("scan_jobs", "scan_id", current.read_context["scan_b"]["scan_id"]),
                                           ("issue_resolutions", "issue_id", current.read_context["issue_b"]["id"]),
                                           ("action_steps", "id", current.read_context["step_b"]["id"]),
                                           ("notifications", "id", current.read_context["notification_b"]["id"])):
                    row = await (await conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {key}=?", (value,))).fetchone()
                    assert row[0] == 0, table
        finally:
            await teardown_fixtures(current, path)
            await teardown_fixtures(unrelated, path)
