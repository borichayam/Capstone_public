from __future__ import annotations

import json

import pytest

from red_team.config import RedTeamConfig
from red_team.impact import analyze_impact
from red_team.memory import append_memory, load_memory, memory_summary
from red_team.orchestrator import _run_with_reflection
from red_team.planner import build_plan
from red_team.reflection import reflect
from red_team.schemas import ExecutionStatus, GenerationStatus, Outcome, ScenarioResult


def result(outcome=Outcome.INCONCLUSIVE, status=ExecutionStatus.ERROR, reason="execution error"):
    return ScenarioResult(
        scenario_id="RT-IDOR-001", outcome=outcome, generation_status=GenerationStatus.CODE_ANALYSIS,
        execution_status=status, target="GET /api/devices/{device_id}", hypothesis="h",
        security_invariant="i", positive_control={}, evidence={}, reason=reason,
        reproduction={}, observed_at="2026-09-27T00:00:00+00:00", run_id="run", config_hash="hash",
    )


def test_threat_model_is_attached_to_candidates_and_scenarios(tmp_path):
    config = RedTeamConfig(report_dir=tmp_path)
    plan = build_plan(config)
    assert plan.report["threat_model"]
    assert plan.report["pipeline"]["threat_modeling"] == "COMPLETED"
    assert all(c["threat_hypotheses"] for c in plan.report["candidates"])
    assert all(s.threat_model["hypotheses"] for s in plan.scenarios)


def test_reflection_never_retries_secure_vulnerable_or_policy_outcomes():
    for outcome in (Outcome.SECURE, Outcome.VULNERABLE, Outcome.BLOCKED_BY_POLICY, Outcome.GENERATION_FAILED):
        item = result(outcome=outcome, status=ExecutionStatus.COMPLETED)
        assert reflect(item, replans_used=0, max_replans=1)["replannable"] is False


@pytest.mark.asyncio
async def test_inconclusive_execution_is_replanned_once(monkeypatch):
    responses = [result(), result(Outcome.SECURE, ExecutionStatus.COMPLETED, "blocked with 404")]

    async def fake_run_one(*args, **kwargs):
        return responses.pop(0)

    monkeypatch.setattr("red_team.orchestrator._run_one", fake_run_one)
    scenario = build_plan(RedTeamConfig()).scenarios[0]
    final = await _run_with_reflection(scenario, executor=None, gate=None, fixtures=None,
                                       run_id="run", config_hash="hash", max_replans=1)
    assert final.outcome is Outcome.SECURE
    assert len(final.attempts) == 2
    assert len(final.replan_history) == 1
    assert final.replan_history[0]["preserved"] == [
        "method", "path_template", "actor", "request_body", "policy_gate", "validator"
    ]


def test_confirmed_vulnerability_gets_bounded_impact_without_risk_score():
    item = result(Outcome.VULNERABLE, ExecutionStatus.COMPLETED, "fixture exposed")
    item.evidence = {"fixture_data_exposed": True}
    impact = analyze_impact(item, [{"method": "PATCH", "path": "/api/devices/{device_id}"}])
    assert impact["status"] == "CONFIRMED_IMPACT"
    assert impact["dimensions"] == ["confidentiality"]
    assert impact["severity"] is None
    assert "risk_score" in impact["note"]
    assert "PATCH /api/devices/{device_id}" in impact["adjacent_surfaces"]


def test_attack_memory_is_minimal_persistent_and_never_stores_evidence(tmp_path):
    plan = build_plan(RedTeamConfig(report_dir=tmp_path))
    item = result(Outcome.VULNERABLE, ExecutionStatus.COMPLETED, "do not persist this reason")
    item.evidence = {"secret": "sentinel-secret", "response_body": {"email": "private@example.com"}}
    item.reflection = {"category": "terminal_security_observation"}
    item.impact_analysis = {"status": "CONFIRMED_IMPACT"}
    path = tmp_path / "attack_memory.jsonl"
    assert append_memory(path, results=[item], scenarios=plan.scenarios, run_id="run",
                         config_hash="hash", source_fingerprint="source") == 1
    raw = path.read_text(encoding="utf-8")
    assert "sentinel-secret" not in raw
    assert "private@example.com" not in raw
    assert "do not persist this reason" not in raw
    records = load_memory(path)
    assert records[0]["outcome"] == "VULNERABLE"
    assert memory_summary(records)["targets_seen"] == 1


def test_corrupt_memory_lines_are_ignored(tmp_path):
    path = tmp_path / "attack_memory.jsonl"
    path.write_text("not-json\n{}\n", encoding="utf-8")
    assert load_memory(path) == []


def test_memory_feedback_prioritizes_previous_nonconclusive_target(tmp_path):
    path = tmp_path / "attack_memory.jsonl"
    path.write_text(json.dumps({"scenario_id": "old", "target": "GET /api/users/me",
                                "outcome": "INCONCLUSIVE", "run_id": "prior"}) + "\n", encoding="utf-8")
    plan = build_plan(RedTeamConfig(report_dir=tmp_path))
    candidate = next(c for c in plan.report["candidates"] if c["target"] == "GET /api/users/me")
    assert "attack_memory_previous_inconclusive" in candidate["priority_reasons"]
    assert candidate["attack_memory"]["last_run_id"] == "prior"
