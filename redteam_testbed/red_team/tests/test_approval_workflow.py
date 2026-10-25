from __future__ import annotations

import json

from red_team.approval_proposals import build_approval_proposal, write_approval_proposal
from red_team.approvals import REGISTRY_PATH, approve_candidates, approved_targets, load_registry
from red_team.config import RedTeamConfig
from red_team.__main__ import _prompt_for_approvals
from red_team.planner import build_plan


def registry_without(tmp_path, method, path):
    data = load_registry()
    data["approvals"] = [item for item in data["approvals"]
                         if (item["method"], item["path"]) != (method, path)]
    registry = tmp_path / "approval_registry.json"
    registry.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return registry


def registry_with_ready_adapters_only(tmp_path):
    data = load_registry()
    data["approvals"] = [item for item in data["approvals"] if item.get("adapter_id")]
    registry = tmp_path / "ready_approval_registry.json"
    registry.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return registry


def test_default_registry_contains_all_user_approved_candidates():
    data = load_registry(REGISTRY_PATH)
    assert len(data["approvals"]) == 37
    assert len(approved_targets(REGISTRY_PATH)) == 36
    assert all(item["approval_scope"] == "isolated_test_next_run" for item in data["approvals"])


def test_run_plan_separates_ready_and_pending_candidates(tmp_path):
    registry = registry_with_ready_adapters_only(tmp_path)
    plan = build_plan(RedTeamConfig(report_dir=tmp_path, approval_registry_path=registry))
    assert sum(c["status"] == "READY" for c in plan.report["candidates"]) == 15
    assert sum(c["status"] == "PENDING_APPROVAL" for c in plan.report["candidates"]) == 22
    candidate_ids = [c["candidate_id"] for c in plan.report["candidates"]]
    assert len(candidate_ids) == len(set(candidate_ids))
    proposal = build_approval_proposal(plan.report, "run")
    assert len(proposal["candidates"]) == 22
    assert len({c["candidate_id"] for c in proposal["candidates"]}) == 22
    assert proposal["applies_from"] == "NEXT_RUN_ONLY"
    json_path, md_path = write_approval_proposal(proposal, tmp_path)
    assert json_path.exists() and md_path.exists()
    assert "앱 코드 수정: 없음" in md_path.read_text(encoding="utf-8")


def test_terminal_prompt_can_approve_read_only_candidates_only(tmp_path):
    registry = registry_with_ready_adapters_only(tmp_path)
    plan = build_plan(RedTeamConfig(report_dir=tmp_path, approval_registry_path=registry))
    proposal = build_approval_proposal(plan.report, "run")
    proposal_path, _ = write_approval_proposal(proposal, tmp_path)
    output = []
    selected = _prompt_for_approvals(
        proposal_path, registry, tmp_path / "adapters",
        input_fn=lambda _: "R", output_fn=output.append)
    assert selected
    assert any("GENERATED=" in line for line in output)
    assert all(next(c for c in proposal["candidates"] if c["candidate_id"] == candidate_id_value)
               ["safety"]["classification"] == "READ_ONLY" for candidate_id_value in selected)
    assert all(item["status"] == "APPROVED" for item in load_registry(registry)["approvals"])


def test_terminal_prompt_requires_explicit_all_confirmation(tmp_path):
    registry = registry_with_ready_adapters_only(tmp_path)
    plan = build_plan(RedTeamConfig(report_dir=tmp_path, approval_registry_path=registry))
    proposal_path, _ = write_approval_proposal(build_approval_proposal(plan.report, "run"), tmp_path)
    answers = iter(["A", "no"])
    selected = _prompt_for_approvals(
        proposal_path, registry, tmp_path / "adapters",
        input_fn=lambda _: next(answers), output_fn=lambda _: None)
    assert selected == []
    assert len(load_registry(registry)["approvals"]) == 15


def test_approval_of_existing_adapter_applies_only_when_next_plan_is_built(tmp_path):
    target = ("GET", "/api/users/me")
    registry = registry_without(tmp_path, *target)
    config = RedTeamConfig(approval_registry_path=registry, report_dir=tmp_path / "reports")
    first = build_plan(config)
    candidate = next(c for c in first.report["candidates"] if c["target"] == "GET /api/users/me")
    assert candidate["status"] == "PENDING_APPROVAL"
    assert all((s.target["method"], s.target["path_template"]) != target for s in first.scenarios)
    proposal = build_approval_proposal(first.report, "run")
    offered = next(c for c in proposal["candidates"] if c["candidate_id"] == candidate["candidate_id"])
    assert offered["next_state_if_approved"] == "READY_NEXT_RUN"
    approve_candidates(proposal, [candidate["candidate_id"]], registry)
    # The existing plan is immutable; approval is consumed by a newly built next-run plan.
    assert all((s.target["method"], s.target["path_template"]) != target for s in first.scenarios)
    second = build_plan(RedTeamConfig(approval_registry_path=registry, report_dir=tmp_path / "reports"))
    assert next(c for c in second.report["candidates"] if c["target"] == "GET /api/users/me")["status"] == "READY"
    assert any(s.target["path_template"] == target[1] for s in second.scenarios)


def test_approved_candidate_with_reviewed_runtime_is_executable_next_run(tmp_path):
    registry = tmp_path / "empty_registry.json"
    registry.write_text('{"schema_version":1,"approvals":[]}', encoding="utf-8")
    config = RedTeamConfig(approval_registry_path=registry, report_dir=tmp_path / "reports")
    first = build_plan(config)
    candidate = next(c for c in first.report["candidates"] if c["target"] == "DELETE /api/users/me")
    proposal = build_approval_proposal(first.report, "run")
    approve_candidates(proposal, [candidate["candidate_id"]], registry)
    second = build_plan(RedTeamConfig(approval_registry_path=registry, report_dir=tmp_path / "reports"))
    updated = next(c for c in second.report["candidates"] if c["target"] == "DELETE /api/users/me")
    assert updated["status"] == "READY"
    assert any(
        (s.target["method"], s.target["path_template"]) == ("DELETE", "/api/users/me")
        for s in second.scenarios
    )
