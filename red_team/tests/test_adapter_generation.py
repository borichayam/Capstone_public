from __future__ import annotations

import json

import pytest

from red_team.adapter_generator import generate_adapter_spec
from red_team.adapter_store import load_adapter_spec, save_adapter_spec
from red_team.adapter_store import load_adapter_specs
from red_team.config import RedTeamConfig
from red_team.planner import build_plan


def candidate(*, method="PATCH", path="/api/things/{thing_id}", status="APPROVED_PENDING_ADAPTER",
              sinks=None):
    return {
        "candidate_id": "RTC-1234567890", "method": method, "path": path,
        "route_fingerprint": "route-fingerprint", "status": status,
        "source": {
            "file": "api/things.py", "line": 12, "function": "api.things.update",
            "inputs": [{"name": "thing_id", "kind": "path", "annotation": "int"}],
            "boundaries": [{"kind": "authentication"}],
            "sinks": [{"kind": kind} for kind in (sinks or ["database_operation"])],
        },
    }


def mutation_template(**changes):
    template = {
        "family": "owner_scoped_mutation",
        "capabilities": ["actor_pair", "foreign_owned_resource"],
        "control": {"actor": "owner", "operation": "mutate_own_fixture"},
        "attack": {"actor": "non_owner", "operation": "mutate_foreign_fixture"},
        "observer": ["response_metadata", "resource_state_before_after"],
        "validator": "unauthorized_state_unchanged",
        "mocks": [], "destructive": False,
    }
    template.update(changes)
    return template


def test_generates_symbolic_spec_from_approved_candidate():
    spec = generate_adapter_spec(
        candidate(), "source-fingerprint", catalog={
            ("PATCH", "/api/things/{thing_id}"): mutation_template()
        })
    assert spec.generation_status == "GENERATED"
    assert spec.family == "owner_scoped_mutation"
    assert spec.route_fingerprint == "route-fingerprint"
    assert spec.source["sink_kinds"] == ["database_operation"]
    assert "resource_state_before_after" in spec.observers


def test_rejects_unapproved_candidate_before_template_use():
    spec = generate_adapter_spec(
        candidate(status="PENDING_APPROVAL"), "source-fingerprint",
        catalog={("PATCH", "/api/things/{thing_id}"): mutation_template()})
    assert spec.generation_status == "REJECTED"
    assert "not approved" in spec.generation_reason


def test_external_sink_without_reviewed_mock_is_deferred():
    item = candidate(method="POST", path="/scan", sinks=["code_or_process_execution"])
    spec = generate_adapter_spec(
        item, "source-fingerprint", catalog={
            ("POST", "/scan"): mutation_template(family="isolated_scanner")
        })
    assert spec.generation_status == "DEFERRED"
    assert "mock seam" in spec.generation_reason


def test_external_sink_with_reviewed_mock_can_generate():
    item = candidate(method="POST", path="/scan", sinks=["outbound_network_candidate"])
    spec = generate_adapter_spec(
        item, "source-fingerprint",
        catalog={("POST", "/scan"): mutation_template(family="isolated_scanner")},
        known_mock_seams={("POST", "/scan"): ["scanner_transport_stub"]})
    assert spec.generation_status == "GENERATED"
    assert spec.mocks == ["scanner_transport_stub"]


def test_destructive_template_requires_disposable_fixture():
    item = candidate(method="DELETE", path="/api/things/{thing_id}")
    spec = generate_adapter_spec(
        item, "source-fingerprint", catalog={
            ("DELETE", "/api/things/{thing_id}"): mutation_template(destructive=True)
        })
    assert spec.generation_status == "DEFERRED"
    assert "disposable" in spec.generation_reason


def test_default_catalog_disambiguates_health_and_adds_exact_response_contract():
    item = candidate(method="GET", path="/health", sinks=[])
    item["source"]["function"] = "generated.api.main.health"
    spec = generate_adapter_spec(item, "source-fingerprint")
    assert spec.generation_status == "GENERATED"
    assert spec.template_id == "AUTO-API-HEALTH"
    assert spec.response_contract == {
        "status": 200, "allowed_keys": ["status"], "exact_fields": {"status": "ok"}
    }


def test_store_round_trip_and_rejects_secret_fields(tmp_path):
    spec = generate_adapter_spec(
        candidate(), "source-fingerprint", catalog={
            ("PATCH", "/api/things/{thing_id}"): mutation_template()
        })
    path = save_adapter_spec(spec, tmp_path)
    assert load_adapter_spec(path) == spec
    data = spec.to_dict()
    data["attack"]["password"] = "not-allowed"
    poisoned = tmp_path / "poisoned.json"
    poisoned.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="credential"):
        load_adapter_spec(poisoned)


def test_approved_candidates_are_automatically_generated_for_the_next_plan(tmp_path):
    adapter_dir = tmp_path / "generated_adapters"
    config = RedTeamConfig(report_dir=tmp_path / "reports", generated_adapters_dir=adapter_dir)
    plan = build_plan(config)
    summary = plan.report["adapter_generation"]
    assert summary["attempted"] == 22
    assert summary["generated"] == 22
    assert summary["ready"] == 2
    assert summary["runtime_deferred"] == 20
    assert len(load_adapter_specs(adapter_dir)) == 22
    assert sum(c["status"] == "READY" for c in plan.report["candidates"]) == 17
    assert sum(c["status"] == "APPROVED_PENDING_ADAPTER" for c in plan.report["candidates"]) == 20
    # A second plan consumes the persisted deterministic specs and does not rewrite them.
    second = build_plan(config)
    assert second.report["adapter_generation"]["artifacts"] == []
