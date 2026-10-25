"""Contract tests for reviewed generated-adapter runtime installation.

These tests deliberately load persisted declarative manifests.  The manifests
may describe requests, fixtures, and observers, but only the code-owned runtime
registry may make them executable.
"""
from __future__ import annotations

import copy
from pathlib import Path

import pytest

from red_team.adapter_store import load_adapter_spec
from red_team.generated_runtime import READY, REJECTED, compile_generated_adapter


ADAPTER_DIR = Path(__file__).resolve().parents[1] / "generated_adapters"

# The latest verified plan had two already executable generated templates
# (API health and logout).  These are the remaining reviewed runtime contracts.
PENDING_RUNTIME_IDS = (
    "RTC-09E48D650C",
    "RTC-7137DBB074",
    "RTC-6C6D65D7EC",
    "RTC-C5187E2AA8",
    "RTC-5A8A00D363",
    "RTC-C22976B7EE",
    "RTC-4B6A0B7E9D",
    "RTC-9FDEFC2301",
    "RTC-9FDFE35386",
    "RTC-A1B64AD0E3",
    "RTC-531352AA48",
    "RTC-185E79A4AD",
    "RTC-217A560736",
    "RTC-E4E585F99B",
    "RTC-16C4CB3D20",
    "RTC-3D098580BD",
    "RTC-DE538AF5EF",
    "RTC-87AA642337",
    "RTC-3308FAEF10",
    "RTC-C9AB9C5A52",
)


def _spec(candidate_id: str) -> dict:
    return load_adapter_spec(ADAPTER_DIR / f"{candidate_id}.json").to_dict()


@pytest.mark.parametrize("candidate_id", PENDING_RUNTIME_IDS)
def test_each_reviewed_pending_template_compiles_ready(candidate_id):
    compiled = compile_generated_adapter(_spec(candidate_id))

    assert compiled.status == READY, compiled.reason
    assert compiled.scenario is not None
    assert compiled.service in {"api", "scanner"}
    assert compiled.scenario.fixture["generated_adapter_id"] == candidate_id
    assert compiled.scenario.fixture["template_id"] == _spec(candidate_id)["template_id"]
    assert compiled.scenario.fixture["service"] == compiled.service
    assert compiled.capabilities_used


@pytest.mark.parametrize(
    ("field", "mutate"),
    [
        ("method", lambda spec: spec.update(method="DELETE")),
        ("path", lambda spec: spec.update(path="/api/not-the-reviewed-route")),
        ("function", lambda spec: spec["source"].update(function="generated.api.main.health")),
        ("validator", lambda spec: spec.update(validator="accept_everything")),
    ],
)
def test_reviewed_identity_or_validator_tampering_is_rejected(field, mutate):
    del field  # pytest case label only
    changed = copy.deepcopy(_spec("RTC-09E48D650C"))
    mutate(changed)

    compiled = compile_generated_adapter(changed)

    assert compiled.status == REJECTED
    assert compiled.scenario is None
    assert "differs from its reviewed template" in compiled.reason


def test_reviewed_mock_seam_tampering_is_rejected():
    changed = copy.deepcopy(_spec("RTC-C9AB9C5A52"))
    assert changed["mocks"]
    changed["mocks"][0]["seam"] = "generated.scanner.agent_server.unreviewed_network_call"

    compiled = compile_generated_adapter(changed)

    assert compiled.status == REJECTED
    assert compiled.scenario is None
    assert "mocks" in compiled.reason


def test_duplicate_health_path_selects_scanner_service_by_reviewed_identity():
    scanner = compile_generated_adapter(_spec("RTC-3308FAEF10"))
    api = compile_generated_adapter(_spec("RTC-FC0A541D9E"))

    assert scanner.status == api.status == READY
    assert scanner.service == scanner.scenario.fixture["service"] == "scanner"
    assert api.service == api.scenario.fixture["service"] == "api"
    assert scanner.scenario.target["path_template"] == api.scenario.target["path_template"] == "/health"
    assert scanner.scenario.source_evidence["function"] == "generated.scanner.agent_server.health"
    assert api.scenario.source_evidence["function"] == "generated.api.main.health"


def test_scanner_start_selects_scanner_transport_capability():
    compiled = compile_generated_adapter(_spec("RTC-C9AB9C5A52"))

    assert compiled.status == READY
    assert compiled.service == compiled.scenario.fixture["service"] == "scanner"
    assert "transport:scanner" in compiled.capabilities_used
    assert all("transport:api" != capability for capability in compiled.capabilities_used)
