from dataclasses import replace
import json

from red_team.adapter_catalog import (
    APPROVED_TEMPLATE_CATALOG,
    MockRequirement,
    template_for,
    template_for_route,
    validate_catalog,
)


def test_catalog_covers_all_twenty_two_newly_approved_routes_and_is_valid():
    assert len(APPROVED_TEMPLATE_CATALOG) == 22
    assert len({item.template_id for item in APPROVED_TEMPLATE_CATALOG}) == 22
    assert len({item.route_key for item in APPROVED_TEMPLATE_CATALOG}) == 22
    assert validate_catalog() == []


def test_duplicate_health_routes_require_exact_discovered_function():
    assert template_for("GET", "/health") is None
    api = template_for_route({
        "method": "GET", "path": "/health", "function": "generated.api.main.health"
    })
    scanner = template_for_route({
        "method": "GET", "path": "/health", "function": "generated.scanner.agent_server.health"
    })
    assert api is not None and api.template_id == "AUTO-API-HEALTH"
    assert scanner is not None and scanner.template_id == "AUTO-SCANNER-HEALTH"
    assert template_for("GET", "/health", route_fingerprint="e8d4544f708d1197") == api
    assert template_for("GET", "/health", route_fingerprint="unknown") is None


def test_catalog_contains_only_symbolic_runtime_values_and_no_secrets():
    encoded = json.dumps([item.to_dict() for item in APPROVED_TEMPLATE_CATALOG], sort_keys=True)
    for forbidden in ("Bearer ", "BEGIN PRIVATE KEY", "sk-", "CorrectHorse", "192.168."):
        assert forbidden not in encoded
    assert all(item.positive_control.expected_effect for item in APPROVED_TEMPLATE_CATALOG)
    assert all(item.attack.expected_effect for item in APPROVED_TEMPLATE_CATALOG)


def test_destructive_and_external_templates_have_required_safety_controls():
    for item in APPROVED_TEMPLATE_CATALOG:
        if item.destructive:
            assert "disposable_resource" in item.fixture_capabilities
            assert "isolated_test_database" in item.fixture_capabilities
            assert item.observer.kind in {"database_snapshot", "in_memory_state_snapshot"}
        if item.family in {"external_service_isolation", "scanner_process_isolation"}:
            assert item.mock_requirements
            assert all(mock.seam.startswith("generated.") for mock in item.mock_requirements)


def test_static_validation_rejects_unbounded_side_effect_and_secret_field():
    base = next(item for item in APPROVED_TEMPLATE_CATALOG if item.family == "external_service_isolation")
    no_mock = replace(base, template_id="BROKEN-NO-MOCK", mock_requirements=())
    assert any("external side effects" in error for error in validate_catalog((no_mock,)))

    secret_mock = MockRequirement("generated.example.call", "secret_value", "no_call")
    secret = replace(base, template_id="BROKEN-SECRET", mock_requirements=(secret_mock,))
    assert any("secret-bearing" in error for error in validate_catalog((secret,)))
