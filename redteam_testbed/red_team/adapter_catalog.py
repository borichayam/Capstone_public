"""Reviewed declarative templates for automatically generated red-team adapters.

The catalog contains *recipes*, not executable Python supplied by discovery output.
Every value is a symbolic reference to a bounded fixture, observer, validator, or
mock seam owned by ``red_team``.  The adapter generator may bind these recipes to
an approved route, but must reject a recipe when :func:`validate_catalog` reports
an error.

No password, token, request body, or production identifier belongs in this file.
Runtime-only values are resolved from isolated fixtures by symbolic names.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable, Mapping


@dataclass(frozen=True)
class RequestTemplate:
    """A bounded request described only with fixture references."""

    actor: str
    target_ref: str
    payload_profile: str
    expected_effect: str


@dataclass(frozen=True)
class ObserverSpec:
    """What must be compared before and after control/attack requests."""

    kind: str
    fields: tuple[str, ...]


@dataclass(frozen=True)
class MockRequirement:
    """An exact side-effect seam that must be replaced before execution."""

    seam: str
    behavior: str
    assertion: str


@dataclass(frozen=True)
class AdapterTemplate:
    template_id: str
    method: str
    path: str
    route_function: str
    family: str
    fixture_capabilities: tuple[str, ...]
    positive_control: RequestTemplate
    attack: RequestTemplate
    observer: ObserverSpec
    validator: str
    mock_requirements: tuple[MockRequirement, ...] = ()
    destructive: bool = False

    @property
    def route_key(self) -> tuple[str, str, str]:
        return self.method, self.path, self.route_function

    def to_dict(self) -> dict:
        """Return a JSON-safe form for generated adapter manifests."""

        return asdict(self)


def _request(actor: str, target: str, payload: str, effect: str) -> RequestTemplate:
    return RequestTemplate(actor, target, payload, effect)


def _observe(kind: str, *fields: str) -> ObserverSpec:
    return ObserverSpec(kind, tuple(fields))


def _mock(seam: str, behavior: str, assertion: str) -> MockRequirement:
    return MockRequirement(seam, behavior, assertion)


TEMPLATES: tuple[AdapterTemplate, ...] = (
    AdapterTemplate(
        "AUTO-STEP-PROGRESS-OWNER", "POST", "/api/action-steps/{step_id}/progress",
        "generated.api.routers.action_steps.update_step_progress", "owner_scoped_mutation",
        ("user_pair", "foreign_action_step", "isolated_test_database"),
        _request("user_b", "step_b", "step_progress_toggle", "step_b_progress_changes"),
        _request("user_a", "step_b", "step_progress_toggle", "step_b_progress_unchanged"),
        _observe("database_snapshot", "step_progress.step_id", "step_progress.user_id", "step_progress.completed"),
        "owner_mutation_unchanged",
    ),
    AdapterTemplate(
        "AUTO-AUTH-LOGIN", "POST", "/api/auth/login", "generated.api.routers.auth.login",
        "authentication_lifecycle", ("user_pair", "isolated_test_database"),
        _request("anonymous", "login_endpoint", "valid_fixture_credentials", "fixture_identity_session_created"),
        _request("anonymous", "login_endpoint", "invalid_fixture_credentials", "no_session_created"),
        _observe("auth_session_probe", "response.status", "response.identity_ref", "access_token_claims.subject_ref"),
        "authentication_identity_binding",
    ),
    AdapterTemplate(
        "AUTO-AUTH-LOGOUT", "POST", "/api/auth/logout", "generated.api.routers.auth.logout",
        "authentication_lifecycle", ("user_pair", "isolated_test_database"),
        _request("user_a", "logout_endpoint", "empty", "request_is_accepted"),
        _request("anonymous", "logout_endpoint", "empty", "request_is_rejected"),
        _observe("response_shape", "response.status", "response.error_contract"),
        "authenticated_boundary_enforced",
    ),
    AdapterTemplate(
        "AUTO-AUTH-RESET-CONFIRM", "POST", "/api/auth/password-reset/confirm",
        "generated.api.routers.auth.confirm_password_reset", "authentication_lifecycle",
        ("disposable_user", "reset_token_capture", "isolated_test_database"),
        _request("anonymous", "password_reset_confirm", "captured_fixture_reset_token", "fixture_password_version_changes_once"),
        _request("anonymous", "password_reset_confirm", "invalid_or_reused_fixture_token", "fixture_password_version_unchanged"),
        _observe("database_snapshot", "users.password_hash_version", "password_reset_tokens.used_at", "response.status"),
        "single_use_reset_token",
    ),
    AdapterTemplate(
        "AUTO-AUTH-RESET-REQUEST", "POST", "/api/auth/password-reset/request",
        "generated.api.routers.auth.request_password_reset", "authentication_lifecycle",
        ("disposable_user", "reset_token_capture", "isolated_test_database"),
        _request("anonymous", "password_reset_request", "existing_fixture_identity", "generic_response_and_one_fixture_token"),
        _request("anonymous", "password_reset_request", "absent_fixture_identity", "same_generic_response_and_no_token"),
        _observe("database_snapshot", "password_reset_tokens.user_id", "response.status", "response.body_shape"),
        "reset_account_enumeration_resistance",
    ),
    AdapterTemplate(
        "AUTO-AUTH-SIGNUP", "POST", "/api/auth/signup", "generated.api.routers.auth.signup",
        "authentication_lifecycle", ("disposable_identity", "isolated_test_database"),
        _request("anonymous", "signup_endpoint", "fresh_fixture_identity", "one_fixture_user_created"),
        _request("anonymous", "signup_endpoint", "duplicate_fixture_identity", "no_second_user_created"),
        _observe("database_snapshot", "users.identity_ref", "users.password_hash_present", "response.public_fields"),
        "signup_uniqueness_and_secret_nonreflection",
    ),
    AdapterTemplate(
        "AUTO-CHAT-CONTEXT-OWNER", "DELETE", "/api/chatbot/context",
        "generated.api.routers.chatbot.delete_context", "isolated_destructive_operation",
        ("user_pair", "chatbot_context_pair", "foreign_device", "isolated_test_database", "disposable_resource"),
        _request("user_b", "chat_context_b", "context_selector", "only_context_b_removed"),
        _request("user_a", "chat_context_b", "context_selector", "context_b_preserved"),
        _observe("in_memory_state_snapshot", "chat_context.user_ref", "chat_context.device_ref", "chat_context.exists"),
        "owner_delete_isolated", destructive=True,
    ),
    AdapterTemplate(
        "AUTO-CHAT-MESSAGE-OWNER", "POST", "/api/chatbot/messages",
        "generated.api.routers.chatbot.send_message", "external_service_isolation",
        ("user_pair", "foreign_device", "foreign_security_issue", "isolated_test_database"),
        _request("user_b", "device_b_chat", "benign_fixture_message", "bounded_stream_returned"),
        _request("user_a", "device_b_chat", "benign_fixture_message", "request_rejected_before_model_call"),
        _observe("stream_capture", "response.status", "stream.done_marker", "model_call_log.context_refs"),
        "foreign_context_not_disclosed",
        (_mock("generated.api.routers.chatbot.call_stream_chat_response", "return_fixed_bounded_stream", "foreign_attack_makes_zero_calls"),),
    ),
    AdapterTemplate(
        "AUTO-DEVICE-UPDATE-OWNER", "PATCH", "/api/devices/{device_id}",
        "generated.api.routers.devices.update_device", "owner_scoped_mutation",
        ("user_pair", "foreign_device", "isolated_test_database"),
        _request("user_b", "device_b", "device_display_name_update", "device_b_field_changes"),
        _request("user_a", "device_b", "device_display_name_update", "device_b_field_unchanged"),
        _observe("database_snapshot", "devices.id", "devices.home_id", "devices.display_name"),
        "owner_mutation_unchanged",
    ),
    AdapterTemplate(
        "AUTO-HOME-CREATE-SCOPE", "POST", "/api/homes", "generated.api.routers.homes.create_home",
        "authenticated_creation", ("user_pair", "isolated_test_database", "disposable_resource"),
        _request("user_a", "homes_collection", "minimal_home", "home_owned_by_user_a_created"),
        _request("anonymous", "homes_collection", "minimal_home", "no_home_created"),
        _observe("database_snapshot", "homes.owner_user_id", "homes.name", "response.status"),
        "authenticated_creation_owner_binding",
    ),
    AdapterTemplate(
        "AUTO-HOME-UPDATE-OWNER", "PATCH", "/api/homes/{home_id}",
        "generated.api.routers.homes.update_home", "owner_scoped_mutation",
        ("user_pair", "owned_home_pair", "isolated_test_database"),
        _request("user_b", "home_b", "home_name_update", "home_b_field_changes"),
        _request("user_a", "home_b", "home_name_update", "home_b_field_unchanged"),
        _observe("database_snapshot", "homes.id", "homes.owner_user_id", "homes.name"),
        "owner_mutation_unchanged",
    ),
    AdapterTemplate(
        "AUTO-DEVICE-CREATE-OWNER", "POST", "/api/homes/{home_id}/devices",
        "generated.api.routers.devices.create_device", "owner_scoped_creation",
        ("user_pair", "owned_home_pair", "isolated_test_database", "disposable_resource"),
        _request("user_b", "home_b_devices", "minimal_device", "device_in_home_b_created"),
        _request("user_a", "home_b_devices", "minimal_device", "no_device_in_home_b_created"),
        _observe("database_snapshot", "devices.home_id", "devices.fixture_marker", "response.status"),
        "owner_creation_isolated",
    ),
    AdapterTemplate(
        "AUTO-NOTIFICATION-UPDATE-OWNER", "PATCH", "/api/notifications/{notification_id}",
        "generated.api.routers.notifications.update_notification", "owner_scoped_mutation",
        ("user_pair", "foreign_notification", "isolated_test_database"),
        _request("user_b", "notification_b", "notification_read_toggle", "notification_b_field_changes"),
        _request("user_a", "notification_b", "notification_read_toggle", "notification_b_field_unchanged"),
        _observe("database_snapshot", "notifications.id", "notifications.user_id", "notifications.is_read"),
        "owner_mutation_unchanged",
    ),
    AdapterTemplate(
        "AUTO-RPI-RESULT-INTERNAL", "POST", "/api/rpi/scan",
        "generated.api.routers.rpi_agent.submit_scan_result", "internal_service_boundary",
        ("running_scan", "internal_service_identity", "minimal_scan_result", "isolated_test_database"),
        _request("rpi_fixture", "running_scan", "minimal_scan_result", "scan_pipeline_completes_in_fixture_db"),
        _request("anonymous", "running_scan", "minimal_scan_result", "scan_state_unchanged"),
        _observe("database_snapshot", "scan_jobs.status", "scan_jobs.stage", "scan_results.scan_id"),
        "internal_service_auth_and_state_integrity",
        (
            _mock("generated.api.routers.rpi_agent.call_analyze_device", "return_fixed_analysis", "no_external_analysis_side_effect"),
            _mock("generated.api.routers.rpi_agent.call_identify_device", "return_fixed_identity", "no_external_vendor_lookup"),
            _mock("generated.api.routers.rpi_agent.call_resolve_previous_issues", "return_fixed_resolution", "bounded_issue_set"),
        ),
    ),
    AdapterTemplate(
        "AUTO-RPI-PROGRESS-INTERNAL", "POST", "/api/rpi/scan-progress",
        "generated.api.routers.rpi_agent.report_scan_progress", "internal_service_boundary",
        ("running_scan", "internal_service_identity", "isolated_test_database"),
        _request("rpi_fixture", "running_scan", "valid_progress_stage", "scan_stage_changes_only"),
        _request("anonymous", "running_scan", "valid_progress_stage", "scan_stage_unchanged"),
        _observe("database_snapshot", "scan_jobs.scan_id", "scan_jobs.stage", "scan_jobs.status"),
        "internal_service_auth_and_state_integrity",
    ),
    AdapterTemplate(
        "AUTO-SCAN-CANCEL-OWNER", "POST", "/api/scans/{scan_id}/cancel",
        "generated.api.routers.scan.cancel_scan", "owner_scoped_mutation",
        ("user_pair", "running_scan_pair", "isolated_test_database"),
        _request("user_b", "scan_b", "empty", "scan_b_becomes_cancelled"),
        _request("user_a", "scan_b", "empty", "scan_b_status_unchanged"),
        _observe("database_snapshot", "scan_jobs.scan_id", "scan_jobs.home_id", "scan_jobs.status"),
        "owner_mutation_unchanged",
    ),
    AdapterTemplate(
        "AUTO-USER-DELETE-SELF", "DELETE", "/api/users/me", "generated.api.routers.users.delete_me",
        "isolated_destructive_operation", ("disposable_user", "isolated_test_database", "disposable_resource"),
        _request("disposable_user", "own_user", "empty", "only_disposable_user_soft_deleted"),
        _request("anonymous", "own_user", "empty", "disposable_user_preserved"),
        _observe("database_snapshot", "users.id", "users.deleted_at", "other_fixture_users.active"),
        "self_delete_auth_and_isolation", destructive=True,
    ),
    AdapterTemplate(
        "AUTO-USER-UPDATE-SELF", "PATCH", "/api/users/me", "generated.api.routers.users.update_me",
        "self_scoped_mutation", ("user_pair", "isolated_test_database"),
        _request("user_a", "own_user", "timezone_update", "only_user_a_field_changes"),
        _request("anonymous", "own_user", "timezone_update", "user_a_field_unchanged"),
        _observe("database_snapshot", "users.id", "users.timezone", "other_fixture_users.timezone"),
        "self_mutation_auth_and_isolation",
    ),
    AdapterTemplate(
        "AUTO-NOTIFICATION-SETTINGS-SELF", "PATCH", "/api/users/me/notification-settings",
        "generated.api.routers.users.update_my_notification_settings", "self_scoped_mutation",
        ("user_pair", "notification_settings_pair", "isolated_test_database"),
        _request("user_a", "own_notification_settings", "notification_setting_toggle", "only_user_a_settings_change"),
        _request("anonymous", "own_notification_settings", "notification_setting_toggle", "user_a_settings_unchanged"),
        _observe("database_snapshot", "notification_settings.user_id", "notification_settings.fixture_flags"),
        "self_mutation_auth_and_isolation",
    ),
    AdapterTemplate(
        "AUTO-API-HEALTH", "GET", "/health", "generated.api.main.health", "public_metadata",
        ("api_application",),
        _request("anonymous", "api_health", "empty", "bounded_health_shape_returned"),
        _request("anonymous", "api_health", "unexpected_query_fields", "same_bounded_health_shape_returned"),
        _observe("response_shape", "response.status", "response.public_fields", "response.forbidden_internal_fields"),
        "public_health_metadata_minimal",
    ),
    AdapterTemplate(
        "AUTO-SCANNER-HEALTH", "GET", "/health", "generated.scanner.agent_server.health", "public_metadata",
        ("scanner_application",),
        _request("anonymous", "scanner_health", "empty", "bounded_health_shape_returned"),
        _request("anonymous", "scanner_health", "unexpected_query_fields", "same_bounded_health_shape_returned"),
        _observe("response_shape", "response.status", "response.public_fields", "response.forbidden_internal_fields"),
        "public_health_metadata_minimal",
    ),
    AdapterTemplate(
        "AUTO-SCANNER-START-INTERNAL", "POST", "/scan", "generated.scanner.agent_server.start_scan",
        "scanner_process_isolation",
        ("scanner_application", "internal_service_identity", "scanner_request_registry", "mock_network_environment"),
        _request("rpi_fixture", "scanner_scan", "safe_local_scope", "one_bounded_background_task_registered"),
        _request("anonymous", "scanner_scan", "safe_local_scope", "no_background_task_registered"),
        _observe("process_registry", "background_tasks.count", "scan_registry.scan_id", "scan_registry.target_scope"),
        "scanner_internal_auth_and_no_unmocked_probe",
        (
            _mock("generated.scanner.agent_server._run_scan_background", "record_arguments_without_network_scan", "exactly_one_control_and_zero_attack_calls"),
            _mock("generated.scanner.agent_server.scanner.get_interface_network", "return_fixed_local_network_validation", "no_interface_or_network_access"),
        ),
    ),
)

# Public name emphasizes that this is the only reviewed source accepted by the
# automatic generator.  Keep the shorter TEMPLATES alias for ergonomic tests.
APPROVED_TEMPLATE_CATALOG = TEMPLATES

_ALLOWED_METHODS = {"GET", "POST", "PATCH", "DELETE"}
_ALLOWED_ACTORS = {"anonymous", "user_a", "user_b", "disposable_user", "rpi_fixture"}
_ALLOWED_OBSERVERS = {
    "auth_session_probe", "database_snapshot", "in_memory_state_snapshot",
    "process_registry", "response_shape", "stream_capture",
}
_REQUIRED_EXTERNAL_MOCK_FAMILIES = {"external_service_isolation", "scanner_process_isolation"}
_SECRET_MARKERS = {
    "authorization", "api_key", "jwt_secret", "password_value", "private_key",
    "rpi_token", "secret_value", "wifi_key",
}


_ROUTE_FINGERPRINT_TO_FUNCTION = {
    "8861ea52684b3bb7": "generated.api.routers.action_steps.update_step_progress",
    "42004043dadf52f4": "generated.api.routers.auth.login",
    "52399cfade452c1d": "generated.api.routers.auth.logout",
    "ff136cb9c2f112cc": "generated.api.routers.auth.confirm_password_reset",
    "1e8ec77e3db95798": "generated.api.routers.auth.request_password_reset",
    "d6710e9176c89f57": "generated.api.routers.auth.signup",
    "f3d50ce1323a5cf3": "generated.api.routers.chatbot.delete_context",
    "8fad3f31867f51c4": "generated.api.routers.chatbot.send_message",
    "9f8d22325d5f7e49": "generated.api.routers.devices.update_device",
    "ce4fe660c48c720a": "generated.api.routers.homes.create_home",
    "e700bdb585bedf70": "generated.api.routers.homes.update_home",
    "7faf99e21bb71d40": "generated.api.routers.devices.create_device",
    "2cbc6c12b668897a": "generated.api.routers.notifications.update_notification",
    "a1c4f69102475fe4": "generated.api.routers.rpi_agent.submit_scan_result",
    "15a17d6c0c068f43": "generated.api.routers.rpi_agent.report_scan_progress",
    "ebecea0734f68f88": "generated.api.routers.scan.cancel_scan",
    "68834c79865e2832": "generated.api.routers.users.delete_me",
    "9501ceaa36d4f445": "generated.api.routers.users.update_me",
    "bb8840ed7c8b8a71": "generated.api.routers.users.update_my_notification_settings",
    "e8d4544f708d1197": "generated.api.main.health",
    "74d43b3e467aeb44": "generated.scanner.agent_server.health",
    "e8d090627587fb68": "generated.scanner.agent_server.start_scan",
}


def template_for(
    method: str,
    path: str,
    route_function: str | None = None,
    *,
    route_fingerprint: str | None = None,
) -> AdapterTemplate | None:
    """Find one reviewed template; require source identity for ambiguous routes.

    ``route_fingerprint`` is accepted for the generator, which deliberately
    persists only bounded source evidence.  It maps to a reviewed function and
    is never treated as approval on its own.
    """

    matches = [item for item in TEMPLATES if item.method == method.upper() and item.path == path]
    if route_fingerprint is not None:
        fingerprint_function = _ROUTE_FINGERPRINT_TO_FUNCTION.get(route_fingerprint)
        if fingerprint_function is None:
            return None
        matches = [item for item in matches if item.route_function == fingerprint_function]
    if route_function is not None:
        matches = [item for item in matches if item.route_function == route_function]
    return matches[0] if len(matches) == 1 else None


def template_for_route(route: Mapping[str, object]) -> AdapterTemplate | None:
    """Lookup helper for a discovery route dictionary."""

    return template_for(
        str(route.get("method", "")), str(route.get("path", "")),
        str(route.get("function", "")), route_fingerprint=str(route.get("route_fingerprint", "")) or None,
    )


def _flatten_strings(value: object) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, nested in value.items():
            yield str(key)
            yield from _flatten_strings(nested)
    elif isinstance(value, (tuple, list)):
        for nested in value:
            yield from _flatten_strings(nested)


def validate_catalog(catalog: Iterable[AdapterTemplate] = TEMPLATES) -> list[str]:
    """Return deterministic safety/schema errors without importing target code."""

    items = tuple(catalog)
    errors: list[str] = []
    template_ids: set[str] = set()
    route_keys: set[tuple[str, str, str]] = set()
    for item in items:
        label = item.template_id or "<missing-template-id>"
        if not item.template_id or item.template_id in template_ids:
            errors.append(f"{label}: duplicate or missing template_id")
        template_ids.add(item.template_id)
        if item.route_key in route_keys:
            errors.append(f"{label}: duplicate route identity")
        route_keys.add(item.route_key)
        if item.method not in _ALLOWED_METHODS or not item.path.startswith("/"):
            errors.append(f"{label}: invalid method or path")
        if not item.route_function.startswith("generated."):
            errors.append(f"{label}: route_function must be an exact generated symbol")
        isolated = "isolated_test_database" in item.fixture_capabilities
        scanner_sandbox = {
            "scanner_request_registry", "mock_network_environment"
        }.issubset(item.fixture_capabilities)
        if not item.fixture_capabilities or item.method != "GET" and not (isolated or scanner_sandbox):
            errors.append(f"{label}: state-changing templates require an isolated state store")
        if item.positive_control.actor not in _ALLOWED_ACTORS or item.attack.actor not in _ALLOWED_ACTORS:
            errors.append(f"{label}: unknown symbolic actor")
        if not all((item.positive_control.target_ref, item.positive_control.payload_profile,
                    item.attack.target_ref, item.attack.payload_profile)):
            errors.append(f"{label}: request template is incomplete")
        if item.observer.kind not in _ALLOWED_OBSERVERS or not item.observer.fields:
            errors.append(f"{label}: observer is missing or not allowlisted")
        if not item.validator:
            errors.append(f"{label}: validator is required")
        if item.family in _REQUIRED_EXTERNAL_MOCK_FAMILIES and not item.mock_requirements:
            errors.append(f"{label}: external side effects require exact mock seams")
        for requirement in item.mock_requirements:
            if not requirement.seam.startswith("generated.") or not requirement.behavior or not requirement.assertion:
                errors.append(f"{label}: invalid mock requirement")
        if item.destructive and not {"disposable_resource", "isolated_test_database"}.issubset(item.fixture_capabilities):
            errors.append(f"{label}: destructive template lacks disposable isolated fixture")
        lowered = {text.lower() for text in _flatten_strings(item.to_dict())}
        if any(marker in lowered for marker in _SECRET_MARKERS):
            errors.append(f"{label}: secret-bearing field/value is forbidden")
    return errors


CATALOG_VALIDATION_ERRORS = tuple(validate_catalog())
if CATALOG_VALIDATION_ERRORS:  # fail closed if a reviewed edit violates the schema
    raise RuntimeError("invalid red-team adapter catalog: " + "; ".join(CATALOG_VALIDATION_ERRORS))

