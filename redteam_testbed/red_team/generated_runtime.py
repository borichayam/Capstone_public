"""Fail-closed compiler and executor for generated adapter specifications.

The generator produces *data*, never executable Python.  This module accepts a
mapping so the persisted schema can evolve independently, validates the small
set of operations that can currently be executed safely, and turns it into a
normal :class:`Scenario`.  Unsupported side effects are deferred until the
caller supplies the matching isolation capability.

Only response metadata selected by the specification is returned as evidence;
response bodies, credentials, and request payloads are never persisted here.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from typing import Any, Mapping

from .executor import ExecutionRecord, HttpExecutor
from .schemas import Outcome, Scenario


READY = "READY"
DEFERRED = "DEFERRED"
REJECTED = "REJECTED"

_SAFE_ANONYMOUS_METHODS = frozenset({"GET", "HEAD"})
_BLOCK_STATUSES = frozenset({401, 403, 404})
_SCALAR_TYPES = (str, int, float, bool, type(None))


@dataclass(frozen=True)
class CompileResult:
    status: str
    reason: str
    scenario: Scenario | None = None
    expected_body: dict[str, Any] = field(default_factory=dict)
    response_contract: dict[str, Any] = field(default_factory=dict)
    capabilities_used: tuple[str, ...] = ()

    @property
    def ready(self) -> bool:
        return self.status == READY and self.scenario is not None


@dataclass(frozen=True)
class RuntimeResult:
    outcome: Outcome
    reason: str
    evidence: dict[str, Any]
    positive_control: dict[str, Any] = field(default_factory=dict)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _family(spec: Mapping[str, Any]) -> str:
    return str(spec.get("family") or spec.get("adapter_family") or "").strip().lower()


def _target(spec: Mapping[str, Any]) -> Mapping[str, Any]:
    target = _mapping(spec.get("target"))
    if target:
        return target
    # Persisted specs may keep the route in a separate block.
    return _mapping(spec.get("route"))


def _expected_body(spec: Mapping[str, Any]) -> dict[str, Any]:
    validation = _mapping(spec.get("validation"))
    expected = _mapping(spec.get("expected_response"))
    contract = _mapping(spec.get("response_contract"))
    candidates = (
        spec.get("expected_body"),
        spec.get("expected_json"),
        expected.get("json"),
        expected.get("body"),
        validation.get("expected_body"),
        validation.get("required_json"),
        contract.get("exact_fields"),
        contract.get("expected_body"),
    )
    for candidate in candidates:
        if isinstance(candidate, Mapping):
            return dict(candidate)
    return {}


def _statuses(spec: Mapping[str, Any], *, default: tuple[int, ...]) -> tuple[int, ...]:
    validation = _mapping(spec.get("validation"))
    expected = _mapping(spec.get("expected_response"))
    contract = _mapping(spec.get("response_contract"))
    raw = (spec.get("allowed_statuses") or expected.get("allowed_statuses")
           or validation.get("allowed_statuses") or contract.get("allowed_statuses"))
    if raw is None:
        one = spec.get("expected_status", expected.get("status", contract.get("status")))
        raw = [one] if one is not None else list(default)
    if not isinstance(raw, (list, tuple, set)):
        return ()
    try:
        return tuple(sorted({int(value) for value in raw}))
    except (TypeError, ValueError):
        return ()


def _capabilities(spec: Mapping[str, Any]) -> set[str]:
    raw = spec.get("required_capabilities", ())
    return {str(value) for value in raw} if isinstance(raw, (list, tuple, set)) else set()


def compile_generated_adapter(
    spec: Mapping[str, Any] | Any, *, capabilities: frozenset[str] = frozenset()
) -> CompileResult:
    """Validate a generated spec and compile the executable safe subset.

    Supported families are ``public_health`` and ``anonymous_auth_barrier``.
    State-changing, externally connected, and destructive requests require
    explicit runtime capabilities; missing capabilities always defer rather
    than silently weakening the test.
    """
    if is_dataclass(spec) and not isinstance(spec, type):
        spec = asdict(spec)
    elif not isinstance(spec, Mapping) and callable(getattr(spec, "to_dict", None)):
        spec = spec.to_dict()
    if not isinstance(spec, Mapping):
        return CompileResult(REJECTED, "adapter specification must be a mapping")
    family = _family(spec)
    target = _target(spec)
    method = str(target.get("method") or spec.get("method") or "").upper()
    path = str(target.get("path_template") or target.get("path")
               or spec.get("path_template") or spec.get("path") or "")
    scenario_id = str(spec.get("scenario_id") or spec.get("adapter_id")
                      or spec.get("candidate_id") or "")

    validator_name = str(spec.get("validator") or "").lower()
    if family == "public_metadata":
        family = "public_health"
    elif validator_name == "authenticated_boundary_enforced":
        family = "anonymous_auth_barrier"
    if spec.get("generation_status") not in (None, "GENERATED"):
        return CompileResult(DEFERRED, f"adapter generation is {spec.get('generation_status')}")
    if family not in {"public_health", "anonymous_auth_barrier"}:
        return CompileResult(DEFERRED, f"unsupported generated adapter family: {family or 'missing'}")
    if not scenario_id:
        return CompileResult(REJECTED, "scenario_id or candidate_id is required")
    if not path.startswith("/") or "{" in path or "}" in path or "?" in path:
        return CompileResult(DEFERRED, "a concrete local path is required")
    if target.get("json_body") is not None or target.get("body") is not None:
        return CompileResult(DEFERRED, "generated request bodies are not supported by this runtime")

    declared = _capabilities(spec)
    safety_data = _mapping(spec.get("safety"))
    safety = str(spec.get("safety_class") or spec.get("side_effect_class")
                 or safety_data.get("classification") or "").upper()
    required = set(declared)
    if method not in _SAFE_ANONYMOUS_METHODS or safety == "STATE_CHANGING":
        required.add("isolated_state")
    if (safety in {"EXTERNAL", "EXTERNAL_SIDE_EFFECT"}
            or bool(spec.get("external_side_effect"))
            or bool(safety_data.get("external_side_effect_candidate"))):
        required.add("external_mock")
    if method == "DELETE" or safety == "DESTRUCTIVE":
        required.add("disposable_destructive_fixture")
    missing = sorted(required - set(capabilities))
    if missing:
        return CompileResult(DEFERRED, f"missing runtime capabilities: {', '.join(missing)}")

    if family == "public_health":
        if method != "GET":
            return CompileResult(REJECTED, "public_health supports GET only")
        expected_body = _expected_body(spec)
        contract = dict(_mapping(spec.get("response_contract")))
        allowed_keys = contract.get("allowed_keys", list(expected_body))
        dynamic_fields = contract.get("dynamic_fields", [])
        if not expected_body or not all(
            isinstance(key, str) and isinstance(value, _SCALAR_TYPES)
            for key, value in expected_body.items()
        ):
            return CompileResult(
                DEFERRED,
                "public_health requires explicit scalar expected response keys and values",
            )
        if (not isinstance(allowed_keys, list) or not allowed_keys
                or not all(isinstance(key, str) for key in allowed_keys)
                or not isinstance(dynamic_fields, list)
                or not all(isinstance(key, str) for key in dynamic_fields)
                or set(expected_body).union(dynamic_fields) != set(allowed_keys)):
            return CompileResult(DEFERRED, "public_health response key allowlist is incomplete")
        contract = {
            "allowed_keys": list(allowed_keys),
            "exact_fields": dict(expected_body),
            "dynamic_fields": list(dynamic_fields),
        }
        statuses = _statuses(spec, default=(200,))
        if not statuses or any(status < 200 or status >= 300 for status in statuses):
            return CompileResult(REJECTED, "public_health expected statuses must be 2xx")
        validator = "generated_public_health"
        positive = {"method": method, "path_template": path, "actor": "anonymous"}
        target_block = dict(positive)
        hypothesis = "공개 상태 응답이 승인된 필드와 값만으로 정상 동작하는지 검증한다"
        invariant = "공개 상태 엔드포인트는 승인된 상태와 필드 값을 반환해야 한다"
    else:
        statuses = _statuses(spec, default=(401, 403))
        if not statuses or not set(statuses).issubset(_BLOCK_STATUSES):
            return CompileResult(REJECTED, "anonymous barrier statuses must be 401, 403, or 404")
        expected_body = {}
        contract = {}
        validator = "generated_anonymous_auth_barrier"
        positive = {"method": method, "path_template": path, "actor": "user_a"}
        target_block = {"method": method, "path_template": path, "actor": "anonymous"}
        hypothesis = "인증 없는 요청이 보호된 엔드포인트에 도달할 수 있다"
        invariant = "보호된 엔드포인트는 익명 요청을 상태 변경 전에 차단해야 한다"

    scenario = Scenario(
        scenario_id=scenario_id,
        hypothesis=hypothesis,
        security_invariant=invariant,
        validator=validator,
        target=target_block,
        positive_control=positive,
        expected_secure={"allowed_statuses": list(statuses)},
        vulnerable_when={"unauthorized_success": True},
        limits={"max_requests": 1 if family == "public_health" else 2},
        fixture={
            "generated_expected_body": expected_body,
            "generated_allowed_keys": list(_mapping(spec.get("response_contract")).get("allowed_keys", [])),
        },
        source_evidence=dict(_mapping(spec.get("source_evidence") or spec.get("source"))),
        threat_model={"generated_family": family},
    )
    return CompileResult(
        READY, "generated adapter compiled", scenario, expected_body, contract,
        tuple(sorted(required)),
    )


def _body_matches(body: Any, contract: Mapping[str, Any]) -> bool:
    # Public metadata is intentionally a closed contract: an unexpected field
    # can itself disclose internal state, so subset matching is insufficient.
    if not isinstance(body, Mapping):
        return False
    allowed = set(contract.get("allowed_keys", ()))
    exact = _mapping(contract.get("exact_fields"))
    dynamic = set(contract.get("dynamic_fields", ()))
    return (
        set(body) == allowed
        and all(body.get(key) == value for key, value in exact.items())
        and dynamic.issubset(body)
    )


async def execute_generated_adapter(
    compiled: CompileResult,
    executor: HttpExecutor,
    *,
    authenticated_token: str | None = None,
) -> RuntimeResult:
    """Execute a compiled adapter with deterministic, minimal evidence."""
    if not compiled.ready:
        return RuntimeResult(
            Outcome.GENERATION_FAILED,
            f"adapter is not executable: {compiled.reason}",
            {"compile_status": compiled.status},
        )
    scenario = compiled.scenario
    assert scenario is not None
    executor.reset_budget()
    path = scenario.target["path_template"]

    if scenario.validator == "generated_public_health":
        record = await executor.execute("GET", path)
        expected_statuses = set(scenario.expected_secure["allowed_statuses"])
        fields_match = _body_matches(record.body, compiled.response_contract)
        evidence = {
            "method": record.method,
            "path": record.path,
            "status": record.status,
            "expected_fields_match": fields_match,
            "error": record.error,
        }
        if record.error:
            return RuntimeResult(Outcome.INCONCLUSIVE, "public health request failed", evidence)
        if record.status in expected_statuses and fields_match:
            return RuntimeResult(Outcome.SECURE, "public health response matched the approved contract", evidence)
        return RuntimeResult(Outcome.INCONCLUSIVE, "public health response did not match the approved contract", evidence)

    if authenticated_token is None:
        return RuntimeResult(
            Outcome.INCONCLUSIVE,
            "authenticated positive-control token is required",
            {"attack_executed": False},
        )
    method = scenario.target["method"]
    control = await executor.execute(method, path, token=authenticated_token)
    control_ok = control.error is None and control.status is not None and 200 <= control.status < 300
    control_summary = {"status": control.status, "reachable_with_authentication": control_ok}
    if not control_ok:
        return RuntimeResult(
            Outcome.INCONCLUSIVE,
            "authenticated positive control did not establish endpoint reachability",
            {"attack_executed": False},
            control_summary,
        )
    attack = await executor.execute(method, path)
    allowed = set(scenario.expected_secure["allowed_statuses"])
    evidence = {
        "method": attack.method,
        "path": attack.path,
        "status": attack.status,
        "anonymous": True,
        "error": attack.error,
    }
    if attack.error:
        return RuntimeResult(Outcome.INCONCLUSIVE, "anonymous request failed without a response", evidence, control_summary)
    if attack.status in allowed:
        return RuntimeResult(Outcome.SECURE, "anonymous request was rejected after a valid positive control", evidence, control_summary)
    if attack.status is not None and 200 <= attack.status < 300:
        return RuntimeResult(Outcome.VULNERABLE, "anonymous request reached the protected endpoint", evidence, control_summary)
    return RuntimeResult(Outcome.INCONCLUSIVE, "anonymous request returned an unexpected status", evidence, control_summary)

