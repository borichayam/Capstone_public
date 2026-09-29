"""Generate fail-closed adapter specifications from approved static evidence."""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any, Mapping

from .adapter_specs import AdapterSpec

EXTERNAL_SINKS = {
    "scanner_dispatch", "outbound_network_candidate", "code_or_process_execution",
}
APPROVED_STATES = {"APPROVED_PENDING_ADAPTER", "READY"}


def _template_data(template: Any) -> dict[str, Any] | None:
    if template is None:
        return None
    if is_dataclass(template):
        return asdict(template)
    if isinstance(template, Mapping):
        return dict(template)
    names = ("template_id", "family", "capabilities", "fixture_capabilities", "control",
             "positive_control", "attack", "observer", "observers", "validator",
             "mocks", "mock_requirements", "destructive")
    return {name: getattr(template, name) for name in names if hasattr(template, name)}


def _catalog_lookup(catalog: Any, candidate: dict[str, Any]) -> Any:
    method, path = candidate.get("method", ""), candidate.get("path", "")
    fingerprint = candidate.get("route_fingerprint", "")
    if catalog is None:
        try:
            from .adapter_catalog import template_for_route
        except ImportError:
            return None
        route = dict(candidate.get("source", {}))
        route.update(method=method, path=path)
        return template_for_route(route)
    if callable(catalog):
        return catalog(method, path, route_fingerprint=fingerprint)
    if isinstance(catalog, Mapping):
        return catalog.get((method, path))
    lookup = getattr(catalog, "template_for", None)
    return lookup(method, path, route_fingerprint=fingerprint) if lookup else None


def _response_contract(source: dict[str, Any]) -> dict[str, Any]:
    """Exact reviewed public response shapes needed by the generic runtime."""
    function = source.get("function")
    if function == "generated.api.main.health":
        return {"status": 200, "allowed_keys": ["status"], "exact_fields": {"status": "ok"}}
    if function == "generated.scanner.agent_server.health":
        return {"status": 200, "allowed_keys": ["status", "version"],
                "exact_fields": {"status": "ok"}, "dynamic_fields": ["version"]}
    return {}


def _source_summary(source: dict[str, Any]) -> dict[str, Any]:
    """Keep evidence needed for review while excluding source bodies and literals."""
    return {
        "file": source.get("file"),
        "line": source.get("line"),
        "function": source.get("function"),
        "inputs": [
            {key: item.get(key) for key in ("name", "kind", "annotation")}
            for item in source.get("inputs", [])
        ],
        "sink_kinds": sorted({item.get("kind") for item in source.get("sinks", [])
                              if item.get("kind")}),
        "boundary_kinds": sorted({item.get("kind") for item in source.get("boundaries", [])
                                  if item.get("kind")}),
    }


def _safety(candidate: dict[str, Any], supplied: dict[str, Any] | None) -> dict[str, Any]:
    method = candidate["method"]
    source = candidate.get("source", {})
    sinks = sorted({item.get("kind") for item in source.get("sinks", []) if item.get("kind")})
    result = {
        "classification": ("READ_ONLY" if method in {"GET", "HEAD", "OPTIONS"}
                           else "DESTRUCTIVE" if method == "DELETE" else "STATE_CHANGING"),
        "sink_candidates": sinks,
        "external_side_effect_candidate": bool(EXTERNAL_SINKS.intersection(sinks)),
    }
    if supplied:
        # Only known structural safety fields are accepted; arbitrary proposal data is not persisted.
        for key in result:
            if key in supplied:
                result[key] = supplied[key]
    return result


def generate_adapter_spec(
    candidate: dict[str, Any],
    source_fingerprint: str,
    *,
    safety: dict[str, Any] | None = None,
    catalog: Any = None,
    known_mock_seams: Mapping[tuple[str, str], list[str]] | None = None,
) -> AdapterSpec:
    """Build one symbolic adapter plan; unsafe ambiguity produces DEFERRED/REJECTED."""
    method, path = candidate.get("method", ""), candidate.get("path", "")
    route_fp = candidate.get("route_fingerprint", "")
    source = _source_summary(candidate.get("source", {}))
    safety_data = _safety(candidate, safety)

    def stopped(status: str, reason: str, *, family: str | None = None) -> AdapterSpec:
        return AdapterSpec(
            schema_version=1, candidate_id=candidate.get("candidate_id", ""),
            method=method, path=path, route_fingerprint=route_fp,
            source_fingerprint=source_fingerprint, source=source, family=family,
            safety=safety_data, generation_status=status, generation_reason=reason,
        )

    if candidate.get("status") not in APPROVED_STATES:
        return stopped("REJECTED", "candidate is not approved for adapter generation")
    if not route_fp or not source_fingerprint:
        return stopped("REJECTED", "source evidence fingerprints are missing")
    template = _template_data(_catalog_lookup(catalog, candidate))
    if not template:
        return stopped("DEFERRED", "no reviewed deterministic adapter template matches this route")

    family = template.get("family")
    capabilities = list(template.get("fixture_capabilities") or template.get("capabilities") or [])
    control = dict(template.get("positive_control") or template.get("control") or {})
    attack = dict(template.get("attack") or {})
    raw_observers = template.get("observers") or template.get("observer") or []
    observers = ([raw_observers] if isinstance(raw_observers, (str, Mapping))
                 else list(raw_observers))
    validator = template.get("validator")
    mocks = list(template.get("mocks") or template.get("mock_requirements") or [])
    if known_mock_seams:
        mocks.extend(known_mock_seams.get((method, path), []))
    # Preserve reviewed behavior/assertion metadata.  De-duplicate simple seam strings only.
    if all(isinstance(item, str) for item in mocks):
        mocks = sorted(set(mocks))

    external = EXTERNAL_SINKS.intersection(safety_data["sink_candidates"])
    if external and not mocks:
        return stopped("DEFERRED", "external/process sink has no reviewed mock seam", family=family)
    destructive = bool(template.get("destructive")) or method == "DELETE"
    if destructive and "disposable_resource" not in capabilities:
        return stopped("DEFERRED", "destructive route lacks a disposable fixture capability", family=family)
    if not all((family, capabilities, control, attack, observers, validator)):
        return stopped("DEFERRED", "reviewed template is incomplete", family=family)

    spec = AdapterSpec(
        schema_version=1, candidate_id=candidate["candidate_id"], method=method, path=path,
        route_fingerprint=route_fp, source_fingerprint=source_fingerprint, source=source,
        family=family, template_id=template.get("template_id"),
        fixture_capabilities=capabilities, positive_control=control,
        attack=attack, observers=observers, validator=validator, mocks=mocks,
        response_contract=_response_contract(candidate.get("source", {})),
        safety=safety_data, generation_status="GENERATED",
        generation_reason="reviewed deterministic template passed fail-closed checks",
    )
    spec.validate()
    return spec


def generate_adapter_specs(
    candidates: list[dict[str, Any]], source_fingerprint: str, **kwargs: Any,
) -> list[AdapterSpec]:
    return [generate_adapter_spec(item, source_fingerprint, **kwargs) for item in candidates]

