"""Turn discovered routes into bounded verification plans using approved adapters."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import RedTeamConfig
from .discovery import discover
from .policy import PolicyGate
from .schemas import Scenario
from .read_adapters import READ_ADAPTERS, build_read_scenario
from .memory import load_memory, memory_summary
from .threat_model import build_threat_model
from .approvals import approval_state, candidate_id, registry_index, route_fingerprint
from .adapter_generator import generate_adapter_spec
from .adapter_store import load_adapter_specs, save_adapter_spec
from .generated_runtime import CompileResult, DEFERRED, compile_generated_adapter

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "generated"
# Adapters encode fixture identity and evidence-based validation, not discovery order.
ADAPTERS = {
    ("GET", "/api/devices/{device_id}"): "idor_device_read.json",
    ("GET", "/api/users/me"): "anonymous_access.json",
    ("POST", "/api/homes/{home_id}/scans"): "scan_cross_user_idor.json",
}


@dataclass
class DiscoveryPlan:
    scenarios: list[Scenario]
    report: dict


def build_plan(config: RedTeamConfig, source_root: Path = SOURCE_ROOT) -> DiscoveryPlan:
    surface = discover(source_root)
    threats = build_threat_model(surface)
    threats_by_target: dict[str, list[dict]] = {}
    for threat in threats:
        threats_by_target.setdefault(threat["target"], []).append(threat)
    prior_memory = load_memory(config.report_dir / "attack_memory.jsonl")
    memory_by_target: dict[str, list[dict]] = {}
    for record in prior_memory:
        memory_by_target.setdefault(record["target"], []).append(record)
    gate = PolicyGate(config)
    approvals = registry_index(config.approval_registry_path)
    stored_specs = load_adapter_specs(config.generated_adapters_dir)
    target_counts: dict[tuple[str, str], int] = {}
    for route in surface["routes"]:
        key = (route["method"], route["path"])
        target_counts[key] = target_counts.get(key, 0) + 1
    candidates, scenarios = [], []
    generation_summary = {"attempted": 0, "generated": 0, "ready": 0,
                          "runtime_deferred": 0, "deferred": 0, "rejected": 0,
                          "artifacts": []}
    for route in surface["routes"]:
        key = (route["method"], route["path"])
        target_name = f"{key[0]} {key[1]}"
        fingerprint = route_fingerprint(route)
        route_candidate_id = candidate_id(
            *key, source_identity=route["function"] if target_counts[key] > 1 else None)
        static_adapter = key in ADAPTERS or (key[0] == "GET" and key[1] in READ_ADAPTERS)
        adapter_available = static_adapter
        available_adapter_id = ADAPTERS.get(key) or (READ_ADAPTERS.get(key[1], (None,))[0] if key[0] == "GET" else None)
        state, state_reason = approval_state(
            approvals.get(route_candidate_id), fingerprint, has_adapter=adapter_available)
        # This is verification ordering, never the application's risk_score/risk_level.
        reasons = []
        if route["sinks"]:
            reasons.append("reachable_sink_candidate")
        if any(i["kind"] == "path" for i in route["inputs"]):
            reasons.append("caller_controlled_resource_identifier")
        if not route["boundaries"]:
            reasons.append("no_recognized_boundary_in_static_trace")
        history = memory_by_target.get(target_name, [])
        prior_outcomes: dict[str, int] = {}
        for record in history:
            if record.get("outcome"):
                prior_outcomes[record["outcome"]] = prior_outcomes.get(record["outcome"], 0) + 1
        if prior_outcomes.get("VULNERABLE"):
            reasons.append("attack_memory_previous_vulnerable")
        elif prior_outcomes.get("INCONCLUSIVE"):
            reasons.append("attack_memory_previous_inconclusive")
        priority = len(reasons)
        decision = gate.check_target(*key)
        candidate = {"candidate_id": route_candidate_id, "target": target_name,
                     "method": key[0], "path": key[1], "route_fingerprint": fingerprint,
                     "source": route,
                     "priority": priority, "priority_reasons": reasons,
                     "attack_memory": {"observations": len(history), "outcomes": prior_outcomes,
                                       "last_run_id": history[-1].get("run_id") if history else None},
                     "threat_hypotheses": threats_by_target.get(target_name, []),
                     "status": state, "reason": state_reason,
                     "adapter_available": adapter_available,
                     "adapter_id": available_adapter_id or approvals.get(route_candidate_id, {}).get("adapter_id")}
        generated_compile = None
        if state == "APPROVED_PENDING_ADAPTER" and not static_adapter:
            generation_summary["attempted"] += 1
            spec = stored_specs.get(route_candidate_id)
            if (spec is None or spec.route_fingerprint != fingerprint
                    or spec.source_fingerprint != surface["source_fingerprint"]):
                spec = generate_adapter_spec(candidate, surface["source_fingerprint"])
                artifact_path = save_adapter_spec(spec, config.generated_adapters_dir)
                stored_specs[route_candidate_id] = spec
                generation_summary["artifacts"].append(str(artifact_path))
            generation_summary[spec.generation_status.lower()] += 1
            runtime_capabilities = set()
            if "isolated_test_database" in spec.fixture_capabilities:
                runtime_capabilities.add("isolated_state")
            if spec.mocks:
                runtime_capabilities.add("external_mock")
            if "disposable_resource" in spec.fixture_capabilities:
                runtime_capabilities.add("disposable_destructive_fixture")
            if route["function"].startswith("generated.scanner."):
                generated_compile = CompileResult(
                    DEFERRED, "scanner service requires a separate isolated ASGI transport")
            else:
                generated_compile = compile_generated_adapter(
                    spec, capabilities=frozenset(runtime_capabilities))
            candidate["adapter_generation"] = {
                "status": spec.generation_status,
                "reason": spec.generation_reason,
                "template_id": spec.template_id,
                "runtime_status": generated_compile.status,
                "runtime_reason": generated_compile.reason,
            }
            if spec.generation_status == "GENERATED" and generated_compile.ready:
                adapter_available = True
                available_adapter_id = f"generated:{spec.template_id}"
                state, state_reason = approval_state(
                    approvals.get(route_candidate_id), fingerprint, has_adapter=True)
                candidate.update(status=state, reason=state_reason,
                                 adapter_available=True, adapter_id=available_adapter_id)
                generation_summary["ready"] += 1
            else:
                generation_summary["runtime_deferred"] += 1
                candidate.update(
                    reason=f"adapter generated but execution remains deferred: {generated_compile.reason}",
                    adapter_id=f"generated:{spec.template_id}" if spec.template_id else None,
                )
        if state == "READY" and not decision.allowed:
            candidate.update(status="BLOCKED_BY_POLICY", reason=decision.reason)
        elif state != "READY":
            pass
        elif key == ("POST", "/api/homes/{home_id}/scans") and not any(
            e["caller"] == route["function"] and e["callee"] == "generated.api.dependencies.trigger_rpi_scan"
            and e["call_name"] == "trigger_rpi_scan"
            and route["function"].rpartition(".")[0] == "generated.api.routers.scan"
            for e in route["edges"]
        ):
            candidate.update(status="APPROVED_PENDING_ADAPTER", reason="approved scanner adapter no longer matches its mock seam")
        else:
            # Use shipped or automatically compiled data adapters.
            if generated_compile is not None and generated_compile.ready:
                scenario = generated_compile.scenario
                assert scenario is not None
            elif key in ADAPTERS:
                adapter_path = Path(__file__).parent / "scenarios" / ADAPTERS[key]
                scenario = Scenario.from_dict(json.loads(adapter_path.read_text(encoding="utf-8")))
            else:
                scenario = build_read_scenario(key[1])
            scenario = copy.deepcopy(scenario)
            scenario.source_evidence = route
            scenario.threat_model = {"hypotheses": candidate["threat_hypotheses"]}
            scenario.hypothesis = (
                f"{route['file']}:{route['line']} {route['function'].rsplit('.', 1)[-1]} "
                f"→ {key[0]} {key[1]}: {scenario.hypothesis}"
            )
            candidate["scenario_id"] = scenario.scenario_id
            scenarios.append((priority, scenario))
        candidates.append(candidate)
    scenarios.sort(key=lambda pair: (-pair[0], pair[1].target["path_template"], pair[1].scenario_id))
    # Ambiguous duplicate decorators must not cause duplicate state-changing execution.
    counts = {}
    for _, scenario in scenarios:
        counts[scenario.scenario_id] = counts.get(scenario.scenario_id, 0) + 1
    selected = [s for _, s in scenarios if counts[s.scenario_id] == 1]
    for candidate in candidates:
        if counts.get(candidate.get("scenario_id"), 0) > 1:
            candidate.update(status="GENERATION_FAILED", reason="ambiguous duplicate route")
    discovered = {(r["method"], r["path"]) for r in surface["routes"]}
    missing = [f"{m} {p}" for m, p in sorted((config.allowed_targets or frozenset()) - discovered)]
    report = {"mode": "discovery", **surface, "threat_model": threats,
              "memory_before_run": memory_summary(prior_memory), "candidates": candidates,
              "adapter_generation": generation_summary,
              "missing_allowed_targets": missing, "execution_order": [s.scenario_id for s in selected],
              "execution_started": False,
              "pipeline": {"attack_surface_discovery": "COMPLETED", "threat_modeling": "COMPLETED",
                           "scenario_planning": "COMPLETED", "execution": "NOT_STARTED",
                           "validation": "NOT_STARTED", "reflection_replanning": "NOT_STARTED",
                           "impact_analysis": "NOT_STARTED", "attack_memory": "LOADED"}}
    hash_input = {"analysis": report, "scenarios": [asdict(s) for s in selected]}
    report["plan_hash"] = hashlib.sha256(json.dumps(hash_input, sort_keys=True).encode()).hexdigest()
    return DiscoveryPlan(selected, report)
