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
    candidates, scenarios = [], []
    for route in surface["routes"]:
        key = (route["method"], route["path"])
        target_name = f"{key[0]} {key[1]}"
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
            prior_outcomes[record["outcome"]] = prior_outcomes.get(record["outcome"], 0) + 1
        if prior_outcomes.get("VULNERABLE"):
            reasons.append("attack_memory_previous_vulnerable")
        elif prior_outcomes.get("INCONCLUSIVE"):
            reasons.append("attack_memory_previous_inconclusive")
        priority = len(reasons)
        decision = gate.check_target(*key)
        candidate = {"target": target_name, "source": route,
                     "priority": priority, "priority_reasons": reasons,
                     "attack_memory": {"observations": len(history), "outcomes": prior_outcomes,
                                       "last_run_id": history[-1].get("run_id") if history else None},
                     "threat_hypotheses": threats_by_target.get(target_name, []),
                     "status": "PLANNED", "reason": "approved fixture/validator adapter available"}
        if not decision.allowed:
            candidate.update(status="BLOCKED_BY_POLICY", reason=decision.reason)
        elif key not in ADAPTERS and not (key[0] == "GET" and key[1] in READ_ADAPTERS):
            candidate.update(status="GENERATION_FAILED", reason="no approved fixture/validator adapter")
        elif route["method"] == "POST" and not any(
            e["caller"] == route["function"] and e["callee"] == "generated.api.dependencies.trigger_rpi_scan"
            and e["call_name"] == "trigger_rpi_scan"
            and route["function"].rpartition(".")[0] == "generated.api.routers.scan"
            for e in route["edges"]
        ):
            candidate.update(status="GENERATION_FAILED", reason="scanner dispatch mock seam not recognized")
        else:
            # Use shipped adapters; an untrusted scenario directory cannot generate requests.
            if key in ADAPTERS:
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
    missing = [f"{m} {p}" for m, p in sorted(config.allowed_targets - discovered)]
    report = {"mode": "discovery", **surface, "threat_model": threats,
              "memory_before_run": memory_summary(prior_memory), "candidates": candidates,
              "missing_allowed_targets": missing, "execution_order": [s.scenario_id for s in selected],
              "execution_started": False,
              "pipeline": {"attack_surface_discovery": "COMPLETED", "threat_modeling": "COMPLETED",
                           "scenario_planning": "COMPLETED", "execution": "NOT_STARTED",
                           "validation": "NOT_STARTED", "reflection_replanning": "NOT_STARTED",
                           "impact_analysis": "NOT_STARTED", "attack_memory": "LOADED"}}
    hash_input = {"analysis": report, "scenarios": [asdict(s) for s in selected]}
    report["plan_hash"] = hashlib.sha256(json.dumps(hash_input, sort_keys=True).encode()).hexdigest()
    return DiscoveryPlan(selected, report)
