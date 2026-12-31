"""Evidence-bounded impact statements for confirmed VULNERABLE results."""
from __future__ import annotations

from .schemas import Outcome, ScenarioResult


def analyze_impact(result: ScenarioResult, routes: list[dict]) -> dict:
    if result.outcome is not Outcome.VULNERABLE:
        return {"status": "NOT_APPLICABLE", "reason": "impact analysis requires a confirmed invariant violation"}
    method, path = result.target.split(" ", 1)
    dimensions = ["confidentiality"] if method == "GET" else ["integrity"]
    if "scans" in path and method != "GET":
        dimensions.append("availability_candidate")
    root = path.split("/{", 1)[0]
    adjacent = sorted({f"{r['method']} {r['path']}" for r in routes
                       if r["path"].startswith(root) and f"{r['method']} {r['path']}" != result.target})
    exposed = bool(result.evidence.get("fixture_data_exposed") or
                   result.evidence.get("attack_resource_match") or
                   result.evidence.get("attack_trigger_calls", 0))
    return {
        "status": "CONFIRMED_IMPACT" if exposed else "LIMITED_EVIDENCE",
        "dimensions": dimensions,
        "affected_asset": path,
        "observed_effect": "unauthorized fixture data or side effect observed" if exposed else "invariant violation without a classified effect",
        "blast_radius": "one synthetic cross-owner fixture; production scope not inferred",
        "adjacent_surfaces": adjacent[:20],
        "confidence_basis": "positive control plus fixture identity/side-effect evidence",
        "severity": None,
        "note": "No application risk_score/risk_level is calculated by the red-team subsystem.",
    }
