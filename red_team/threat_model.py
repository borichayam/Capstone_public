"""Convert static attack-surface evidence into bounded threat hypotheses.

These are red-team planning hypotheses, not SecurityIssue or application risk scores.
"""
from __future__ import annotations

import hashlib


def _threat_id(method: str, path: str, kind: str) -> str:
    value = hashlib.sha256(f"{method}:{path}:{kind}".encode()).hexdigest()[:10]
    return f"TH-{value}"


def build_threat_model(surface: dict) -> list[dict]:
    hypotheses = []
    for route in surface["routes"]:
        method, path = route["method"], route["path"]
        inputs = [item for item in route["inputs"] if item["kind"] != "dependency"]
        boundary_kinds = sorted({item["kind"] for item in route["boundaries"]})
        kinds = []
        if any(item["kind"] == "path" for item in inputs):
            kinds.append("object_authorization")
        if method == "GET" and "{" not in path:
            kinds.append("collection_isolation")
        if not route["boundaries"] and path != "/health":
            kinds.append("missing_authentication_candidate")
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            kinds.append("unauthorized_state_change")
        for sink in route["sinks"]:
            kinds.append(f"sink_reachability:{sink['kind']}")
        if not kinds:
            kinds.append("exposure_review")
        for kind in sorted(set(kinds)):
            hypotheses.append({
                "threat_id": _threat_id(method, path, kind),
                "kind": kind,
                "target": f"{method} {path}",
                "entry_point": {"file": route["file"], "line": route["line"], "function": route["function"]},
                "controllable_inputs": inputs,
                "trust_boundaries": boundary_kinds,
                "sink_candidates": [{"kind": s["kind"], "file": s["file"], "line": s["line"]} for s in route["sinks"]],
                "status": "STATIC_HYPOTHESIS",
                "confidence": "candidate",
                "limitations": "Static call evidence; requires positive-control execution before a security conclusion.",
            })
    return hypotheses
