"""Versioned approval registry, independent from discovery history and adapters."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

REGISTRY_PATH = Path(__file__).resolve().parent / "approval_registry.json"
VALID_STATUSES = {"APPROVED", "REVOKED"}


def route_fingerprint(route: dict) -> str:
    evidence = {
        "method": route["method"], "path": route["path"], "function": route["function"],
        "inputs": route.get("inputs", []), "boundaries": route.get("boundaries", []),
        "sinks": route.get("sinks", []), "edges": route.get("edges", []),
    }
    blob = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def candidate_id(method: str, path: str, *, source_identity: str | None = None) -> str:
    value = f"{method.upper()} {path}"
    if source_identity:
        value += f" {source_identity}"
    digest = hashlib.sha256(value.encode()).hexdigest()[:10].upper()
    return f"RTC-{digest}"


def load_registry(path: Path = REGISTRY_PATH) -> dict:
    if not path.exists():
        return {"schema_version": 1, "approvals": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or not isinstance(data.get("approvals"), list):
        raise ValueError("invalid approval registry schema")
    seen = set()
    for entry in data["approvals"]:
        key = entry.get("candidate_id")
        if entry.get("status") not in VALID_STATUSES or not key or key in seen:
            raise ValueError("invalid or duplicate approval registry entry")
        seen.add(key)
    return data


def registry_index(path: Path = REGISTRY_PATH) -> dict[str, dict]:
    return {item["candidate_id"]: item for item in load_registry(path)["approvals"]}


def approved_targets(path: Path = REGISTRY_PATH) -> frozenset[tuple[str, str]]:
    return frozenset((item["method"], item["path"]) for item in registry_index(path).values()
                     if item["status"] == "APPROVED")


def approval_state(entry: dict | None, fingerprint: str, *, has_adapter: bool) -> tuple[str, str]:
    if entry is None:
        return "PENDING_APPROVAL", "candidate has not been approved by the user"
    if entry["status"] == "REVOKED":
        return "REVOKED", "user approval was revoked"
    if entry.get("route_fingerprint") != fingerprint:
        return "STALE", "route evidence changed after approval; re-approval required"
    if not has_adapter:
        return "APPROVED_PENDING_ADAPTER", "approved for a future run, but no reviewed fixture/validator adapter exists"
    return "READY", "approval and reviewed adapter are available"


def approve_candidates(proposal: dict, ids: list[str], path: Path = REGISTRY_PATH) -> dict:
    """Persist explicit candidate IDs from a completed proposal. Does not execute them."""
    requested = set(ids)
    offered = {item["candidate_id"]: item for item in proposal.get("candidates", [])}
    missing = requested - offered.keys()
    if missing:
        raise ValueError(f"candidate IDs not present in proposal: {sorted(missing)}")
    data = load_registry(path)
    index = {item["candidate_id"]: item for item in data["approvals"]}
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    for candidate_id_value in sorted(requested):
        item = offered[candidate_id_value]
        key = (item["method"], item["path"])
        index[candidate_id_value] = {
            "candidate_id": candidate_id_value,
            "method": key[0], "path": key[1], "status": "APPROVED",
            "route_fingerprint": item["route_fingerprint"],
            "approved_at": now,
            "approval_scope": "isolated_test_next_run",
            "adapter_id": item.get("adapter_id"),
        }
    updated = {"schema_version": 1, "approvals": sorted(
        index.values(), key=lambda x: (x["path"], x["method"], x["candidate_id"]))}
    path.write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return updated
