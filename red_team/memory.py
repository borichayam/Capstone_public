"""Minimal persistent attack history. Never stores credentials or response bodies."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .schemas import Scenario, ScenarioResult

MAX_RECORDS_READ = 2000


def load_memory(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines()[-MAX_RECORDS_READ:]:
        try:
            item = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(item, dict) and {"scenario_id", "target", "outcome"} <= item.keys():
            records.append(item)
    return records


def memory_summary(records: list[dict]) -> dict:
    return {
        "records_loaded": len(records),
        "outcomes": dict(Counter(item["outcome"] for item in records)),
        "targets_seen": len({item["target"] for item in records}),
        "last_run_id": records[-1].get("run_id") if records else None,
    }


def append_memory(path: Path, *, results: list[ScenarioResult], scenarios: list[Scenario],
                  run_id: str, config_hash: str, source_fingerprint: str | None) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    by_id = {s.scenario_id: s for s in scenarios}
    written = 0
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        for result in results:
            scenario = by_id.get(result.scenario_id)
            record = {
                "schema_version": 1,
                "run_id": run_id,
                "config_hash": config_hash,
                "source_fingerprint": source_fingerprint,
                "observed_at": result.observed_at,
                "scenario_id": result.scenario_id,
                "target": result.target,
                "outcome": result.outcome.value,
                "execution_status": result.execution_status.value,
                "validator": scenario.validator if scenario else None,
                "actors": {"control": scenario.positive_control.get("actor"), "probe": scenario.target.get("actor")} if scenario else {},
                "request_shape": {"method": scenario.target.get("method"), "path_template": scenario.target.get("path_template"),
                                  "has_json_body": bool(scenario.target.get("json_body"))} if scenario else {},
                "reason_category": result.reflection.get("category"),
                "attempt_count": len(result.attempts) or 1,
                "impact_status": result.impact_analysis.get("status"),
            }
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            written += 1
    return written
