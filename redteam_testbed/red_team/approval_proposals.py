"""Concrete end-of-run proposals for candidates requiring user approval."""
from __future__ import annotations

import json
from pathlib import Path

PROPOSABLE_STATES = {"PENDING_APPROVAL", "STALE"}


def _safety(candidate: dict) -> dict:
    method = candidate["method"]
    sink_kinds = sorted({item["kind"] for item in candidate["source"].get("sinks", [])})
    external = any(kind in {"scanner_dispatch", "outbound_network_candidate", "code_or_process_execution"}
                   for kind in sink_kinds)
    classification = "READ_ONLY" if method in {"GET", "HEAD", "OPTIONS"} else \
                     "DESTRUCTIVE" if method == "DELETE" else "STATE_CHANGING"
    return {"classification": classification, "sink_candidates": sink_kinds,
            "external_side_effect_candidate": external,
            "individual_approval_required": classification != "READ_ONLY" or external}


def build_approval_proposal(analysis: dict, run_id: str) -> dict:
    candidates = []
    for item in analysis.get("candidates", []):
        if item["status"] not in PROPOSABLE_STATES:
            continue
        candidates.append({
            "candidate_id": item["candidate_id"], "method": item["method"], "path": item["path"],
            "target": item["target"], "approval_state": item["status"],
            "route_fingerprint": item["route_fingerprint"], "source": {
                "file": item["source"]["file"], "line": item["source"]["line"],
                "function": item["source"]["function"],
            },
            "analysis_source": {
                "file": item["source"]["file"], "line": item["source"]["line"],
                "function": item["source"]["function"],
                "inputs": item["source"].get("inputs", []),
                "boundaries": item["source"].get("boundaries", []),
                "sinks": item["source"].get("sinks", []),
                "edges": item["source"].get("edges", []),
            },
            "threat_kinds": sorted({h["kind"] for h in item.get("threat_hypotheses", [])}),
            "safety": _safety(item),
            "adapter_id": item.get("adapter_id"),
            "next_state_if_approved": "READY_NEXT_RUN" if item.get("adapter_available") else "APPROVED_PENDING_ADAPTER",
            "effect": "Approval changes only future isolated red-team scope; it does not modify application code.",
        })
    return {"schema_version": 1, "run_id": run_id,
            "source_fingerprint": analysis.get("source_fingerprint"),
            "applies_from": "NEXT_RUN_ONLY", "candidates": candidates}


def write_approval_proposal(proposal: dict, report_dir: Path) -> tuple[Path, Path]:
    report_dir.mkdir(parents=True, exist_ok=True)
    run_id = proposal["run_id"]
    json_path = report_dir / f"approval_proposal_{run_id}.json"
    md_path = report_dir / f"approval_proposal_{run_id}.md"
    json_path.write_text(json.dumps(proposal, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = ["# Red Team 승인 제안서", "", f"- run_id: `{run_id}`",
             "- 적용 시점: 승인 이후 **다음 실행부터**", "- 앱 코드 수정: 없음", ""]
    if not proposal["candidates"]:
        lines.append("승인이 필요한 보류 후보가 없습니다.")
    for item in proposal["candidates"]:
        safety = item["safety"]
        lines.extend([f"## {item['candidate_id']} — {item['target']}", "",
                      f"- 상태: `{item['approval_state']}` → `{item['next_state_if_approved']}`",
                      f"- 근거: `{item['source']['file']}:{item['source']['line']}` / `{item['source']['function']}`",
                      f"- 위협 가설: `{item['threat_kinds']}`",
                      f"- 안전 분류: `{safety['classification']}`",
                      f"- sink 후보: `{safety['sink_candidates']}`",
                      f"- 외부 부작용 후보: `{safety['external_side_effect_candidate']}`",
                      f"- 개별 승인 필요: `{safety['individual_approval_required']}`",
                      f"- 승인 효과: {item['effect']}", ""])
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path
