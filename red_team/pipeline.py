"""Top-level red-team pipeline matching the security-agent design."""
from __future__ import annotations

from .impact import analyze_impact
from .memory import append_candidate_memory, append_memory, load_memory, memory_summary
from .orchestrator import run
from .approval_proposals import build_approval_proposal, write_approval_proposal


async def run_security_pipeline(config, plan):
    results, run_id, config_hash = await run(config, plan=plan)
    routes = plan.report.get("routes", [])
    for result in results:
        result.impact_analysis = analyze_impact(result, routes)
    memory_path = config.report_dir / "attack_memory.jsonl"
    discoveries_written = append_candidate_memory(memory_path, candidates=plan.report.get("candidates", []),
                                                  run_id=run_id, source_fingerprint=plan.report.get("source_fingerprint"))
    written = append_memory(memory_path, results=results, scenarios=plan.scenarios,
                            run_id=run_id, config_hash=config_hash,
                            source_fingerprint=plan.report.get("source_fingerprint"))
    plan.report["memory_after_run"] = {
        **memory_summary(load_memory(memory_path)),
        "records_written": written,
        "discoveries_written": discoveries_written,
        "path": str(memory_path),
    }
    proposal = build_approval_proposal(plan.report, run_id)
    proposal_json, proposal_md = write_approval_proposal(proposal, config.report_dir)
    plan.report["approval_proposal"] = {
        "pending_count": len(proposal["candidates"]), "applies_from": "NEXT_RUN_ONLY",
        "json_path": str(proposal_json), "markdown_path": str(proposal_md),
    }
    plan.report["pipeline"].update({
        "execution": "COMPLETED",
        "validation": "COMPLETED",
        "reflection_replanning": "COMPLETED",
        "impact_analysis": "COMPLETED",
        "attack_memory": "UPDATED",
    })
    return results, run_id, config_hash
