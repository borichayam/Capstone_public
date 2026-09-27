"""Top-level red-team pipeline matching the security-agent design."""
from __future__ import annotations

from .impact import analyze_impact
from .memory import append_memory, load_memory, memory_summary
from .orchestrator import run


async def run_security_pipeline(config, plan):
    results, run_id, config_hash = await run(config, plan=plan)
    routes = plan.report.get("routes", [])
    for result in results:
        result.impact_analysis = analyze_impact(result, routes)
    memory_path = config.report_dir / "attack_memory.jsonl"
    written = append_memory(memory_path, results=results, scenarios=plan.scenarios,
                            run_id=run_id, config_hash=config_hash,
                            source_fingerprint=plan.report.get("source_fingerprint"))
    plan.report["memory_after_run"] = {
        **memory_summary(load_memory(memory_path)),
        "records_written": written,
        "path": str(memory_path),
    }
    plan.report["pipeline"].update({
        "execution": "COMPLETED",
        "validation": "COMPLETED",
        "reflection_replanning": "COMPLETED",
        "impact_analysis": "COMPLETED",
        "attack_memory": "UPDATED",
    })
    return results, run_id, config_hash
