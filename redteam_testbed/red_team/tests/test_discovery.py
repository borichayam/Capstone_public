from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys

import httpx
import pytest

from red_team.config import Limits, RedTeamConfig
from red_team.discovery import discover
from red_team.executor import HttpExecutor
from red_team.planner import SOURCE_ROOT, build_plan
from red_team.orchestrator import run
from red_team.schemas import GenerationStatus, Outcome
from red_team.approvals import candidate_id, route_fingerprint


def source(tmp_path, body):
    root = tmp_path / "generated"
    (root / "api").mkdir(parents=True)
    (root / "api" / "routes.py").write_text(body, encoding="utf-8")
    return root


def approved_config(tmp_path, root, method, path):
    route = next(r for r in discover(root)["routes"] if (r["method"], r["path"]) == (method, path))
    registry = tmp_path / "approvals.json"
    registry.write_text(json.dumps({"schema_version": 1, "approvals": [{
        "candidate_id": candidate_id(method, path), "method": method, "path": path,
        "status": "APPROVED", "route_fingerprint": route_fingerprint(route),
        "approved_at": "2026-09-27T00:00:00+09:00", "approval_scope": "isolated_test_next_run",
        "adapter_id": "test-adapter",
    }]}, indent=2), encoding="utf-8")
    return RedTeamConfig(approval_registry_path=registry, report_dir=tmp_path / "reports")


def test_ast_links_alias_dependencies_helpers_and_sinks_without_literals(tmp_path):
    root = source(tmp_path, '''
from fastapi import APIRouter, Depends
from .helpers import owned as owner
router = APIRouter(prefix="/api")
@router.get("/devices/{device_id}")
async def detail(device_id: int, user=Depends(owner)):
    return await read(device_id)
async def read(device_id):
    return await conn.execute("sensitive-literal-not-for-report", (device_id,))
''')
    (root / "api" / "helpers.py").write_text('''
async def owned():
    return await require_home()
async def require_home():
    return True
''', encoding="utf-8")
    report = discover(root)
    route = report["routes"][0]
    assert route["path"] == "/api/devices/{device_id}"
    assert route["inputs"][0]["kind"] == "path"
    assert any(b["callee"] == "generated.api.helpers.require_home" for b in route["boundaries"])
    sink = next(s for s in route["sinks"] if s["kind"] == "database_operation")
    assert sink["chain"] == ["generated.api.routes.detail", "generated.api.routes.read", "conn.execute"]
    assert "sensitive-literal-not-for-report" not in json.dumps(report)
    assert report == discover(root)


def test_planner_follows_source_without_requiring_a_guard(tmp_path):
    root = source(tmp_path, '''
from fastapi import APIRouter
router = APIRouter()
@router.get("/api/devices/{device_id}")
async def detail(device_id: int):
    return await conn.execute("SELECT 1")
@router.delete("/api/users/me")
async def remove():
    pass
''')
    config = approved_config(tmp_path, root, "GET", "/api/devices/{device_id}")
    plan = build_plan(config, root)
    assert [s.scenario_id for s in plan.scenarios] == ["RT-IDOR-001"]
    candidate = next(c for c in plan.report["candidates"] if c["status"] == "READY")
    assert "no_recognized_boundary_in_static_trace" in candidate["priority_reasons"]
    assert any(c["status"] == "PENDING_APPROVAL" for c in plan.report["candidates"])
    assert plan.report["missing_allowed_targets"] == []
    (root / "api" / "routes.py").write_text("# endpoint removed", encoding="utf-8")
    assert not build_plan(config, root).scenarios


def test_parse_errors_and_unrecognized_scan_seam_do_not_fallback(tmp_path):
    root = source(tmp_path, '''
from fastapi import APIRouter
router = APIRouter()
@router.post("/api/homes/{home_id}/scans")
async def start(home_id: int):
    await other_network_call()
''')
    (root / "broken.py").write_text("def broken(", encoding="utf-8")
    plan = build_plan(approved_config(tmp_path, root, "POST", "/api/homes/{home_id}/scans"), root)
    assert not plan.scenarios
    assert plan.report["diagnostics"][0]["reason"] == "SyntaxError"
    assert plan.report["candidates"][0]["status"] == "APPROVED_PENDING_ADAPTER"


def test_aliased_scanner_dispatch_cannot_escape_mock(tmp_path):
    root = tmp_path / "generated"
    folder = root / "api" / "routers"
    folder.mkdir(parents=True)
    (folder / "scan.py").write_text('''
from fastapi import APIRouter
from ..dependencies import trigger_rpi_scan as dispatch
router = APIRouter()
@router.post("/api/homes/{home_id}/scans")
async def start(home_id: int):
    await dispatch()
''', encoding="utf-8")
    plan = build_plan(approved_config(tmp_path, root, "POST", "/api/homes/{home_id}/scans"), root)
    assert not plan.scenarios
    assert plan.report["candidates"][0]["status"] == "APPROVED_PENDING_ADAPTER"


@pytest.mark.asyncio
async def test_discovery_executes_without_loading_fixed_sequence(monkeypatch):
    def forbidden(*args):
        raise AssertionError("discovery must not load the fixed sequence")
    monkeypatch.setattr("red_team.orchestrator.load_scenarios", forbidden)
    plan = build_plan(RedTeamConfig())
    assert len(plan.scenarios) == 37
    results, _, _ = await run(RedTeamConfig(), plan=plan)
    assert len(results) == 37
    assert sum(r.outcome is Outcome.VULNERABLE for r in results) == 4
    assert sum(r.outcome is Outcome.SECURE for r in results) == 33
    assert all(r.generation_status is GenerationStatus.CODE_ANALYSIS for r in results)
    assert all(r.evidence["source_analysis"]["function"] for r in results)


@pytest.mark.asyncio
async def test_runtime_mismatch_is_not_executed():
    plan = build_plan(RedTeamConfig())
    for scenario in plan.scenarios:
        scenario.source_evidence["function"] = "generated.nonexistent.handler"
    results, _, _ = await run(RedTeamConfig(), plan=plan)
    assert results == []
    assert plan.report["execution_order"] == []
    assert all(c["status"] == "GENERATION_FAILED" for c in plan.report["candidates"] if c.get("scenario_id"))


@pytest.mark.asyncio
async def test_asgi_timeout_is_enforced():
    async def slow(request):
        await asyncio.sleep(1)
        return httpx.Response(200)
    async with httpx.AsyncClient(transport=httpx.MockTransport(slow), base_url="http://testserver") as client:
        result = await HttpExecutor(client, Limits(timeout_seconds=0.01)).execute("GET", "/")
    assert result.status is None
    assert result.error.startswith("timeout:")


def test_cli_analysis_only_and_direct_main_do_not_touch_existing_db(tmp_path):
    db = tmp_path / "production-sentinel.db"
    db.write_bytes(b"must remain unchanged")
    env = {**os.environ, "SAFEHOME_DB_PATH": str(db)}
    dest = tmp_path / "reports"
    proc = subprocess.run([sys.executable, str(SOURCE_ROOT.parent / "red_team" / "__main__.py"),
                           "--analyze-only", "--report-dir", str(dest)],
                          cwd=SOURCE_ROOT.parent, env=env, capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    assert db.read_bytes() == b"must remain unchanged"
    report = json.loads(next(dest.glob("redteam_report_*.json")).read_text(encoding="utf-8"))
    assert report["results"] == []
    assert not report["analysis"]["execution_started"]
    assert len(report["analysis"]["execution_order"]) == 37


def test_cli_default_is_discovery_and_isolates_existing_db(tmp_path):
    db = tmp_path / "production-sentinel.db"
    db.write_bytes(b"must remain unchanged")
    dest = tmp_path / "reports"
    proc = subprocess.run([sys.executable, "-m", "red_team", "--report-dir", str(dest)],
                          cwd=SOURCE_ROOT.parent, env={**os.environ, "SAFEHOME_DB_PATH": str(db)},
                          capture_output=True, timeout=90)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    assert db.read_bytes() == b"must remain unchanged"
    report = json.loads(next(dest.glob("redteam_report_*.json")).read_text(encoding="utf-8"))
    assert report["analysis"]["execution_started"]
    assert len(report["results"]) == 37
    assert all(r["generation_status"] == "CODE_ANALYSIS" for r in report["results"])
    assert sum(r["outcome"] == "VULNERABLE" for r in report["results"]) == 4
    assert sum(r["outcome"] == "SECURE" for r in report["results"]) == 33
    assert report["analysis"]["pipeline"]["attack_memory"] == "UPDATED"
    assert report["analysis"]["threat_model"]
    assert report["analysis"]["memory_after_run"]["records_written"] == 37
    assert (dest / "attack_memory.jsonl").exists()
