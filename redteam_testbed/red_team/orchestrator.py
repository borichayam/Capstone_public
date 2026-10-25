"""Red Team Orchestrator — 시나리오 로드→정책 게이트→대조군/공격 실행→판정→보고.

CLI는 소스 분석으로 생성한 plan을 전달한다. 기존 라이브러리 호출은 고정 시나리오를
유지한다. 두 모드 모두 승인 범위 검사 후 규칙 기반으로 판정하며 무인 LLM 호출은 없다.

실행 제한(설계서 §7)은 코드로 강제한다: base_url 허용 목록 하드 중단, 시나리오별
허용 목록 검사, 요청 수/타임아웃 제한, 리디렉션 미추종, 테스트 전용 임시 DB,
모의 trigger_rpi_scan(실제 RPi 호출 없음).
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import inspect
import pathlib
from typing import Any

import httpx

from .config import RedTeamConfig, ensure_test_env, new_run_id
from .executor import HttpExecutor
from .fixtures import Fixtures, build_fixtures, teardown_fixtures
from .policy import PolicyGate
from .schemas import (
    ExecutionStatus,
    GenerationStatus,
    Outcome,
    Scenario,
    ScenarioResult,
)
from .validators import VALIDATORS, ValidationOutput
from .reflection import attempt_summary, reflect, replan


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def load_scenarios(scenarios_dir: pathlib.Path) -> list[Scenario]:
    scenarios: list[Scenario] = []
    for path in sorted(scenarios_dir.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        scenarios.append(Scenario.from_dict(data))
    # 6.1 -> 6.2 -> 6.3 순서(scenario_id 숫자 접미사 기준)로 정렬해 보고서 가독성 유지.
    scenarios.sort(key=lambda s: int(s.scenario_id.rsplit("-", 1)[1]))
    return scenarios


def _resolve_ref(ref: str, ctx: dict[str, Any]) -> Any:
    parts = ref.split(".")
    obj: Any = ctx[parts[0]]
    for part in parts[1:]:
        obj = obj[part]
    return obj


def _build_path(block: dict[str, Any], ctx: dict[str, Any]) -> str:
    template = block["path_template"]
    params = block.get("path_params", {}) or {}
    resolved = {k: _resolve_ref(v, ctx) for k, v in params.items()}
    return template.format(**resolved)


async def _run_request(
    executor: HttpExecutor, block: dict[str, Any], fixtures: Fixtures, ctx: dict[str, Any]
):
    path = _build_path(block, ctx)
    token = fixtures.actor_token(block["actor"])
    json_body = block.get("json_body")
    return await executor.execute(block["method"], path, token=token, json_body=json_body)


def _reproduction(scenario: Scenario, vout: ValidationOutput) -> dict[str, Any]:
    tgt = scenario.target
    pc = scenario.positive_control
    return {
        "steps": [
            f"대조군: {pc['actor']} 이(가) {pc['method']} {pc['path_template']} 호출",
            f"공격: {tgt['actor']} 이(가) {tgt['method']} {tgt['path_template']} 호출",
        ],
        "expected": f"불변식 유지 시 공격 요청은 {scenario.expected_secure.get('allowed_statuses')} 중 하나",
        "actual": vout.reason,
    }


async def _run_one(
    scenario: Scenario,
    *,
    executor: HttpExecutor,
    gate: PolicyGate,
    fixtures: Fixtures,
    db_path: str,
    generated_specs: dict[str, Any] | None,
    run_id: str,
    config_hash: str,
) -> ScenarioResult:
    ctx = fixtures.context()
    target_str = f"{scenario.target['method']} {scenario.target['path_template']}"

    decision = gate.check_scenario(scenario)
    if not decision.allowed:
        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            outcome=Outcome.BLOCKED_BY_POLICY,
            generation_status=GenerationStatus.CODE_ANALYSIS if scenario.source_evidence else GenerationStatus.TEMPLATE,
            execution_status=ExecutionStatus.NOT_EXECUTED,
            target=target_str,
            hypothesis=scenario.hypothesis,
            security_invariant=scenario.security_invariant,
            positive_control={},
            evidence={"policy_reason": decision.reason},
            reason=f"blocked by policy: {decision.reason}",
            reproduction={"steps": [], "expected": None, "actual": "not executed"},
            observed_at=_now_iso(),
            run_id=run_id,
            config_hash=config_hash,
        )

    executor.reset_budget()
    extra: dict[str, Any] = {}

    if scenario.validator == "generated_declarative":
        from .generated_adapter_runner import (
            GeneratedAdapterRunContext,
            run_generated_adapter,
        )

        adapter_id = str(scenario.fixture.get("generated_adapter_id") or "")
        spec = (generated_specs or {}).get(adapter_id)
        if spec is None:
            return ScenarioResult(
                scenario_id=scenario.scenario_id,
                outcome=Outcome.GENERATION_FAILED,
                generation_status=GenerationStatus.GENERATION_FAILED,
                execution_status=ExecutionStatus.NOT_EXECUTED,
                target=target_str,
                hypothesis=scenario.hypothesis,
                security_invariant=scenario.security_invariant,
                positive_control={},
                evidence={"adapter_spec_loaded": False},
                reason="reviewed generated adapter specification is unavailable",
                reproduction={"steps": [], "expected": None, "actual": "not executed"},
                observed_at=_now_iso(), run_id=run_id, config_hash=config_hash,
            )
        runtime = await run_generated_adapter(
            spec,
            GeneratedAdapterRunContext(
                api_executor=executor,
                fixtures=fixtures,
                db_path=db_path,
                scenario=scenario,
                ctx=ctx,
            ),
        )
        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            outcome=runtime.outcome,
            generation_status=GenerationStatus.CODE_ANALYSIS,
            execution_status=(ExecutionStatus.ERROR if runtime.evidence.get("error_type")
                              else ExecutionStatus.COMPLETED),
            target=target_str,
            hypothesis=scenario.hypothesis,
            security_invariant=scenario.security_invariant,
            positive_control=runtime.positive_control,
            evidence={**runtime.evidence, "source_analysis": scenario.source_evidence},
            reason=runtime.reason,
            reproduction={
                "steps": [
                    f"검토된 어댑터 {scenario.fixture.get('template_id')}의 대조군 실행",
                    f"동일 어댑터의 승인된 공격 요청 실행",
                    "격리 상태 또는 mock 호출 기록 비교",
                ],
                "expected": "공격이 차단되고 보호 상태가 변하지 않음",
                "actual": runtime.reason,
            },
            observed_at=_now_iso(),
            run_id=run_id,
            config_hash=config_hash,
        )

    validator = VALIDATORS[scenario.validator]

    try:
        if scenario.validator == "scan_cross_user_idor":
            pc, attack = await _run_scan_scenario(scenario, executor, fixtures, ctx, extra)
        else:
            # 대조군을 먼저 실행한다(설계서 §4.2).
            pc = await _run_request(executor, scenario.positive_control, fixtures, ctx)
            attack = await _run_request(executor, scenario.target, fixtures, ctx)
        exec_status = ExecutionStatus.COMPLETED
        if (pc.error and "timeout" in pc.error) or (attack.error and "timeout" in attack.error):
            exec_status = ExecutionStatus.TIMEOUT
    except Exception as exc:  # noqa: BLE001 — 실행 오류는 INCONCLUSIVE 로 남긴다(§3).
        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            outcome=Outcome.INCONCLUSIVE,
            generation_status=GenerationStatus.CODE_ANALYSIS if scenario.source_evidence else GenerationStatus.TEMPLATE,
            execution_status=ExecutionStatus.ERROR,
            target=target_str,
            hypothesis=scenario.hypothesis,
            security_invariant=scenario.security_invariant,
            positive_control={},
            evidence={"execution_error": type(exc).__name__},
            reason=f"execution error: {type(exc).__name__}",
            reproduction={"steps": [], "expected": None, "actual": "execution error"},
            observed_at=_now_iso(),
            run_id=run_id,
            config_hash=config_hash,
        )

    vout = validator(pc=pc, attack=attack, scenario=scenario, ctx=ctx, extra=extra)
    return ScenarioResult(
        scenario_id=scenario.scenario_id,
        outcome=vout.outcome,
        generation_status=GenerationStatus.CODE_ANALYSIS if scenario.source_evidence else GenerationStatus.TEMPLATE,
        execution_status=exec_status,
        target=target_str,
        hypothesis=scenario.hypothesis,
        security_invariant=scenario.security_invariant,
        positive_control=vout.positive_control,
        evidence={**vout.evidence, **({"source_analysis": scenario.source_evidence} if scenario.source_evidence else {})},
        reason=vout.reason,
        reproduction=_reproduction(scenario, vout),
        observed_at=_now_iso(),
        run_id=run_id,
        config_hash=config_hash,
    )


async def _run_scan_scenario(scenario, executor, fixtures, ctx, extra):
    """6.3 전용: trigger_rpi_scan 을 모의로 주입해 대조군/공격 각각의 호출을 관찰한다.

    conftest/test_scan.py 와 동일하게 call-site(`generated.api.routers.scan`)의
    trigger_rpi_scan 을 교체한다 — 실제 RPi 로의 아웃바운드 HTTP 는 발생하지 않는다.
    """
    import generated.api.routers.scan as scan_mod

    capture: dict[str, list[dict[str, Any]]] = {"calls": []}

    async def fake_trigger(rpi_ip, *, scan_id, target_scope, active_probing_consent):
        capture["calls"].append(
            {"rpi_ip": rpi_ip, "scan_id": scan_id, "target_scope": target_scope}
        )
        return None

    original = scan_mod.trigger_rpi_scan
    scan_mod.trigger_rpi_scan = fake_trigger
    try:
        capture["calls"] = []
        pc = await _run_request(executor, scenario.positive_control, fixtures, ctx)
        extra["pc_trigger_calls"] = list(capture["calls"])

        capture["calls"] = []
        attack = await _run_request(executor, scenario.target, fixtures, ctx)
        extra["attack_trigger_calls"] = list(capture["calls"])
    finally:
        scan_mod.trigger_rpi_scan = original
    return pc, attack


async def _run_with_reflection(scenario: Scenario, *, executor: HttpExecutor, gate: PolicyGate,
                               fixtures: Fixtures, run_id: str, config_hash: str,
                               max_replans: int, db_path: str = "",
                               generated_specs: dict[str, Any] | None = None) -> ScenarioResult:
    """Run once, then retry only a transient/control failure without changing scope."""
    attempts: list[dict[str, Any]] = []
    replans: list[dict[str, Any]] = []
    used = 0
    while True:
        result = await _run_one(scenario, executor=executor, gate=gate, fixtures=fixtures,
                                db_path=db_path, generated_specs=generated_specs,
                                run_id=run_id, config_hash=config_hash)
        attempts.append(attempt_summary(result, len(attempts) + 1))
        reflection = reflect(result, replans_used=used, max_replans=max_replans)
        if not reflection["replannable"]:
            result.attempts = attempts
            result.reflection = reflection
            result.replan_history = replans
            return result
        used += 1
        replans.append(replan(result, reflection, used))


async def run(config: RedTeamConfig | None = None, *, plan=None) -> tuple[list[ScenarioResult], str, str]:
    """전체 실행. (results, run_id, config_hash) 반환. 보고서 쓰기는 runner 가 한다."""
    config = config or RedTeamConfig()
    gate = PolicyGate(config)
    # 허용 목록과 불일치하는 base_url 이면 여기서 하드 중단(경고 후 진행 아님, §7).
    gate.assert_base_url_allowed(config.base_url)

    db_path = ensure_test_env()
    run_id = new_run_id()
    config_hash = config.config_hash()

    from generated.shared import db as data_db  # 지연 import (env 준비 이후)
    from generated.api.main import app

    await data_db.init_db(db_path)

    scenarios = load_scenarios(config.scenarios_dir) if plan is None else plan.scenarios
    generated_specs: dict[str, Any] = {}
    if plan is not None:
        from .adapter_store import load_adapter_specs
        generated_specs = load_adapter_specs(config.generated_adapters_dir)
    if plan is not None:
        scanner_agent = None
        if any(s.fixture.get("service") == "scanner" for s in scenarios):
            from generated.scanner import agent_server as scanner_agent
        # Verify the source evidence describes the actual in-process app, not a stale
        # OpenAPI file or an unmounted/renamed decorator. Fail closed on mismatches.
        source_root = pathlib.Path(__file__).resolve().parents[1] / "generated"
        verified = []
        for scenario in scenarios:
            evidence = scenario.source_evidence
            selected_app = scanner_agent.app if scenario.fixture.get("service") == "scanner" else app
            try:
                from fastapi.routing import iter_route_contexts
            except ImportError:  # Older FastAPI stores flattened APIRoute objects.
                runtime_routes = list(selected_app.routes)
            else:
                runtime_routes = list(iter_route_contexts(selected_app.routes))
            matches = [r for r in runtime_routes if getattr(r, "path", None) == scenario.target["path_template"]
                       and scenario.target["method"] in getattr(r, "methods", set())]
            valid = len(matches) == 1
            if valid:
                endpoint = matches[0].endpoint
                valid = (f"{endpoint.__module__}.{endpoint.__name__}" == evidence["function"]
                         and pathlib.Path(inspect.getfile(endpoint)).resolve() == (source_root / evidence["file"]).resolve())
            if valid:
                verified.append(scenario)
            else:
                for candidate in plan.report["candidates"]:
                    if candidate.get("scenario_id") == scenario.scenario_id:
                        candidate.update(status="GENERATION_FAILED", reason="runtime route does not match source evidence")
        scenarios = verified
        plan.report["execution_started"] = True
        plan.report["execution_order"] = [s.scenario_id for s in scenarios]
        if not scenarios:
            return [], run_id, config_hash

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    fixtures: Fixtures | None = None
    results: list[ScenarioResult] = []
    async with httpx.AsyncClient(
        transport=transport, base_url=config.base_url, follow_redirects=config.follow_redirects
    ) as client:
        executor = HttpExecutor(client, config.limits)
        try:
            fixtures = await build_fixtures(client, run_id, db_path,
                                            extended_reads=any(s.validator == "protected_read" for s in scenarios))
            for scenario in scenarios:
                result = await _run_with_reflection(
                    scenario,
                    executor=executor,
                    gate=gate,
                    fixtures=fixtures,
                    db_path=db_path,
                    generated_specs=generated_specs,
                    run_id=run_id,
                    config_hash=config_hash,
                    max_replans=config.limits.max_replans,
                )
                results.append(result)
        finally:
            if fixtures is not None:
                with contextlib.suppress(Exception):
                    await teardown_fixtures(fixtures, db_path)

    return results, run_id, config_hash
