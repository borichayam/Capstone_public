"""Red Team CLI 진입점.

실행:
    python -m red_team                     # 코드 분석 + 승인 범위 내 검증 + 보고서
    python -m red_team --report-dir DIR    # 보고서 출력 경로 지정

종료 코드는 실행 성공(정상 완료) 기준으로 0 이다 — VULNERABLE 발견은 "실행 실패"가
아니라 보고 대상이다(설계서 §8). 정책 하드 중단(base_url 불일치)이나 실행 예외는
비정상 종료(2)로 구분한다.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import pathlib
import sys
import tempfile
from contextlib import contextmanager

if __package__ in (None, ""):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
    __package__ = "red_team"

from .config import RedTeamConfig, ensure_test_env, new_run_id
from .orchestrator import run
from .pipeline import run_security_pipeline
from .policy import PolicyViolation
from .reporter import write_json_report, write_markdown_report
from .schemas import Outcome
from .planner import build_plan


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m red_team", description="SafeHome Red Teaming Agent (1차 범위)")
    parser.add_argument(
        "--mode", choices=("discovery", "templates"), default="discovery",
        help="기본 discovery: 코드 분석으로 검증 루트 구성; templates: 기존 고정 회귀 실행",
    )
    parser.add_argument("--analyze-only", action="store_true", help="코드 분석/계획 보고서만 생성 (앱 import·DB·HTTP 없음)")
    parser.add_argument(
        "--report-dir",
        type=pathlib.Path,
        default=None,
        help="보고서 출력 디렉터리(기본: red_team/reports/)",
    )
    return parser.parse_args(argv)


@contextmanager
def _isolated_cli_env():
    # Imports cache DB/auth environment; never reuse a previously imported app.
    if "generated.shared.db" in sys.modules or "generated.api.dependencies" in sys.modules:
        raise PolicyViolation("CLI requires a fresh process before importing the target app")
    keys = ("SAFEHOME_DB_PATH", "_SAFEHOME_REDTEAM_ENV_READY", "JWT_SECRET", "RPI_INTERNAL_TOKEN", "OPENAI_API_KEY")
    original = {key: os.environ.get(key) for key in keys}
    with tempfile.TemporaryDirectory(prefix="safehome_redteam_") as directory:
        os.environ["SAFEHOME_DB_PATH"] = str(pathlib.Path(directory) / "test.db")
        os.environ.pop("_SAFEHOME_REDTEAM_ENV_READY", None)
        os.environ["JWT_SECRET"] = "redteam-only-jwt-secret-not-a-real-secret"
        os.environ["RPI_INTERNAL_TOKEN"] = "redteam-only-rpi-token-not-a-real-secret"
        os.environ["OPENAI_API_KEY"] = ""
        try:
            ensure_test_env()
            yield
        finally:
            for key, value in original.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    config = RedTeamConfig()
    if args.report_dir is not None:
        config = RedTeamConfig(report_dir=args.report_dir)

    try:
        plan = build_plan(config) if args.mode == "discovery" or args.analyze_only else None
        if plan is not None:
            print(f"code analysis: {plan.report['files_analyzed']} files, {len(plan.report['routes'])} route candidates, {len(plan.scenarios)} planned checks")
        if args.analyze_only:
            results, run_id, config_hash = [], new_run_id(), config.config_hash()
        else:
            with _isolated_cli_env():
                runner = run_security_pipeline(config, plan) if plan is not None else run(config)
                results, run_id, config_hash = asyncio.run(runner)
    except PolicyViolation as exc:
        print(f"[HARD STOP] policy violation: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[STOP] execution failed: {type(exc).__name__}", file=sys.stderr)
        return 2

    analysis = plan.report if plan is not None else None
    json_path = write_json_report(results, run_id, config_hash, config.report_dir, analysis=analysis)
    md_path = write_markdown_report(results, run_id, config_hash, config.report_dir, analysis=analysis)

    counts: dict[str, int] = {o.value: 0 for o in Outcome}
    for r in results:
        counts[r.outcome.value] += 1

    print(f"run_id={run_id} config_hash={config_hash}")
    print("outcome summary:")
    for outcome in Outcome:
        if counts[outcome.value]:
            print(f"  {outcome.value}: {counts[outcome.value]}")
    print(f"JSON report:     {json_path}")
    print(f"Markdown report: {md_path}")
    for r in results:
        print(f"  - {r.scenario_id}: {r.outcome.value} - {r.reason}")
    if not results and not args.analyze_only:
        print("No checks executed; see analysis diagnostics and policy decisions.")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
