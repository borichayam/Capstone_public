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
import json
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
from .approvals import approve_candidates
from .adapter_generator import generate_adapter_spec
from .adapter_store import DEFAULT_ADAPTER_DIR, save_adapter_spec


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m red_team", description="SafeHome Red Teaming Agent (1차 범위)")
    parser.add_argument(
        "--mode", choices=("discovery", "templates"), default="discovery",
        help="기본 discovery: 코드 분석으로 검증 루트 구성; templates: 기존 고정 회귀 실행",
    )
    parser.add_argument("--analyze-only", action="store_true", help="코드 분석/계획 보고서만 생성 (앱 import·DB·HTTP 없음)")
    parser.add_argument("--approve-candidate", action="append", default=[], metavar="RTC-ID",
                        help="완료된 승인 제안서의 후보 ID를 다음 실행부터 승인")
    parser.add_argument("--proposal", type=pathlib.Path,
                        help="--approve-candidate와 함께 사용할 approval_proposal_*.json")
    parser.add_argument("--no-approval-prompt", action="store_true",
                        help="대화형 터미널에서도 종료 승인 질문을 생략")
    parser.add_argument("--generated-adapters-dir", type=pathlib.Path, default=None,
                        help="자동 생성 어댑터 사양 저장 경로")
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


def _generate_approved_specs(proposal: dict, selected: list[str], adapter_dir: pathlib.Path) -> dict:
    offered = {item["candidate_id"]: item for item in proposal.get("candidates", [])}
    summary = {"generated": 0, "deferred": 0, "rejected": 0, "details": []}
    for candidate_id_value in selected:
        item = offered[candidate_id_value]
        candidate = {
            "candidate_id": candidate_id_value, "method": item["method"], "path": item["path"],
            "route_fingerprint": item["route_fingerprint"],
            "status": "APPROVED_PENDING_ADAPTER",
            "source": item.get("analysis_source") or item["source"],
        }
        spec = generate_adapter_spec(
            candidate, proposal["source_fingerprint"], safety=item.get("safety"))
        save_adapter_spec(spec, adapter_dir)
        summary[spec.generation_status.lower()] += 1
        summary["details"].append({"candidate_id": candidate_id_value,
                                   "status": spec.generation_status,
                                   "reason": spec.generation_reason})
    return summary


def _prompt_for_approvals(proposal_path: pathlib.Path, registry_path: pathlib.Path,
                          adapter_dir: pathlib.Path = DEFAULT_ADAPTER_DIR,
                          *, input_fn=input, output_fn=print) -> list[str]:
    """Ask a human terminal user what to approve. Empty input always holds."""
    proposal = json.loads(proposal_path.read_text(encoding="utf-8"))
    candidates = proposal.get("candidates", [])
    if not candidates:
        return []
    counts: dict[str, int] = {}
    for item in candidates:
        label = item["safety"]["classification"]
        counts[label] = counts.get(label, 0) + 1
    output_fn("")
    output_fn("보류된 공격 루트 승인 (승인은 다음 실행부터 적용)")
    output_fn(", ".join(f"{name}={count}" for name, count in sorted(counts.items())))
    output_fn("  [Enter/N] 보류  [R] READ_ONLY만  [I] 후보 ID 선택  [A] 모두")
    choice = input_fn("선택: ").strip().upper()
    if choice in {"", "N"}:
        output_fn("승인을 보류했습니다. 제안서는 그대로 남습니다.")
        return []
    offered = {item["candidate_id"]: item for item in candidates}
    if choice == "R":
        selected = [key for key, item in offered.items()
                    if item["safety"]["classification"] == "READ_ONLY"]
    elif choice == "I":
        raw = input_fn("승인할 RTC ID를 쉼표 또는 공백으로 구분: ")
        selected = [value for value in raw.replace(",", " ").split() if value]
    elif choice == "A":
        confirmation = input_fn("상태 변경·삭제 후보도 포함됩니다. 전체 승인은 ALL 입력: ").strip()
        if confirmation != "ALL":
            output_fn("전체 승인을 취소했습니다.")
            return []
        selected = list(offered)
    else:
        output_fn("알 수 없는 선택입니다. 승인을 보류합니다.")
        return []
    approve_candidates(proposal, selected, registry_path)
    generation = _generate_approved_specs(proposal, selected, adapter_dir)
    output_fn(f"다음 실행용으로 {len(selected)}개를 승인했습니다.")
    output_fn("자동 어댑터 사양: "
              f"GENERATED={generation['generated']}, DEFERRED={generation['deferred']}, "
              f"REJECTED={generation['rejected']}")
    output_fn("실행 안전성 검증을 통과한 사양만 다음 실행에서 READY가 됩니다.")
    return selected


def main(argv: list[str] | None = None) -> int:
    # Windows terminals may still default to CP949.  Reports remain UTF-8, and
    # console-only summaries replace an unsupported glyph instead of failing
    # after a completed security run.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")
    args = _parse_args(argv)

    config_kwargs = {}
    if args.report_dir is not None:
        config_kwargs["report_dir"] = args.report_dir
    if args.generated_adapters_dir is not None:
        config_kwargs["generated_adapters_dir"] = args.generated_adapters_dir
    config = RedTeamConfig(**config_kwargs)

    if args.approve_candidate:
        if args.proposal is None:
            print("[STOP] --proposal is required with --approve-candidate", file=sys.stderr)
            return 2
        try:
            proposal = json.loads(args.proposal.read_text(encoding="utf-8"))
            approve_candidates(proposal, args.approve_candidate, config.approval_registry_path)
            generation = _generate_approved_specs(
                proposal, args.approve_candidate, config.generated_adapters_dir)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"[STOP] approval update failed: {type(exc).__name__}", file=sys.stderr)
            return 2
        print(f"Approved for the next run only: {', '.join(args.approve_candidate)}")
        print("Adapter generation: "
              f"GENERATED={generation['generated']}, DEFERRED={generation['deferred']}, "
              f"REJECTED={generation['rejected']}")
        print("Only specs that pass next-run runtime validation become READY.")
        return 0

    try:
        plan = build_plan(config) if args.mode == "discovery" or args.analyze_only else None
        if plan is not None:
            print(f"code analysis: {plan.report['files_analyzed']} files, {len(plan.report['routes'])} route candidates, {len(plan.scenarios)} planned checks")
            generation = plan.report.get("adapter_generation", {})
            if generation.get("attempted"):
                print("adapter generation: "
                      f"attempted={generation['attempted']} generated={generation['generated']} "
                      f"ready={generation['ready']} runtime_deferred={generation['runtime_deferred']}")
                deferred_reasons: dict[str, int] = {}
                for candidate in plan.report.get("candidates", []):
                    details = candidate.get("adapter_generation") or {}
                    if details.get("runtime_status") == "DEFERRED":
                        reason = details.get("runtime_reason", "unspecified")
                        deferred_reasons[reason] = deferred_reasons.get(reason, 0) + 1
                for reason, count in sorted(deferred_reasons.items()):
                    print(f"  deferred {count}: {reason}")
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
    if analysis is not None and analysis.get("approval_proposal", {}).get("pending_count"):
        proposal = analysis["approval_proposal"]
        print(f"Pending approval candidates: {proposal['pending_count']}")
        print(f"Approval proposal: {proposal['markdown_path']}")
        print("Approve selected candidate IDs only after review; approval applies from the next run.")
        if not args.no_approval_prompt and sys.stdin.isatty() and sys.stdout.isatty():
            try:
                _prompt_for_approvals(pathlib.Path(proposal["json_path"]),
                                      config.approval_registry_path,
                                      config.generated_adapters_dir)
            except (EOFError, KeyboardInterrupt):
                print("\nApproval prompt cancelled; proposal remains available.")
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                print(f"[STOP] approval update failed: {type(exc).__name__}", file=sys.stderr)
    if not results and not args.analyze_only:
        print("No checks executed; see analysis diagnostics and policy decisions.")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
