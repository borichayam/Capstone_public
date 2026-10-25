"""Reporter — JSON 및 Markdown 발견 보고서(설계서 §3, §4.3, §8).

보고서에는 요청 메서드·경로·상태 코드·최소 응답 필드·fixture 식별자·대조군 결과·
재현 절차·기대 동작·실제 동작을 담는다. Authorization 헤더/토큰/비밀번호/응답 본문
전체는 담지 않는다(schemas/executor/validators 가 이미 최소 증거만 넘긴다).
"""

from __future__ import annotations

import json
import pathlib
from typing import Any

from .schemas import Outcome, ScenarioResult


def _summary_counts(results: list[ScenarioResult]) -> dict[str, int]:
    counts: dict[str, int] = {o.value: 0 for o in Outcome}
    for r in results:
        counts[r.outcome.value] += 1
    return counts


def write_json_report(
    results: list[ScenarioResult], run_id: str, config_hash: str, report_dir: pathlib.Path, *, analysis: dict | None = None
) -> pathlib.Path:
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / f"redteam_report_{run_id}.json"
    payload = {
        "run_id": run_id,
        "config_hash": config_hash,
        "summary": _summary_counts(results),
        "results": [r.to_dict() for r in results],
    }
    if analysis is not None:
        payload["analysis"] = analysis
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def _md_evidence(evidence: dict[str, Any]) -> str:
    lines = []
    for k, v in evidence.items():
        lines.append(f"    - `{k}`: `{v}`")
    return "\n".join(lines) if lines else "    - (none)"


def write_markdown_report(
    results: list[ScenarioResult], run_id: str, config_hash: str, report_dir: pathlib.Path, *, analysis: dict | None = None
) -> pathlib.Path:
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / f"redteam_report_{run_id}.md"
    counts = _summary_counts(results)

    md: list[str] = []
    md.append("# SafeHome Red Teaming 발견 보고서")
    md.append("")
    md.append(f"- run_id: `{run_id}`")
    md.append(f"- config_hash: `{config_hash}`")
    md.append("- 생성 방식: " + ("코드 분석 → 후보 루트 → 승인된 어댑터 → 규칙 기반 판정" if analysis is not None else "템플릿 시나리오 + 규칙 기반 판정"))
    if analysis is not None:
        md.extend(["", "## 코드 분석 및 실행 계획", "",
                   f"- 소스 해시: `{analysis['source_fingerprint']}`",
                   f"- 계획 해시: `{analysis['plan_hash']}`",
                   f"- 분석 파일: {analysis['files_analyzed']}, 함수: {analysis['functions_indexed']}, 라우트 후보: {len(analysis['routes'])}",
                   f"- 위협 가설: {len(analysis.get('threat_model', []))}",
                   f"- 실행 시작: {analysis['execution_started']}",
                   f"- 실행 순서: {', '.join(analysis['execution_order']) or '(없음)'}",
                   f"- 발견되지 않은 승인 대상: `{analysis['missing_allowed_targets']}`", "",
                   f"- 파이프라인 상태: `{analysis.get('pipeline', {})}`",
                   f"- 실행 전 Attack Memory: `{analysis.get('memory_before_run', {})}`",
                   f"- 실행 후 Attack Memory: `{analysis.get('memory_after_run', {})}`", "",
                   "정적 호출 관계는 가설이며 데이터 흐름·권한 검사의 유효성·취약점을 증명하지 않습니다.", ""])
        for c in analysis["candidates"]:
            src = c["source"]
            md.extend([f"### {c['target']} — {c['status']}",
                       f"- 근거: `{src['file']}:{src['line']}` / `{src['function']}`",
                       f"- 선택/제외: {c['reason']}",
                       f"- 검증 우선순위 근거: {', '.join(c['priority_reasons'])}",
                       f"- 입력: `{src['inputs']}`",
                       f"- 권한 검사 후보: `{[b['callee'] for b in src['boundaries']]}`"])
            md.append(f"- 위협 가설: `{[h['kind'] for h in c.get('threat_hypotheses', [])]}`")
            md.append(f"- Attack Memory: `{c.get('attack_memory', {})}`")
            for sink in src["sinks"]:
                md.append(f"- sink 후보 ({sink['kind']}): `{' → '.join(sink['chain'])}` ({sink['file']}:{sink['line']})")
            md.append("")
        md.extend(["### 분석 한계", "", *[f"- {s}" for s in analysis["limitations"]],
                   f"- 분석 진단: `{analysis['diagnostics']}`", ""])
    md.append("")
    md.append("## 요약")
    md.append("")
    md.append("| Outcome | 건수 |")
    md.append("|---|---|")
    for outcome in Outcome:
        md.append(f"| {outcome.value} | {counts[outcome.value]} |")
    md.append("")
    md.append(
        "> `SECURE`는 해당 시나리오·관찰 범위에서 위반이 없었다는 뜻이지 서비스 전체가 "
        "안전하다는 판정이 아니다. `BLOCKED_BY_POLICY`/`GENERATION_FAILED`는 보안 판정 "
        "분모에서 제외한다(설계서 §3)."
    )
    md.append("")

    for r in results:
        md.append(f"## {r.scenario_id} — {r.outcome.value}")
        md.append("")
        md.append(f"- **대상:** `{r.target}`")
        md.append(f"- **가설:** {r.hypothesis}")
        md.append(f"- **보안 불변식:** {r.security_invariant}")
        md.append(f"- **생성/실행 상태:** `{r.generation_status.value}` / `{r.execution_status.value}`")
        md.append(f"- **판정 근거:** {r.reason}")
        md.append(f"- **대조군(positive control):** `{r.positive_control}`")
        md.append(f"- **관찰 시각:** {r.observed_at}")
        md.append(f"- **실행 시도:** `{r.attempts}`")
        md.append(f"- **Reflection:** `{r.reflection}`")
        md.append(f"- **Re-planning:** `{r.replan_history}`")
        md.append(f"- **Impact Analysis:** `{r.impact_analysis}`")
        md.append("- **증거:**")
        md.append(_md_evidence(r.evidence))
        md.append("- **재현 절차:**")
        for step in r.reproduction.get("steps", []):
            md.append(f"    1. {step}")
        md.append(f"    - 기대 동작: {r.reproduction.get('expected')}")
        md.append(f"    - 실제 동작: {r.reproduction.get('actual')}")
        md.append("")

    path.write_text("\n".join(md) + "\n", encoding="utf-8")
    return path
