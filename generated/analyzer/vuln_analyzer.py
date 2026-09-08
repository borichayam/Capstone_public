"""전체 분석 진입점 (analysis.md 3/4/11번 섹션).

backend_api가 가정한 시그니처(generated/api/dependencies.py 참고)를 그대로
구현한다:

    analyze_device(
        device_info: DeviceInfo, *, device_id: int,
        active_probing_consent: bool, previous_open_issues: list[SecurityIssue],
    ) -> AnalysisResult

    resolve_previous_issues(
        previous_open_issues: list[SecurityIssue],
        new_security_issues: list[SecurityIssue],
    ) -> list[str]

파이프라인(analysis.md 4번 섹션과 동일 순서):

    DeviceInfo -> CVE 매칭 -> 8개 Risk Category 판정(risk_scoring)
    -> RiskItemResult x 8 -> risk_score/risk_level(scoring_rules)
    -> SecurityIssue[]
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

from generated.shared.models import (
    AnalysisResult,
    Confidence,
    DeviceInfo,
    IssueStatus,
    RiskItemResult,
    SecurityIssue,
)

from . import risk_scoring
from .cve_matcher import match_cves
from .scoring_rules import (
    RISK_CALCULATION_VERSION,
    SCORING_RULE_VERSION,
    compute_risk_level,
    compute_weighted_score,
    severity_for_raw_value,
)

_ISSUE_PREFIX_BY_ITEM: dict[int, str] = {
    1: "PROTO",
    2: "PORT",
    3: "AUTH",
    4: "TLSVER",
    5: "CERT",
    6: "CVE",
    7: "UPDATE",
    8: "EOL",
}


def _generate_issue_id(item_number: int) -> str:
    prefix = _ISSUE_PREFIX_BY_ITEM.get(item_number, "ISSUE")
    return f"{prefix}-{secrets.token_hex(4).upper()}"


async def analyze_device(
    device_info: DeviceInfo,
    *,
    device_id: int,
    active_probing_consent: bool,
    previous_open_issues: list[SecurityIssue],
) -> AnalysisResult:
    """DeviceInfo 하나를 분석해 AnalysisResult를 만든다.

    `previous_open_issues`는 시그니처 호환을 위해 받지만 이 함수 내부에서는
    사용하지 않는다 — 동일성 판정(재탐지 여부)과 IssueResolution 후보 계산은
    `resolve_previous_issues()`가 별도로 담당한다(analysis.md 11번: "Re-scan
    시에는 이전 SecurityIssue와 새 분석 결과를 비교한다"는 로직을 이 함수와
    분리해 두면, analyze_device 자체는 항상 "지금 관측값만으로" 순수하게
    판단하고, 과거 이력과 섞이지 않는다는 걸 코드 구조로도 보장할 수 있다 —
    CLAUDE.md 10번 원칙 "과거 검사 결과와 현재 상태를 구분한다"와 일치).
    """
    cves, nvd_reachable = await match_cves(device_info)

    findings = [
        risk_scoring.assess_secure_protocol(device_info),
        risk_scoring.assess_unnecessary_ports(device_info),
        risk_scoring.assess_weak_credentials(device_info, active_probing_consent),
        risk_scoring.assess_tls_version(device_info),
        risk_scoring.assess_certificate_trust(device_info),
        risk_scoring.assess_cve(cves, nvd_reachable),
        risk_scoring.assess_software_update(device_info),
        risk_scoring.assess_eol(device_info),
    ]

    if {f.item_number for f in findings} != set(range(1, 9)):
        # 완료 조건: "8개 RiskItemResult가 생성된다"를 코드 레벨에서도 강제한다.
        raise AssertionError("assess_* functions must produce exactly item_number 1..8")

    raw_values: dict[int, float] = {f.item_number: f.raw_value for f in findings}
    confidences: dict[int, Confidence] = {f.item_number: f.confidence for f in findings}

    risk_items = [
        RiskItemResult(
            item_number=f.item_number,
            raw_value=f.raw_value,
            confidence=f.confidence,
            scoring_rule_version=SCORING_RULE_VERSION,
        )
        for f in findings
    ]

    risk_score = compute_weighted_score(raw_values)
    risk_level = compute_risk_level(risk_score, raw_values, confidences)

    now = datetime.now(timezone.utc)
    security_issues: list[SecurityIssue] = []
    for finding in findings:
        for candidate in finding.issues:
            severity = severity_for_raw_value(
                finding.raw_value, item_number=finding.item_number, confidence=finding.confidence
            )
            security_issues.append(
                SecurityIssue(
                    id=_generate_issue_id(finding.item_number),
                    device_id=device_id,
                    item_number=finding.item_number,
                    title=candidate.title,
                    severity=severity,
                    confidence=finding.confidence,
                    description=candidate.description,
                    possible_impacts=candidate.possible_impacts,
                    evidence=candidate.evidence,
                    detection_method=candidate.detection_method,
                    affected_port=candidate.affected_port,
                    affected_service=candidate.affected_service,
                    detected_at=now,
                    status=IssueStatus.OPEN,
                )
            )

    _ = previous_open_issues  # 문서화된 대로 core 판단에는 사용하지 않음(위 docstring 참고)

    return AnalysisResult(
        device=device_info,
        cves=cves,
        risk_items=risk_items,
        security_issues=security_issues,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_calculation_version=RISK_CALCULATION_VERSION,
    )


def _identity_key(issue: SecurityIssue) -> tuple[int, int, int | None, str | None]:
    """analysis.md 11번: (device_id, item_number, affected_port, affected_service) 완전 일치."""
    return (issue.device_id, issue.item_number, issue.affected_port, issue.affected_service)


def resolve_previous_issues(
    previous_open_issues: list[SecurityIssue],
    new_security_issues: list[SecurityIssue],
) -> list[str]:
    """재탐지되지 않은 이전 open issue의 id 목록을 반환한다.

    이 함수는 DB에 직접 쓰지 않는다(analysis.md 11번: "백엔드가 실제
    data.record_issue_resolution 호출을 담당") — 순수 함수로 "이전 이슈 중
    이번에 다시 나타나지 않은 것"만 골라 id 목록으로 돌려준다. 호출자가 이
    id들에 대해 IssueResolution.resolved=true를 기록한다.

    StepProgress는 이 판단에 어떤 형태로도 관여하지 않는다 — 인자 자체에
    StepProgress가 없다는 것 자체가 그 분리를 코드로 보장한다.
    """
    new_keys = {_identity_key(issue) for issue in new_security_issues}
    return [issue.id for issue in previous_open_issues if _identity_key(issue) not in new_keys]
