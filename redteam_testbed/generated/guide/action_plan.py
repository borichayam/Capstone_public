"""SecurityIssue -> ActionPlan(ActionStep[]) 변환 — guide.md 3번/5번 섹션.

LLM을 사용하지 않는다. `SecurityIssue.severity`/`confidence`는 그대로 표현만
하고 재계산하지 않는다(guide.md 9번/12번 섹션). `RiskItemResult`는 다시
분석하지 않는다 — 입력 기준은 오직 `SecurityIssue`다(guide.md 4번 섹션).

이 모듈의 `build_action_plan`은 backend_api.dependencies.call_build_action_plan이
가정한 시그니처를 그대로 구현한다:

    build_action_plan(
        issue: SecurityIssue, *,
        device_vendor: str | None, device_model: str | None,
        device_type: str, related_issues: list[SecurityIssue],
    ) -> list[ActionStep]

`related_issues`는 backend_api가 같은 기기(device_id)의 OPEN SecurityIssue 중
현재 issue를 제외한 목록을 전달한다(generated/api/routers/guide.py 참고). 이걸로
1/4/5번(HTTPS 근본 원인 공유) 그룹을 판단해 Action Plan을 하나로 묶어 안내한다
(guide.md 8번 섹션) — SecurityIssue 자체는 병합하지 않는다.
"""

from __future__ import annotations

from generated.shared.models import ActionPriority, ActionStep, Confidence, IssueStatus, RiskLevel

from .action_rules import ISSUE_RULES, ROOT_CAUSE_GROUPS, IssueRule, StepTemplate, generic_step_templates
from .device_type_guide import note_for as device_type_note_for

# ---------------------------------------------------------------------------
# Severity / Confidence 표현 (guide.md 9번 섹션 — 재계산 금지, 그대로 표시만)
# ---------------------------------------------------------------------------

_URGENCY_TEXT: dict[RiskLevel, str] = {
    RiskLevel.CRITICAL: "[즉시 조치 권장]",
    RiskLevel.HIGH: "[즉시 조치 권장]",
    RiskLevel.MEDIUM: "[조치 권장]",
    RiskLevel.LOW: "[확인 및 유지 관리]",
}

_CONFIDENCE_TEXT: dict[Confidence, str] = {
    Confidence.CONFIRMED: "이 문제는 스캔에서 확인된 문제입니다.",
    Confidence.LIKELY: "이 문제는 근거상 가능성이 높은 것으로 추정된 문제입니다.",
    # UNKNOWN을 안전한 상태로 표현하지 않는다(guide.md 9번 섹션).
    Confidence.UNKNOWN: "이 문제는 추가 확인이 필요한 상태입니다 — 안전하다고 단정할 수 없습니다.",
}


def _priority_for(severity: RiskLevel) -> ActionPriority:
    """SecurityIssue.severity를 그대로 읽어 우선순위 표현만 파생한다(재계산 아님)."""
    if severity in (RiskLevel.CRITICAL, RiskLevel.HIGH):
        return ActionPriority.REQUIRED
    return ActionPriority.RECOMMENDED


def _rescan_step_template(expected_effect: str) -> StepTemplate:
    return StepTemplate(
        title="SafeHome에서 다시 검사하기",
        description=(
            "조치를 마쳤다면 SafeHome에서 이 기기를 다시 검사해주세요. "
            f"{expected_effect} 다만 이 화면에서 '완료 표시'를 하는 것만으로 문제가 해결된 "
            "것으로 확정되지는 않습니다 — 재검사에서 이 문제가 다시 발견되지 않아야 실제로 "
            "해결된 것으로 검증됩니다."
        ),
        estimated_minutes=5,
        difficulty="쉬움",
    )


# ---------------------------------------------------------------------------
# 1/4/5번 근본 원인 그룹 처리 (guide.md 8번 섹션)
# ---------------------------------------------------------------------------


def _open_related(related_issues: list) -> list:
    # backend_api가 이미 OPEN만 필터링해서 넘기지만(guide.py 참고), guide는
    # 자신의 입력을 스스로도 방어적으로 검증한다 — status 필드가 있으면 확인한다.
    return [r for r in related_issues if getattr(r, "status", IssueStatus.OPEN) == IssueStatus.OPEN]


def _group_members_present(item_number: int, related_issues: list) -> list[int]:
    rule = ISSUE_RULES.get(item_number)
    if rule is None or rule.root_cause_group is None:
        return []
    group_items = ROOT_CAUSE_GROUPS[rule.root_cause_group]
    present = {item_number}
    for r in _open_related(related_issues):
        if r.item_number in group_items:
            present.add(r.item_number)
    return sorted(present)


def _pointer_step_template(primary_item: int, primary_titles: list[str]) -> StepTemplate:
    related_text = f" ('{primary_titles[0]}')" if primary_titles else ""
    return StepTemplate(
        title="관련된 다른 보안 문제와 함께 해결하기",
        description=(
            "이 문제는 '암호화되지 않은 통신(HTTPS 미사용)'이라는 같은 원인에서 비롯된 것으로 "
            f"보입니다. 같은 기기의 관련 보안 문제{related_text}의 액션 플랜에서 안내하는 조치를 "
            "수행하면 이 문제도 함께 해결될 가능성이 높습니다. 먼저 그 이슈의 액션 플랜을 "
            "확인해 조치를 진행해주세요."
        ),
        estimated_minutes=5,
        difficulty="쉬움",
    )


def _grouped_note_step_template(other_titles: list[str]) -> StepTemplate | None:
    if not other_titles:
        return None
    joined = ", ".join(f"'{t}'" for t in other_titles)
    return StepTemplate(
        title="참고 — 이 조치로 함께 개선될 수 있는 문제",
        description=(
            f"위 조치를 완료하면 같은 원인(암호화되지 않은 통신)에서 발생한 {joined} 문제도 "
            "함께 개선될 것으로 예상됩니다. 다만 실제 해결 여부는 각 문제별로 재검사를 통해 "
            "개별적으로 확인됩니다."
        ),
        estimated_minutes=None,
        difficulty=None,
    )


# ---------------------------------------------------------------------------
# 메인 진입점
# ---------------------------------------------------------------------------


def build_action_plan(
    issue,
    *,
    device_vendor: str | None = None,
    device_model: str | None = None,
    device_type: str = "unknown",
    related_issues: list | None = None,
) -> list[ActionStep]:
    """SecurityIssue 하나를 ActionStep 목록(Action Plan)으로 변환한다.

    LLM을 쓰지 않고, RiskItemResult를 다시 분석하지 않으며, severity/confidence를
    재계산하지 않는다(guide.md 4번/9번/12번 섹션). 정확히 일치하는 규칙이 없으면
    Generic Guide로 표시한다(guide.md 6번 섹션).
    """
    related_issues = related_issues or []
    rule: IssueRule | None = ISSUE_RULES.get(issue.item_number)
    priority = _priority_for(issue.severity)

    group_members = _group_members_present(issue.item_number, related_issues) if rule else []
    grouped = len(group_members) > 1
    is_primary = grouped and issue.item_number == min(group_members)

    step_templates: list[StepTemplate] = []

    if rule is None:
        # 정확히 일치하는 Guide Rule이 없다 -> Generic Guide(guide.md 6번 섹션, 원본 GUIDE-03).
        step_templates.extend(generic_step_templates(issue.title, issue.evidence))
        expected_effect = (
            "이 문제와 관련된 설정을 안전하게 조정하면 관련 위험이 줄어들 것으로 예상됩니다."
        )
    elif grouped and not is_primary:
        primary_item = min(group_members)
        primary_titles = [r.title for r in _open_related(related_issues) if r.item_number == primary_item]
        step_templates.append(_pointer_step_template(primary_item, primary_titles))
        expected_effect = ISSUE_RULES[primary_item].expected_effect
    else:
        step_templates.extend(rule.steps)
        if grouped:
            other_titles = [
                r.title
                for r in _open_related(related_issues)
                if r.item_number in group_members and r.item_number != issue.item_number
            ]
            note = _grouped_note_step_template(other_titles)
            if note is not None:
                step_templates.append(note)
        expected_effect = rule.expected_effect

    device_note = device_type_note_for(device_type, device_vendor)
    if device_note:
        step_templates.append(
            StepTemplate(
                title="참고 — 이런 기기는 보통 이렇게 관리해요",
                description=device_note,
                estimated_minutes=None,
                difficulty=None,
            )
        )

    step_templates.append(_rescan_step_template(expected_effect))

    urgency = _URGENCY_TEXT.get(issue.severity, "")
    confidence_text = _CONFIDENCE_TEXT.get(issue.confidence, "")
    intro = " ".join(p for p in (urgency, confidence_text) if p)

    steps: list[ActionStep] = []
    for order, tmpl in enumerate(step_templates, start=1):
        description = tmpl.description
        if order == 1 and intro:
            description = f"{intro} {description}"
        if tmpl.warning:
            description = f"{description} 주의: {tmpl.warning}"
        steps.append(
            ActionStep(
                issue_id=issue.id,
                step_order=order,
                title=tmpl.title,
                description=description,
                estimated_minutes=tmpl.estimated_minutes,
                difficulty=tmpl.difficulty,
                priority=priority,
            )
        )

    return steps
