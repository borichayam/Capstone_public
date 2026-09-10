"""Guide / Action Plan tests — acceptance_criteria.md §6, tester.md §10.

Unit tests directly against `generated/guide/` (pure, synchronous, no DB/HTTP
needed) plus static-analysis checks that guide never imports an LLM client or
the analysis scoring modules (LLM 미사용 / Risk 재계산 없음 원칙).
"""

from __future__ import annotations

import datetime as dt
import pathlib

import pytest

from generated.guide.action_plan import build_action_plan
from generated.guide.action_rules import ISSUE_RULES, ROOT_CAUSE_GROUPS, HTTPS_ROOT_CAUSE_GROUP
from generated.shared.models import ActionPriority, Confidence, IssueStatus, RiskLevel, SecurityIssue

GUIDE_DIR = pathlib.Path(__file__).resolve().parents[1] / "guide"


def _issue(
    item_number: int,
    *,
    issue_id: str = "ISSUE-1",
    severity: RiskLevel = RiskLevel.HIGH,
    confidence: Confidence = Confidence.CONFIRMED,
    title: str = "Example issue",
    status: IssueStatus = IssueStatus.OPEN,
) -> SecurityIssue:
    return SecurityIssue(
        id=issue_id,
        device_id=1,
        item_number=item_number,
        title=title,
        severity=severity,
        confidence=confidence,
        description="why this matters",
        possible_impacts=["impact 1"],
        evidence="evidence text",
        detection_method="scan",
        affected_port=23 if item_number == 2 else None,
        affected_service="telnet" if item_number == 2 else None,
        detected_at=dt.datetime.now(dt.timezone.utc),
        status=status,
    )


# ---------------------------------------------------------------------------
# No LLM, no risk recalculation (static source checks)
# ---------------------------------------------------------------------------


def test_guide_module_never_imports_llm_client():
    for path in GUIDE_DIR.glob("*.py"):
        text = path.read_text(encoding="utf-8").lower()
        assert "openai" not in text, f"{path} references an LLM client — guide must be rule-based only"
        assert "anthropic" not in text


def test_guide_module_never_imports_scoring_engine():
    """Static check for actual *imports* of the analysis scoring engine
    (not mere prose mentions in docstrings/comments, which action_rules.py
    legitimately has when explaining why item_number 1..8 is a fixed
    catalog)."""
    for path in GUIDE_DIR.glob("*.py"):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if stripped.startswith(("import ", "from ")) and (
                "scoring_rules" in stripped or "risk_scoring" in stripped or "generated.analyzer" in stripped
            ):
                pytest.fail(f"{path}:{lineno} imports the analysis scoring engine: {stripped!r}")
        text = path.read_text(encoding="utf-8")
        assert "compute_weighted_score" not in text
        assert "compute_risk_level" not in text


# ---------------------------------------------------------------------------
# Basic single-issue plan generation
# ---------------------------------------------------------------------------


def test_known_item_number_produces_rule_based_steps_ending_in_rescan():
    issue = _issue(3, severity=RiskLevel.HIGH)  # weak credentials
    steps = build_action_plan(issue, device_type="unknown")
    assert len(steps) >= 2
    assert steps[-1].title == "SafeHome에서 다시 검사하기"
    # step_order is 1-based and contiguous.
    assert [s.step_order for s in steps] == list(range(1, len(steps) + 1))
    assert all(s.issue_id == issue.id for s in steps)


def test_priority_derived_from_severity_high_or_critical_is_required():
    high = build_action_plan(_issue(3, severity=RiskLevel.HIGH), device_type="unknown")
    critical = build_action_plan(_issue(3, severity=RiskLevel.CRITICAL), device_type="unknown")
    medium = build_action_plan(_issue(3, severity=RiskLevel.MEDIUM), device_type="unknown")
    low = build_action_plan(_issue(3, severity=RiskLevel.LOW), device_type="unknown")

    assert all(s.priority == ActionPriority.REQUIRED for s in high)
    assert all(s.priority == ActionPriority.REQUIRED for s in critical)
    assert all(s.priority == ActionPriority.RECOMMENDED for s in medium)
    assert all(s.priority == ActionPriority.RECOMMENDED for s in low)


def test_guide_does_not_alter_severity_or_confidence_of_the_issue():
    issue = _issue(6, severity=RiskLevel.CRITICAL, confidence=Confidence.LIKELY)
    build_action_plan(issue, device_type="unknown")
    # Guide must only read issue.severity/confidence, never write back to it.
    assert issue.severity == RiskLevel.CRITICAL
    assert issue.confidence == Confidence.LIKELY


def test_dangerous_step_carries_explicit_warning_and_backup_note():
    """Item 8 (EOL) rule includes a Factory-Reset-style step with an explicit
    warning appended to the description; it must never be framed as
    auto-executed (guide.md §? / CLAUDE.md §9)."""
    issue = _issue(8, severity=RiskLevel.HIGH)
    steps = build_action_plan(issue, device_type="unknown")
    warned = [s for s in steps if "되돌릴 수 없습니다" in s.description]
    assert warned, "expected the EOL/Factory-Reset step to carry an explicit warning"
    assert "백업" in warned[0].description


# ---------------------------------------------------------------------------
# Generic Guide fallback (原 GUIDE-03) — no rule for the item_number
# ---------------------------------------------------------------------------


def test_no_matching_rule_falls_back_to_generic_guide():
    issue = _issue(99, title="Unmapped finding")  # outside the fixed 1..8 catalog
    steps = build_action_plan(issue, device_type="unknown")
    assert steps[0].title.startswith("[일반 안내]")
    assert "Unmapped finding" in steps[0].description
    assert steps[-1].title == "SafeHome에서 다시 검사하기"


def test_all_eight_fixed_categories_have_an_exact_rule_not_generic():
    for item_number in range(1, 9):
        assert item_number in ISSUE_RULES


# ---------------------------------------------------------------------------
# HTTPS root-cause grouping (items 1/4/5 share one narrative, not repeated 3x)
# ---------------------------------------------------------------------------


def test_https_group_members_are_exactly_1_4_5():
    assert ROOT_CAUSE_GROUPS[HTTPS_ROOT_CAUSE_GROUP] == (1, 4, 5)


def test_grouped_issues_primary_gets_full_steps_and_note_others_get_pointer_only():
    issue1 = _issue(1, issue_id="PROTO-1", title="HTTP only")
    issue4 = _issue(4, issue_id="TLSVER-1", title="Weak TLS version")
    issue5 = _issue(5, issue_id="CERT-1", title="Self-signed cert")

    primary_steps = build_action_plan(issue1, related_issues=[issue4, issue5], device_type="unknown")
    non_primary_steps = build_action_plan(issue4, related_issues=[issue1, issue5], device_type="unknown")

    # Primary (lowest item_number in the group = 1): full rule steps + a
    # "grouped note" mentioning the other two + rescan.
    assert len(primary_steps) == len(ISSUE_RULES[1].steps) + 1 + 1  # steps + note + rescan
    assert any("함께 개선" in s.description for s in primary_steps)

    # Non-primary (item 4): does not repeat the full rule steps 3 times —
    # just a pointer back to the primary issue's plan + rescan.
    assert len(non_primary_steps) == 2
    assert "관련된 다른 보안 문제와 함께 해결하기" == non_primary_steps[0].title
    assert "PROTO" not in non_primary_steps[0].description  # points by title, not raw id
    assert "HTTP only" in non_primary_steps[0].description


def test_grouped_issue_ignores_related_issues_that_are_already_resolved():
    issue1 = _issue(1, issue_id="PROTO-1", title="HTTP only")
    resolved_issue4 = _issue(4, issue_id="TLSVER-1", title="Weak TLS version", status=IssueStatus.RESOLVED)

    steps = build_action_plan(issue1, related_issues=[resolved_issue4], device_type="unknown")
    # Only issue1 remains open -> not actually "grouped" (group size 1) ->
    # falls back to the plain single-issue rule path (no pointer/grouped note).
    assert not any("함께 개선" in s.description for s in steps)


def test_ungrouped_issue_item2_is_not_affected_by_https_grouping():
    issue2 = _issue(2, issue_id="PORT-1", title="Unnecessary Telnet port")
    steps = build_action_plan(issue2, related_issues=[_issue(1, issue_id="PROTO-1")], device_type="unknown")
    assert len(steps) == len(ISSUE_RULES[2].steps) + 1  # rule steps + rescan (no grouping applies)


# ---------------------------------------------------------------------------
# Device-type notes: only for known DeviceType, no fabricated vendor paths
# ---------------------------------------------------------------------------


def test_unverified_device_specific_menu_paths_are_never_fabricated():
    """guide.md §7: no invented per-vendor menu paths. We assert this at the
    data level — no step description anywhere in the fixed rule catalog
    contains a concrete nested menu path string (the tell-tale
    "설정 > ... >" pattern), only generic guidance."""
    for rule in ISSUE_RULES.values():
        for step in rule.steps:
            assert "설정 >" not in step.description
            assert "설정 -> " not in step.description


def test_known_device_type_gets_a_generic_manufacturer_note_not_a_fake_path():
    issue = _issue(3)
    steps = build_action_plan(issue, device_type="router", device_vendor="ExampleCorp")
    note_steps = [s for s in steps if "이런 기기는 보통" in s.title]
    assert note_steps, "expected a device-type note step for a known DeviceType"
    assert "ExampleCorp" in note_steps[0].description
    # The vendor name is only quoted, not used to invent a menu path.
    assert "설정 >" not in note_steps[0].description


def test_unknown_device_type_gets_no_device_specific_note():
    issue = _issue(3)
    steps = build_action_plan(issue, device_type="unknown", device_vendor=None)
    assert not any("이런 기기는 보통" in s.title for s in steps)
