"""Risk analysis tests — acceptance_criteria.md §5, tester.md §7.

These are unit tests directly against `generated/analyzer/` (pure functions
and one `asyncio` entry point), independent of the HTTP layer, so they run
fast and deterministically (no live NVD/network calls — CVE matching is only
exercised with services that have no known product mapping, which short
circuits before any network call per `cve_matcher.build_cpe_candidates`).

IMPORTANT — discrepancy note (reported, not silently resolved):
`.claude/agents/tester.md` §7 documents an example weight table ("가중치
v1.0": 1.37/1.37/1.37/1.16/0.98/1.37/1.16/0.82, cutoffs 3.84/5.76/7.68) that
does NOT match the weights actually approved and implemented. The approved
and implemented values are in `generated/plan.md` §8-3 ("해결됨 — draft-v1
승인", Orchestrator-approved) and `generated/analyzer/scoring_rules.py`
(`SCORING_RULE_VERSION = "draft-v1"`): weights 1.20/1.00/1.60/0.80/0.80/2.00/
1.20/1.00, cutoffs 2.40/4.80/7.20 (both sum to MAX=9.60). Per AGENTS.md §1
("요구사항과 실제 코드가 충돌하면 임의 판단하지 않고 보고한다"), this suite
tests against the actual approved/implemented `scoring_rules.py` values
(cross-checked against plan.md's own worked table) rather than the
tester.md §7 example table, and this note exists so the discrepancy is
visible instead of silently picking one. See the final test report for the
same note.
"""

from __future__ import annotations

import datetime as dt

import pytest

from generated.analyzer import risk_scoring
from generated.analyzer import scoring_rules
from generated.analyzer.vuln_analyzer import analyze_device, resolve_previous_issues
from generated.shared.models import (
    AuthProbeMethod,
    AuthProbeResult,
    Confidence,
    DeviceInfo,
    IssueStatus,
    PortInfo,
    RiskLevel,
    SecurityIssue,
    ServiceInfo,
    TlsInfo,
)

# NOTE: only the two `analyze_device()` pipeline tests below are actually
# `async def` (vuln_analyzer.analyze_device is a coroutine); everything else
# in this module is a plain sync unit test against pure functions, so no
# module-wide `pytestmark = pytest.mark.asyncio` is used here (that would
# mis-mark sync tests). The async tests are marked individually instead.


def _device(
    *,
    services: list[ServiceInfo] | None = None,
    ports: list[PortInfo] | None = None,
    tls: list[TlsInfo] | None = None,
    os_fingerprint: str | None = None,
    os_cpe: str | None = None,
    nse_findings: list[str] | None = None,
    auth_method: AuthProbeMethod = AuthProbeMethod.PASSIVE,
    auth_raw: str = "no services observed",
) -> DeviceInfo:
    return DeviceInfo(
        ip="192.168.50.10",
        mac=None,
        hostname=None,
        ports=ports or [],
        services=services or [],
        os_fingerprint=os_fingerprint,
        os_cpe=os_cpe,
        tls=tls or [],
        nse_findings=nse_findings or [],
        auth_probe=AuthProbeResult(method=auth_method, raw_result=auth_raw),
        scan_time=dt.datetime.now(dt.timezone.utc),
    )


# ---------------------------------------------------------------------------
# scoring_rules.py — weights / cutoffs / overrides (only what is actually
# implemented; not the stale tester.md example table, see module docstring)
# ---------------------------------------------------------------------------


def test_weights_sum_to_9_60():
    assert abs(sum(scoring_rules.WEIGHTS.values()) - 9.60) < 1e-9
    assert scoring_rules.RAW_VALUE_MAX == 9.60


def test_weights_cover_exactly_items_1_to_8():
    assert set(scoring_rules.WEIGHTS.keys()) == set(range(1, 9))


def test_compute_weighted_score_all_zero_is_low():
    raw = {n: 0.0 for n in range(1, 9)}
    score = scoring_rules.compute_weighted_score(raw)
    assert score == 0.0
    level = scoring_rules.compute_risk_level(score, raw, {n: Confidence.CONFIRMED for n in range(1, 9)})
    assert level == RiskLevel.LOW


def test_compute_weighted_score_all_one_is_critical_and_equals_max():
    raw = {n: 1.0 for n in range(1, 9)}
    score = scoring_rules.compute_weighted_score(raw)
    assert score == 9.60
    level = scoring_rules.compute_risk_level(score, raw, {n: Confidence.CONFIRMED for n in range(1, 9)})
    assert level == RiskLevel.CRITICAL


def test_compute_weighted_score_missing_item_raises():
    raw = {n: 0.0 for n in range(1, 8)}  # only 7 of 8
    with pytest.raises(ValueError):
        scoring_rules.compute_weighted_score(raw)


def test_risk_level_cutoffs_boundaries():
    raw = {n: 0.0 for n in range(1, 9)}
    conf = {n: Confidence.CONFIRMED for n in range(1, 9)}
    # Just under each cutoff should stay in the lower band; at/just over,
    # the next band (compute_risk_level takes score+raw_values directly so
    # we can probe the boundaries without needing a full 8-item combination).
    assert scoring_rules.compute_risk_level(2.39, raw, conf) == RiskLevel.LOW
    assert scoring_rules.compute_risk_level(2.40, raw, conf) == RiskLevel.MEDIUM
    assert scoring_rules.compute_risk_level(4.79, raw, conf) == RiskLevel.MEDIUM
    assert scoring_rules.compute_risk_level(4.80, raw, conf) == RiskLevel.HIGH
    assert scoring_rules.compute_risk_level(7.19, raw, conf) == RiskLevel.HIGH
    assert scoring_rules.compute_risk_level(7.20, raw, conf) == RiskLevel.CRITICAL


def test_risk_level_override_cve_raw_1_forces_critical_floor():
    """A confirmed CVE (item 6 raw_value=1) must never be diluted to a lower
    band by the other 7 items being 0 — the structural-dilution guard.
    """
    raw = {n: 0.0 for n in range(1, 9)}
    raw[6] = 1.0
    conf = {n: Confidence.CONFIRMED for n in range(1, 9)}
    score = scoring_rules.compute_weighted_score(raw)
    assert score < 2.40  # would be LOW by pure weighted sum alone
    level = scoring_rules.compute_risk_level(score, raw, conf)
    assert level == RiskLevel.CRITICAL


def test_risk_level_override_confirmed_weak_creds_forces_high_floor():
    raw = {n: 0.0 for n in range(1, 9)}
    raw[3] = 1.0
    conf = {n: Confidence.CONFIRMED for n in range(1, 9)}
    score = scoring_rules.compute_weighted_score(raw)
    level = scoring_rules.compute_risk_level(score, raw, conf)
    assert level == RiskLevel.HIGH


def test_risk_level_override_does_not_apply_when_only_likely_confidence():
    """LIKELY must never be silently treated as CONFIRMED for override
    purposes (CLAUDE.md §10 absolute prohibition)."""
    raw = {n: 0.0 for n in range(1, 9)}
    raw[3] = 1.0
    conf = {n: Confidence.CONFIRMED for n in range(1, 9)}
    conf[3] = Confidence.LIKELY
    score = scoring_rules.compute_weighted_score(raw)
    level = scoring_rules.compute_risk_level(score, raw, conf)
    # No override applies -> falls back to plain cutoff (score is low here).
    assert level == RiskLevel.LOW


def test_override_never_mutates_the_raw_score_itself():
    raw = {n: 0.0 for n in range(1, 9)}
    raw[6] = 1.0
    conf = {n: Confidence.CONFIRMED for n in range(1, 9)}
    score = scoring_rules.compute_weighted_score(raw)
    # risk_score itself stays the plain weighted sum (2.00 for item 6 alone)
    # even though risk_level is overridden to CRITICAL.
    assert score == scoring_rules.WEIGHTS[6]


# ---------------------------------------------------------------------------
# risk_scoring.py — individual item assessors
# ---------------------------------------------------------------------------


def test_assess_secure_protocol_all_plaintext_is_confirmed_high():
    finding = risk_scoring.assess_secure_protocol(
        _device(services=[ServiceInfo(port=23, service_name="telnet", product=None, version=None, raw_banner=None)])
    )
    assert finding.raw_value == 1.0
    assert finding.confidence == Confidence.CONFIRMED
    assert len(finding.issues) == 1
    assert finding.issues[0].affected_port == 23


def test_assess_secure_protocol_mixed_is_partial():
    finding = risk_scoring.assess_secure_protocol(
        _device(
            services=[
                ServiceInfo(port=23, service_name="telnet", product=None, version=None, raw_banner=None),
                ServiceInfo(port=443, service_name="https", product=None, version=None, raw_banner=None),
            ]
        )
    )
    assert finding.raw_value == 0.5


def test_assess_secure_protocol_no_services_is_unknown_not_safe():
    finding = risk_scoring.assess_secure_protocol(_device())
    assert finding.raw_value == 0.0
    assert finding.confidence == Confidence.UNKNOWN  # not silently treated as "safe"


def test_assess_unnecessary_ports_high_risk_service_triggers_raw_1():
    finding = risk_scoring.assess_unnecessary_ports(
        _device(services=[ServiceInfo(port=23, service_name="telnet", product=None, version=None, raw_banner=None)])
    )
    assert finding.raw_value == 1.0
    assert finding.issues[0].affected_service == "telnet"


def test_assess_unnecessary_ports_none_flagged():
    finding = risk_scoring.assess_unnecessary_ports(
        _device(services=[ServiceInfo(port=443, service_name="https", product=None, version=None, raw_banner=None)])
    )
    assert finding.raw_value == 0.0
    assert finding.issues == []


def test_assess_weak_credentials_active_success_is_confirmed_critical_path():
    finding = risk_scoring.assess_weak_credentials(
        _device(auth_method=AuthProbeMethod.ACTIVE, auth_raw="login success with admin/admin"),
        active_probing_consent=True,
    )
    assert finding.raw_value == 1.0
    assert finding.confidence == Confidence.CONFIRMED


def test_assess_weak_credentials_active_without_consent_is_downgraded_to_unknown():
    """An `active` probe result arriving on a scan where the Home did not
    consent to active probing must not be trusted at face value."""
    finding = risk_scoring.assess_weak_credentials(
        _device(auth_method=AuthProbeMethod.ACTIVE, auth_raw="login success with admin/admin"),
        active_probing_consent=False,
    )
    assert finding.confidence == Confidence.UNKNOWN


def test_assess_weak_credentials_passive_exposed_service_is_likely_not_confirmed():
    finding = risk_scoring.assess_weak_credentials(
        _device(
            services=[ServiceInfo(port=21, service_name="ftp", product=None, version=None, raw_banner=None)],
            auth_method=AuthProbeMethod.PASSIVE,
            auth_raw="no login attempted",
        ),
        active_probing_consent=False,
    )
    assert finding.raw_value == 0.5
    assert finding.confidence == Confidence.LIKELY  # inference, never auto-upgraded to CONFIRMED


def test_assess_weak_credentials_passive_no_evidence_is_unknown_not_safe():
    finding = risk_scoring.assess_weak_credentials(_device(), active_probing_consent=False)
    assert finding.raw_value == 0.0
    assert finding.confidence == Confidence.UNKNOWN


def test_assess_tls_version_weak_flagged():
    finding = risk_scoring.assess_tls_version(
        _device(tls=[TlsInfo(port=443, tls_version="TLSv1.0", cipher_suites=[], cert_subject_cn=None, cert_issuer=None, cert_valid_from=None, cert_valid_to=None, hostname_match=None)])
    )
    assert finding.raw_value == 1.0
    assert finding.confidence == Confidence.CONFIRMED


def test_assess_tls_version_no_tls_observed_is_not_applicable():
    finding = risk_scoring.assess_tls_version(_device())
    assert finding.raw_value == 0.0


def test_assess_certificate_trust_self_signed_flagged():
    finding = risk_scoring.assess_certificate_trust(
        _device(
            tls=[
                TlsInfo(
                    port=443,
                    tls_version="TLSv1.2",
                    cipher_suites=[],
                    cert_subject_cn="mydevice.local",
                    cert_issuer="mydevice.local",
                    cert_valid_from=None,
                    cert_valid_to=None,
                    hostname_match=None,
                )
            ]
        )
    )
    assert finding.raw_value == 1.0
    assert "자체 서명" in finding.issues[0].description


def test_assess_cve_nvd_unreachable_is_unknown_not_same_as_no_cve():
    finding = risk_scoring.assess_cve([], nvd_reachable=False)
    assert finding.raw_value == 0.0
    assert finding.confidence == Confidence.UNKNOWN


def test_assess_cve_no_match_is_confirmed_safe_item():
    finding = risk_scoring.assess_cve([], nvd_reachable=True)
    assert finding.raw_value == 0.0
    assert finding.confidence == Confidence.CONFIRMED
    assert finding.issues == []


def test_assess_cve_high_score_forces_raw_1():
    from generated.shared.models import CVEInfo

    cve = CVEInfo(cve_id="CVE-2099-0001", description="fake", cvss_score=9.8, cvss_vector="CVSS:3.1/AV:N", published_date="2099-01-01")
    finding = risk_scoring.assess_cve([cve], nvd_reachable=True)
    assert finding.raw_value == 1.0
    assert len(finding.issues) == 1
    assert "CVE-2099-0001" in finding.issues[0].evidence


def test_assess_eol_unknown_os_fingerprint_is_unknown_not_safe():
    finding = risk_scoring.assess_eol(_device())
    assert finding.raw_value == 0.0
    assert finding.confidence == Confidence.UNKNOWN


def test_assess_eol_known_marker_flags_high_confidence_likely():
    finding = risk_scoring.assess_eol(_device(os_fingerprint="OpenWrt Attitude Adjustment 12.09"))
    assert finding.raw_value == 1.0
    assert finding.confidence == Confidence.LIKELY  # static reference table, never CONFIRMED


# ---------------------------------------------------------------------------
# vuln_analyzer.py — full pipeline + Re-scan identity
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_analyze_device_always_produces_exactly_8_risk_items():
    result = await analyze_device(
        _device(services=[ServiceInfo(port=23, service_name="telnet", product=None, version=None, raw_banner=None)]),
        device_id=1,
        active_probing_consent=False,
        previous_open_issues=[],
    )
    assert len(result.risk_items) == 8
    assert {ri.item_number for ri in result.risk_items} == set(range(1, 9))
    assert 0.0 <= result.risk_score <= 9.60
    assert result.risk_calculation_version == scoring_rules.RISK_CALCULATION_VERSION


@pytest.mark.asyncio
async def test_analyze_device_security_issue_confidence_matches_source_finding():
    result = await analyze_device(
        _device(services=[ServiceInfo(port=23, service_name="telnet", product=None, version=None, raw_banner=None)]),
        device_id=42,
        active_probing_consent=False,
        previous_open_issues=[],
    )
    telnet_issues = [i for i in result.security_issues if i.affected_service == "telnet" and i.item_number == 1]
    assert telnet_issues, "expected a plaintext-protocol SecurityIssue for telnet"
    assert telnet_issues[0].confidence == Confidence.CONFIRMED
    assert telnet_issues[0].device_id == 42


def _issue(item_number: int, port: int | None, service: str | None, *, device_id: int = 1, issue_id: str = "X-1") -> SecurityIssue:
    return SecurityIssue(
        id=issue_id,
        device_id=device_id,
        item_number=item_number,
        title="t",
        severity=RiskLevel.HIGH,
        confidence=Confidence.CONFIRMED,
        description="d",
        possible_impacts=[],
        evidence="e",
        detection_method=None,
        affected_port=port,
        affected_service=service,
        detected_at=dt.datetime.now(dt.timezone.utc),
        status=IssueStatus.OPEN,
    )


def test_resolve_previous_issues_redetected_stays_unresolved():
    previous = [_issue(2, 23, "telnet", issue_id="PREV-1")]
    new = [_issue(2, 23, "telnet", issue_id="NEW-1")]  # same identity key, different generated id
    resolved_ids = resolve_previous_issues(previous, new)
    assert resolved_ids == []


def test_resolve_previous_issues_not_redetected_is_resolved():
    previous = [_issue(2, 23, "telnet", issue_id="PREV-1")]
    new: list[SecurityIssue] = []  # telnet no longer found
    resolved_ids = resolve_previous_issues(previous, new)
    assert resolved_ids == ["PREV-1"]


def test_resolve_previous_issues_different_port_is_a_different_issue():
    previous = [_issue(2, 23, "telnet", issue_id="PREV-1")]
    new = [_issue(2, 21, "ftp", issue_id="NEW-1")]  # different affected_port/service
    resolved_ids = resolve_previous_issues(previous, new)
    assert resolved_ids == ["PREV-1"]  # the telnet-23 issue was not redetected


def test_resolve_previous_issues_ignores_step_progress_entirely():
    """StepProgress is not even a parameter of resolve_previous_issues — this
    is a structural guarantee that completion self-reports cannot influence
    IssueResolution (CLAUDE.md §10 absolute prohibition #4)."""
    import inspect

    params = inspect.signature(resolve_previous_issues).parameters
    assert "step_progress" not in params
    assert set(params) == {"previous_open_issues", "new_security_issues"}
