"""8개 Risk Category 채점 (analysis.md 7번 섹션).

각 assess_* 함수는 `DeviceInfo`(관측값)와 필요하면 CVE 매칭 결과를 받아
`ItemFinding`(item_number, raw_value, confidence, evidence, issues 후보)을
반환한다. `RiskItemResult`(models.py, DB 저장용) 자체에는 evidence 필드가
없다 — evidence는 이 모듈 내부에서 SecurityIssue를 만드는 데만 쓰이고,
RiskItemResult로 변환될 때는 item_number/raw_value/confidence/
scoring_rule_version만 남는다(vuln_analyzer.py에서 변환).

raw_value는 {0, 0.5, 1} 중 하나로 고정한다(models.py 주석과 scoring_rules.py
docstring 참고). 근거가 전혀 없을 때 raw_value를 0.5로 인위적으로 올려
"모르면 위험"으로 처리하지 않는다 — 대신 confidence=UNKNOWN으로 정직하게
남긴다. 각 함수 docstring에 그 항목에서 실제로 어떤 근거를 사용했는지와
왜 그렇게 판단했는지를 남긴다(재현 가능성을 위해).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from generated.shared.models import CVEInfo, Confidence, DeviceInfo

from .scoring_rules import CVSS_HIGH_THRESHOLD, CVSS_MEDIUM_THRESHOLD


@dataclass
class IssueCandidate:
    """SecurityIssue 생성에 필요한 최소 정보(analysis.md 10번 섹션 필드 기준).

    id/status/detected_at은 vuln_analyzer가 채운다(발급 시점/ID 채번은
    조합 지점에서 일괄 처리하는 게 자연스럽다).
    """

    title: str
    description: str
    possible_impacts: list[str]
    evidence: str
    detection_method: str | None
    affected_port: int | None
    affected_service: str | None


@dataclass
class ItemFinding:
    item_number: int
    raw_value: float
    confidence: Confidence
    evidence: str
    issues: list[IssueCandidate] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 항목 1: 안전한 통신 프로토콜
# ---------------------------------------------------------------------------

# 평문으로 자격증명/데이터를 주고받는 것으로 널리 알려진 서비스만 등록한다
# (service_name 기준, 소문자 비교). rpcbind/DNS 등 "암호화 안 됨 + 프로토콜
# 자체가 인증정보를 실어나르지 않음" 부류는 여기서 다루지 않고 항목 2(불필요한
# 서비스 포트)에서 다룬다 — 두 항목은 서로 다른 질문(암호화 여부 vs 노출 필요성)
# 이라 겹치는 서비스가 있을 수 있지만, 이 표는 "평문 프로토콜"만 담는다.
_INSECURE_PROTOCOLS = {"telnet", "ftp", "http", "rsh", "rlogin", "rexec", "snmp", "ldap", "rtsp"}
_SECURE_PROTOCOLS = {"ssh", "https", "sftp", "ftps", "ldaps", "snmptrap"}


def assess_secure_protocol(device_info: DeviceInfo) -> ItemFinding:
    insecure = [s for s in device_info.services if s.service_name.lower() in _INSECURE_PROTOCOLS]
    secure = [s for s in device_info.services if s.service_name.lower() in _SECURE_PROTOCOLS]

    if not device_info.services:
        return ItemFinding(
            item_number=1,
            raw_value=0.0,
            confidence=Confidence.UNKNOWN,
            evidence="관측된 서비스가 없어 통신 프로토콜을 확인할 수 없음",
        )

    if insecure and not secure:
        issues = [
            IssueCandidate(
                title=f"{s.service_name} 서비스가 암호화 없이 통신함",
                description=(
                    f"{s.port}/tcp에서 실행 중인 {s.service_name} 서비스는 평문으로 통신하는 "
                    "프로토콜이라 네트워크 상의 다른 사용자가 통신 내용(자격증명 포함)을 "
                    "그대로 읽을 수 있습니다."
                ),
                possible_impacts=["통신 내용 도청", "자격증명 탈취", "세션 하이재킹"],
                evidence=f"관측된 서비스 목록에 {s.service_name}(포트 {s.port})가 평문 프로토콜로 포함됨",
                detection_method="포트/서비스 스캔(nmap -sV)",
                affected_port=s.port,
                affected_service=s.service_name,
            )
            for s in insecure
        ]
        return ItemFinding(
            item_number=1,
            raw_value=1.0,
            confidence=Confidence.CONFIRMED,
            evidence=f"평문 프로토콜만 관측됨: {[s.service_name for s in insecure]}",
            issues=issues,
        )

    if insecure and secure:
        issues = [
            IssueCandidate(
                title=f"{s.service_name} 서비스가 암호화 없이 통신함",
                description=(
                    f"{s.port}/tcp의 {s.service_name}는 평문 프로토콜입니다. 이 기기는 다른 "
                    "포트에서 암호화된 서비스도 제공하지만, 이 서비스 자체는 보호되지 않습니다."
                ),
                possible_impacts=["통신 내용 도청", "자격증명 탈취"],
                evidence=f"평문 서비스 {s.service_name}(포트 {s.port})와 암호화 서비스가 함께 관측됨",
                detection_method="포트/서비스 스캔(nmap -sV)",
                affected_port=s.port,
                affected_service=s.service_name,
            )
            for s in insecure
        ]
        return ItemFinding(
            item_number=1,
            raw_value=0.5,
            confidence=Confidence.CONFIRMED,
            evidence=f"일부 평문 프로토콜 관측됨: {[s.service_name for s in insecure]}",
            issues=issues,
        )

    return ItemFinding(
        item_number=1,
        raw_value=0.0,
        confidence=Confidence.CONFIRMED,
        evidence="관측된 서비스 중 평문 프로토콜 없음",
    )


# ---------------------------------------------------------------------------
# 항목 2: 불필요한 서비스 포트
# ---------------------------------------------------------------------------

# 레거시/관리용/불필요하게 노출되기 쉬운 서비스. 각 항목은 "왜 불필요/위험한
# 노출로 보는가"를 evidence에 남긴다.
_RISKY_SERVICES: dict[str, str] = {
    "telnet": "암호화 없는 원격 관리 프로토콜, SSH로 대체 가능",
    "ftp": "암호화 없는 파일 전송, SFTP/FTPS로 대체 가능",
    "rpcbind": "RPC 포트 매퍼 — 불필요하게 열려 있으면 NFS/RPC 관련 공격 표면 확대",
    "tftp": "인증 없는 파일 전송 프로토콜",
    "netbios-ssn": "레거시 Windows 파일 공유 프로토콜",
    "microsoft-ds": "SMB — 다수의 원격 코드 실행 취약점 이력",
    "upnp": "인증 없이 포트 매핑을 허용할 수 있는 프로토콜",
    "rlogin": "레거시 원격 로그인 프로토콜, 인증 취약",
    "exec": "레거시 원격 실행 프로토콜(rexec)",
}
_RISKY_PORTS: dict[int, str] = {
    23: "telnet",
    21: "ftp",
    111: "rpcbind",
    69: "tftp",
    139: "netbios-ssn",
    445: "microsoft-ds",
    1900: "upnp",
    513: "rlogin",
    512: "exec",
}


def assess_unnecessary_ports(device_info: DeviceInfo) -> ItemFinding:
    flagged: list[tuple[int, str, str]] = []  # (port, name, reason)
    seen_ports: set[int] = set()

    for svc in device_info.services:
        name = svc.service_name.lower()
        if name in _RISKY_SERVICES and svc.port not in seen_ports:
            flagged.append((svc.port, svc.service_name, _RISKY_SERVICES[name]))
            seen_ports.add(svc.port)

    for port in device_info.ports:
        if port.state == "open" and port.port in _RISKY_PORTS and port.port not in seen_ports:
            flagged.append((port.port, _RISKY_PORTS[port.port], _RISKY_SERVICES.get(_RISKY_PORTS[port.port], "")))
            seen_ports.add(port.port)

    if not flagged:
        return ItemFinding(
            item_number=2,
            raw_value=0.0,
            confidence=Confidence.CONFIRMED,
            evidence="불필요/레거시 서비스 포트로 분류된 항목이 관측되지 않음",
        )

    issues = [
        IssueCandidate(
            title=f"{name} 서비스({port}/tcp)가 노출되어 있음",
            description=f"{port}/tcp에서 {name} 서비스가 실행 중입니다. {reason}",
            possible_impacts=["불필요한 공격 표면 확대", "레거시 프로토콜 취약점 악용 가능성"],
            evidence=f"포트 스캔에서 {port}/tcp {name} 서비스 확인됨",
            detection_method="포트 스캔(nmap)",
            affected_port=port,
            affected_service=name,
        )
        for port, name, reason in flagged
    ]

    has_high_risk = any(name.lower() in ("telnet", "rpcbind", "tftp", "microsoft-ds") for _, name, _ in flagged)
    raw_value = 1.0 if (has_high_risk or len(flagged) >= 2) else 0.5

    return ItemFinding(
        item_number=2,
        raw_value=raw_value,
        confidence=Confidence.CONFIRMED,
        evidence=f"불필요/레거시 서비스 {len(flagged)}건 관측됨: {[n for _, n, _ in flagged]}",
        issues=issues,
    )


# ---------------------------------------------------------------------------
# 항목 3: 취약한 인증정보
# ---------------------------------------------------------------------------

_CRED_EXPOSED_SERVICES = {"telnet", "ftp"}
_SUCCESS_MARKERS = ("success", "accepted", "logged in", "login ok")
_FAILURE_MARKERS = ("failed", "denied", "rejected", "refused", "not attempted", "no login attempted")


def assess_weak_credentials(device_info: DeviceInfo, active_probing_consent: bool) -> ItemFinding:
    probe = device_info.auth_probe
    raw_result = (probe.raw_result or "").lower()

    if probe.method.value == "active" and not active_probing_consent:
        # 동의 없이 능동 Probe가 수행된 것으로 보이는 모순 — 이 결과를 점수에
        # 그대로 반영하지 않고 UNKNOWN으로 격하한다(동의 범위를 벗어난 관측을
        # analysis가 신뢰하는 것 자체가 정책 위반을 묵인하는 셈이 되기 때문).
        return ItemFinding(
            item_number=3,
            raw_value=0.5,
            confidence=Confidence.UNKNOWN,
            evidence=(
                "auth_probe.method=active이나 이번 스캔의 active_probing_consent=false — "
                "동의 범위와 불일치하여 이 probe 결과를 점수 산정에 신뢰하지 않음"
            ),
            issues=[
                IssueCandidate(
                    title="인증 Probe 방식이 이번 스캔의 동의 설정과 일치하지 않음",
                    description=(
                        "이 기기에 대해 능동 인증 Probe가 수행된 것으로 보이나, 이번 스캔은 "
                        "능동 Probe에 동의하지 않은 상태였습니다. 자격증명 안전성이 확인된 것이 "
                        "아니므로 수동으로 재확인이 필요합니다."
                    ),
                    possible_impacts=["자격증명 상태를 신뢰할 수 없음"],
                    evidence="auth_probe.method=active vs active_probing_consent=false 불일치",
                    detection_method="동의 설정과 auth_probe 결과 대조",
                    affected_port=None,
                    affected_service=None,
                )
            ],
        )

    if probe.method.value == "active":
        if any(m in raw_result for m in _SUCCESS_MARKERS):
            return ItemFinding(
                item_number=3,
                raw_value=1.0,
                confidence=Confidence.CONFIRMED,
                evidence="능동 Probe에서 취약/기본 자격증명으로 로그인 성공이 관측됨",
                issues=[
                    IssueCandidate(
                        title="취약하거나 기본값인 자격증명이 사용 중임",
                        description="사전 승인된 범위 내 능동 인증 시도에서 기본/취약 자격증명으로 로그인이 성공했습니다.",
                        possible_impacts=["기기 완전 장악", "계정 탈취", "봇넷 편입"],
                        evidence=probe.raw_result,
                        detection_method="승인된 범위 내 능동 인증 Probe",
                        affected_port=None,
                        affected_service=None,
                    )
                ],
            )
        if any(m in raw_result for m in _FAILURE_MARKERS):
            return ItemFinding(
                item_number=3,
                raw_value=0.0,
                confidence=Confidence.CONFIRMED,
                evidence="능동 Probe에서 시도한 자격증명이 모두 거부됨",
            )
        return ItemFinding(
            item_number=3,
            raw_value=0.5,
            confidence=Confidence.UNKNOWN,
            evidence="능동 Probe 결과 문자열에서 성공/실패를 판별할 수 없음",
            issues=[
                IssueCandidate(
                    title="인증 Probe 결과를 판별할 수 없음",
                    description="능동 인증 Probe를 수행했으나 결과가 성공/실패로 명확히 판별되지 않았습니다. 수동으로 재확인이 필요합니다.",
                    possible_impacts=["자격증명 상태를 신뢰할 수 없음"],
                    evidence=probe.raw_result,
                    detection_method="승인된 범위 내 능동 인증 Probe",
                    affected_port=None,
                    affected_service=None,
                )
            ],
        )

    # passive: 실제 로그인 시도 없음. 이미 관측된 정보만으로 추론한다.
    exposed = [s for s in device_info.services if s.service_name.lower() in _CRED_EXPOSED_SERVICES]
    if exposed:
        issues = [
            IssueCandidate(
                title=f"{s.service_name}({s.port}/tcp)이 기본 자격증명 대입에 취약할 수 있음",
                description=(
                    f"{s.service_name}는 별도 다단계 인증이나 계정 잠금 없이 반복 로그인 시도가 "
                    "가능한 경우가 많은 프로토콜입니다. 실제 로그인 시도는 하지 않았으므로 "
                    "이것은 추론이며 확정된 사실이 아닙니다."
                ),
                possible_impacts=["기본 계정을 통한 무단 접근 가능성"],
                evidence=f"{s.service_name}({s.port}/tcp) 노출 관측(수동 추론, 실제 로그인 시도 없음)",
                detection_method="수동(passive) 추론 — 서비스 노출 여부만 근거",
                affected_port=s.port,
                affected_service=s.service_name,
            )
            for s in exposed
        ]
        return ItemFinding(
            item_number=3,
            raw_value=0.5,
            confidence=Confidence.LIKELY,
            evidence=f"자격증명 노출 위험이 높은 서비스 관측됨(수동 추론): {[s.service_name for s in exposed]}",
            issues=issues,
        )

    return ItemFinding(
        item_number=3,
        raw_value=0.0,
        confidence=Confidence.UNKNOWN,
        evidence=(
            "수동 모드 — 실제 로그인 시도를 하지 않았고, 자격증명 취약성을 시사하는 "
            "노출된 서비스도 관측되지 않음. 안전이 확인된 것이 아니라 판단 근거가 부족함"
        ),
    )


# ---------------------------------------------------------------------------
# 항목 4: TLS 버전
# ---------------------------------------------------------------------------

_WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLS 1.0", "TLS 1.1"}
_ACCEPTABLE_TLS_VERSIONS = {"TLSv1.2", "TLSv1.3", "TLS 1.2", "TLS 1.3"}


def assess_tls_version(device_info: DeviceInfo) -> ItemFinding:
    if not device_info.tls:
        return ItemFinding(
            item_number=4,
            raw_value=0.0,
            confidence=Confidence.CONFIRMED,
            evidence="관측된 TLS 서비스가 없음(평가 대상 없음)",
        )

    weak = [t for t in device_info.tls if (t.tls_version or "") in _WEAK_TLS_VERSIONS]
    unknown_version = [t for t in device_info.tls if not t.tls_version]

    if weak:
        issues = [
            IssueCandidate(
                title=f"{t.port}/tcp에서 취약한 TLS 버전({t.tls_version}) 사용",
                description=f"{t.tls_version}은(는) 알려진 취약점이 있는 구버전 TLS/SSL입니다. TLS 1.2 이상으로 갱신이 필요합니다.",
                possible_impacts=["다운그레이드 공격", "알려진 프로토콜 취약점 악용"],
                evidence=f"TLS 핸드셰이크에서 {t.tls_version} 관측됨(포트 {t.port})",
                detection_method="TLS 정보 수집(인증서/버전 조회)",
                affected_port=t.port,
                affected_service="tls",
            )
            for t in weak
        ]
        return ItemFinding(
            item_number=4,
            raw_value=1.0,
            confidence=Confidence.CONFIRMED,
            evidence=f"취약한 TLS 버전 관측됨: {[t.tls_version for t in weak]}",
            issues=issues,
        )

    if unknown_version:
        return ItemFinding(
            item_number=4,
            raw_value=0.5,
            confidence=Confidence.UNKNOWN,
            evidence="TLS 서비스는 있으나 버전 정보를 확인하지 못함",
            issues=[
                IssueCandidate(
                    title=f"{t.port}/tcp의 TLS 버전을 확인하지 못함",
                    description="TLS 서비스가 관측됐지만 버전 정보를 확인할 수 없었습니다. 취약한 버전 여부를 수동으로 확인해 주세요.",
                    possible_impacts=["TLS 버전 취약성 여부를 알 수 없음"],
                    evidence=f"포트 {t.port}에서 TLS 핸드셰이크는 관측됐으나 tls_version 값이 비어 있음",
                    detection_method="TLS 정보 수집(인증서/버전 조회)",
                    affected_port=t.port,
                    affected_service="tls",
                )
                for t in unknown_version
            ],
        )

    return ItemFinding(
        item_number=4,
        raw_value=0.0,
        confidence=Confidence.CONFIRMED,
        evidence=f"관측된 TLS 버전이 모두 안전한 범위임: {[t.tls_version for t in device_info.tls]}",
    )


# ---------------------------------------------------------------------------
# 항목 5: 인증서 유효성/신뢰성
# ---------------------------------------------------------------------------

_MAX_REASONABLE_CERT_LIFETIME_DAYS = 825  # CA/Browser Forum 관행상 공개 신뢰 인증서 최대 유효기간(약 398일)의 2배 여유


def assess_certificate_trust(device_info: DeviceInfo) -> ItemFinding:
    if not device_info.tls:
        return ItemFinding(
            item_number=5,
            raw_value=0.0,
            confidence=Confidence.CONFIRMED,
            evidence="관측된 TLS 인증서가 없음(평가 대상 없음)",
        )

    problems: list[tuple[str, str]] = []  # (port, reason)
    for t in device_info.tls:
        reasons = []
        is_self_signed = (
            t.cert_subject_cn
            and t.cert_issuer
            and t.cert_subject_cn.strip().lower() == t.cert_issuer.strip().lower()
        )
        if is_self_signed:
            reasons.append("자체 서명 인증서(Issuer == Subject)")
        if t.cert_valid_from and t.cert_valid_to:
            lifetime_days = (t.cert_valid_to - t.cert_valid_from).days
            if lifetime_days > _MAX_REASONABLE_CERT_LIFETIME_DAYS:
                reasons.append(
                    f"비정상적으로 긴 유효기간({lifetime_days}일, {t.cert_valid_from.date()}~{t.cert_valid_to.date()})"
                )
        if t.hostname_match is False:
            reasons.append("인증서의 호스트네임이 실제 접속 대상과 불일치")
        if reasons:
            problems.append((str(t.port), "; ".join(reasons)))

    if not problems:
        return ItemFinding(
            item_number=5,
            raw_value=0.0,
            confidence=Confidence.CONFIRMED,
            evidence="관측된 인증서에서 신뢰성 문제가 발견되지 않음",
        )

    issues = [
        IssueCandidate(
            title=f"{port}/tcp 인증서 신뢰성 문제",
            description=f"이 인증서는 다음 문제를 가지고 있습니다: {reason}. 브라우저/클라이언트가 경고를 표시하거나 중간자 공격 탐지가 어려워질 수 있습니다.",
            possible_impacts=["중간자 공격(MITM) 탐지 곤란", "사용자가 경고를 무시하도록 학습될 위험"],
            evidence=f"TLS 인증서 검사 결과: {reason}",
            detection_method="TLS 인증서 파싱(포트 {})".format(port),
            affected_port=int(port),
            affected_service="tls",
        )
        for port, reason in problems
    ]
    return ItemFinding(
        item_number=5,
        raw_value=1.0,
        confidence=Confidence.CONFIRMED,
        evidence=f"인증서 신뢰성 문제 관측됨: {problems}",
        issues=issues,
    )


# ---------------------------------------------------------------------------
# 항목 6: CVE / CVSS(4.0 기준)
# ---------------------------------------------------------------------------


def assess_cve(cves: list[CVEInfo], nvd_reachable: bool) -> ItemFinding:
    if not nvd_reachable:
        return ItemFinding(
            item_number=6,
            raw_value=0.0,
            confidence=Confidence.UNKNOWN,
            evidence="NVD 조회 실패(네트워크 접근 불가 등) — CVE 유무를 확인하지 못함. '취약점 없음'과 다른 상태",
        )

    if not cves:
        return ItemFinding(
            item_number=6,
            raw_value=0.0,
            confidence=Confidence.CONFIRMED,
            evidence="NVD 조회 완료 — 매칭되는 CVE 없음",
        )

    max_score = max(c.cvss_score for c in cves)
    if max_score >= CVSS_HIGH_THRESHOLD:
        raw_value = 1.0
    elif max_score >= CVSS_MEDIUM_THRESHOLD:
        raw_value = 0.5
    else:
        raw_value = 0.0

    notable = sorted(
        (c for c in cves if c.cvss_score >= CVSS_MEDIUM_THRESHOLD),
        key=lambda c: c.cvss_score,
        reverse=True,
    )

    # CVE 하나당 SecurityIssue 하나를 만들지 않는다 — 실제 실행 결과, 널리
    # 쓰이는 오래된 컴포넌트(예: 장기 서비스된 Linux 커널) 하나에 매칭되는
    # CVE가 수천 건에 달할 수 있음이 실측으로 확인됐다(2026-09 실측: 한
    # 기기에서 2021건). CVE 전체 목록은 AnalysisResult.cves에 그대로
    # 보존되므로(plan.md 5-2: "CVE 목록 자체를 손실시키지 않는다") 여기서는
    # item 6에 대해 "대표 위험도"를 반영한 SecurityIssue 1건만 만들고, 상위
    # 몇 건만 evidence에 예시로 남긴다.
    top_n = notable[:5]
    issues: list[IssueCandidate] = []
    if notable:
        example_ids = ", ".join(f"{c.cve_id}(CVSS {c.cvss_score})" for c in top_n)
        remainder = len(notable) - len(top_n)
        suffix = f" 외 {remainder}건 더" if remainder > 0 else ""
        issues.append(
            IssueCandidate(
                title=f"알려진 취약점(CVE) {len(notable)}건 매칭됨(최고 CVSS {max_score})",
                description=(
                    f"NVD에서 이 기기의 소프트웨어/OS와 매칭되는 CVE {len(notable)}건이 확인됐습니다 "
                    f"(CVSS {CVSS_MEDIUM_THRESHOLD} 이상만 집계). 대표 사례: {example_ids}{suffix}."
                ),
                possible_impacts=["공개된 취약점을 악용한 원격 공격 가능성"],
                evidence=f"NVD 매칭 CVE 목록(대표 {len(top_n)}건/{len(notable)}건): {example_ids}{suffix}",
                detection_method="NVD CPE 매칭",
                affected_port=None,
                affected_service=None,
            )
        )

    return ItemFinding(
        item_number=6,
        raw_value=raw_value,
        # NVD 조회 자체는 성공했고(nvd_reachable=True) 실제로 CVE가 몇 건
        # 매칭됐는지도 확인했으므로, raw_value가 0/0.5/1 무엇이든 이 조회
        # 결과 자체의 확신도는 CONFIRMED다(추측이 아니라 조회 결과이므로).
        confidence=Confidence.CONFIRMED,
        evidence=f"매칭된 CVE {len(cves)}건, 최고 CVSS {max_score}: {[c.cve_id for c in cves]}",
        issues=issues,
    )


# ---------------------------------------------------------------------------
# 항목 7 / 8 공용 — OS/펌웨어 노후 신호
# ---------------------------------------------------------------------------

# 이 표는 "이 문자열이 관측되면 명백히 오래된 것"이라고 알려진 것만 등록한다.
# 실제 EOL 날짜 소스는 별도로 없으므로(이 프로젝트에 벤더별 EOL 피드가 없음),
# 여기 등록된 것은 코드에 박아넣은 지식(static reference)이며 LIKELY 이상으로
# 취급하지 않는다.
_KNOWN_EOL_OS_MARKERS: list[tuple[str, str]] = [
    ("attitude adjustment", "OpenWrt 'Attitude Adjustment'(12.09, 2013년 출시) — 공식 지원 종료된지 오래됨"),
    ("windows xp", "Windows XP — 2014년 지원 종료"),
    ("windows server 2003", "Windows Server 2003 — 2015년 지원 종료"),
]

# 알려진 오픈소스 소프트웨어의 "대략적인 현재 버전" 기준표. 실시간 피드가 아닌
# 코드 내 정적 스냅샷이므로 confidence는 항상 LIKELY 이하로만 사용한다(스스로
# 시간이 지나면 낡는 값이라는 것을 알고 있음 — 주기적 갱신 필요).
_REFERENCE_CURRENT_VERSIONS: dict[str, tuple[int, ...]] = {
    "openssh": (9, 5),
    "dnsmasq": (2, 90),
    "nginx": (1, 25),
    "openssl": (3, 2),
}


def _parse_version_tuple(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    match = re.match(r"(\d+)(?:\.(\d+))?", version)
    if not match:
        return None
    return tuple(int(g) for g in match.groups() if g is not None)


def _kernel_version_tuple(os_fingerprint: str | None) -> tuple[int, ...] | None:
    if not os_fingerprint:
        return None
    match = re.search(r"Linux (\d+)\.(\d+)(?:\.(\d+))?", os_fingerprint)
    if not match:
        return None
    return tuple(int(g) for g in match.groups() if g is not None)


def has_modern_service_evidence(device_info: DeviceInfo) -> bool:
    """다른 서비스 버전이 os_fingerprint가 시사하는 시대와 명백히 모순되는지 확인.

    예: os_fingerprint가 "Linux 2.6.32"(2009년경)를 가리키는데 같은 기기에서
    2020년대에 릴리스된 소프트웨어 버전이 관측되면, 그 os_fingerprint는
    nmap의 오탐(제한된 OS 지문 DB로 인한 오판)일 가능성이 높다 — 이 경우
    os_fingerprint 기반 판단의 confidence를 낮춘다(analysis.md 5번:
    "Scanner가 전달한 문자열을 사실로 재해석하지 않는다"는 원칙과 함께,
    명백히 모순되는 값을 그대로 CONFIRMED급으로 쓰지 않는다는 취지).
    """
    for svc in device_info.services:
        ref = _REFERENCE_CURRENT_VERSIONS.get((svc.product or "").strip().lower())
        observed = _parse_version_tuple(svc.version)
        if ref and observed and observed >= ref:
            return True
    return False


def assess_software_update(device_info: DeviceInfo) -> ItemFinding:
    matched: list[tuple[str, bool]] = []  # (product, is_current)
    for svc in device_info.services:
        key = (svc.product or "").strip().lower()
        ref = _REFERENCE_CURRENT_VERSIONS.get(key)
        observed = _parse_version_tuple(svc.version)
        if ref is None or observed is None:
            continue
        matched.append((svc.product, observed >= ref))

    if matched:
        outdated = [p for p, is_current in matched if not is_current]
        if outdated:
            issues = [
                IssueCandidate(
                    title=f"{p} 소프트웨어가 오래된 버전으로 보임",
                    description=f"{p}의 관측된 버전이 참고 기준(정적 스냅샷)보다 낮습니다. 최신 보안 패치가 적용되지 않았을 수 있습니다.",
                    possible_impacts=["알려지거나 알려지지 않은 취약점에 노출될 가능성 증가"],
                    evidence=f"{p} 버전이 참고 최신 버전보다 낮음(정적 참고표 기준)",
                    detection_method="서비스 버전 배너 비교(정적 참고표)",
                    affected_port=None,
                    affected_service=p,
                )
                for p in outdated
            ]
            return ItemFinding(
                item_number=7,
                raw_value=0.5,
                confidence=Confidence.LIKELY,
                evidence=f"참고 기준보다 낮은 버전: {outdated}",
                issues=issues,
            )
        return ItemFinding(
            item_number=7,
            raw_value=0.0,
            confidence=Confidence.LIKELY,
            evidence=f"관측된 소프트웨어가 참고 기준과 비교해 최신 수준으로 보임: {[p for p, _ in matched]}",
        )

    eol_marker = _match_eol_os_marker(device_info)
    if eol_marker:
        marker_text, _reason = eol_marker
        return ItemFinding(
            item_number=7,
            raw_value=1.0,
            confidence=Confidence.LIKELY,
            evidence=f"OS/펌웨어 지문이 장기 미갱신 소프트웨어를 시사함: {marker_text}",
            issues=[
                IssueCandidate(
                    title="기기 소프트웨어가 오랫동안 업데이트되지 않은 것으로 보임",
                    description=f"OS 지문 분석 결과 {marker_text}. 벤더 펌웨어 업데이트 확인이 필요합니다.",
                    possible_impacts=["장기간 누적된 미패치 취약점 노출"],
                    evidence=f"os_fingerprint 기반 추론: {marker_text}",
                    detection_method="OS 지문(nmap -O) 분석",
                    affected_port=None,
                    affected_service=None,
                )
            ],
        )

    return ItemFinding(
        item_number=7,
        raw_value=0.0,
        confidence=Confidence.UNKNOWN,
        evidence="소프트웨어 최신성을 판단할 참고 데이터(알려진 product/version 또는 OS 지문 마커)가 없음",
    )


def _match_eol_os_marker(device_info: DeviceInfo) -> tuple[str, str] | None:
    text = (device_info.os_fingerprint or "").lower()
    for marker, reason in _KNOWN_EOL_OS_MARKERS:
        if marker in text:
            return device_info.os_fingerprint or marker, reason
    return None


def assess_eol(device_info: DeviceInfo) -> ItemFinding:
    marker = _match_eol_os_marker(device_info)
    if marker:
        marker_text, reason = marker
        return ItemFinding(
            item_number=8,
            raw_value=1.0,
            confidence=Confidence.LIKELY,
            evidence=f"OS/펌웨어 지문이 알려진 EOL 소프트웨어와 일치: {reason}",
            issues=[
                IssueCandidate(
                    title="EOL(지원 종료)된 운영체제/펌웨어 사용 중",
                    description=f"{reason}. 제조사가 더 이상 보안 패치를 제공하지 않을 가능성이 높습니다.",
                    possible_impacts=["향후 발견되는 취약점에 영구적으로 노출됨"],
                    evidence=f"os_fingerprint: {marker_text}",
                    detection_method="OS 지문(nmap -O) 분석",
                    affected_port=None,
                    affected_service=None,
                )
            ],
        )

    kernel = _kernel_version_tuple(device_info.os_fingerprint)
    if kernel and kernel < (3, 10):
        if has_modern_service_evidence(device_info):
            # 같은 기기에서 관측된 다른 소프트웨어 버전이 이 커널 시대와 명백히
            # 모순됨(예: 2.6.32 커널이라면서 2020년대 이후 릴리스된 서비스가
            # 함께 관측됨) -> os_fingerprint 오탐 가능성이 높아 신뢰도를 더
            # 낮춘다. raw_value=0으로 낮추지 않고 0.5로 남기는 이유는, 모순
            # 자체가 "확인 필요"라는 신호이지 "문제 없음"이 아니기 때문이다.
            return ItemFinding(
                item_number=8,
                raw_value=0.5,
                confidence=Confidence.UNKNOWN,
                evidence=(
                    f"os_fingerprint({device_info.os_fingerprint})는 오래된 커널을 시사하지만, "
                    "같은 기기에서 관측된 서비스 버전이 그보다 훨씬 최신이라 서로 모순됨 — "
                    "OS 지문이 오탐일 가능성이 있어 확정하지 않음"
                ),
                issues=[
                    IssueCandidate(
                        title="OS/커널 지문과 다른 관측값이 서로 모순되어 EOL 여부 확인이 필요함",
                        description=(
                            f"OS 지문상 커널 버전은 {device_info.os_fingerprint}로 매우 오래된 것으로 "
                            "보이지만, 같은 기기에서 관측된 다른 소프트웨어 버전은 훨씬 최신입니다. "
                            "OS 지문 오탐일 수 있으므로 실제 펌웨어/OS 버전을 수동으로 확인해 주세요."
                        ),
                        possible_impacts=["EOL 여부를 확정할 수 없어 실제 위험 수준을 알 수 없음"],
                        evidence=f"os_fingerprint={device_info.os_fingerprint}, 관측된 서비스 버전과 모순",
                        detection_method="OS 지문(nmap -O) 분석 + 서비스 버전 교차검증",
                        affected_port=None,
                        affected_service=None,
                    )
                ],
            )
        return ItemFinding(
            item_number=8,
            raw_value=0.5,
            confidence=Confidence.LIKELY,
            evidence=f"os_fingerprint가 EOL 가능성이 있는 오래된 커널을 시사함: {device_info.os_fingerprint}",
            issues=[
                IssueCandidate(
                    title="오래된 커널 버전 사용이 의심됨",
                    description=f"OS 지문상 커널 버전이 {device_info.os_fingerprint}로 관측되어 EOL 가능성이 있습니다. 정확한 확인이 필요합니다.",
                    possible_impacts=["장기간 패치되지 않은 커널 취약점 노출 가능성"],
                    evidence=f"os_fingerprint: {device_info.os_fingerprint}",
                    detection_method="OS 지문(nmap -O) 분석",
                    affected_port=None,
                    affected_service=None,
                )
            ],
        )

    if not device_info.os_fingerprint and not device_info.os_cpe:
        return ItemFinding(
            item_number=8,
            raw_value=0.0,
            confidence=Confidence.UNKNOWN,
            evidence="OS/펌웨어 지문을 확인할 수 없어 EOL 여부를 판단할 근거가 없음",
        )

    return ItemFinding(
        item_number=8,
        raw_value=0.0,
        confidence=Confidence.LIKELY,
        evidence=f"관측된 OS 지문이 알려진 EOL 목록과 일치하지 않음: {device_info.os_fingerprint}",
    )
