"""RPi 스캔 파이프라인 — 실제 nmap 기반 탐색 로직.

rpi_scanner.md 4번 섹션의 함수 분리를 그대로 따른다.

이 모듈은 generated/shared/models.py, generated/api/schemas.py를 import하지
않는다(별도 호스트). Backend가 실제로 기대하는 JSON 필드명은 RpiDeviceResult
(schemas.py)를 사람이 직접 확인해서 그대로 맞춰 구성한다(build_device_result).

관측만 한다 — 판단/점수 필드(risk_score, has_default_creds 등)는 절대
만들지 않는다.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import ssl
import subprocess
from datetime import datetime, timezone
from typing import Any

import nmap
from cryptography import x509
from cryptography.x509.oid import NameOID

logger = logging.getLogger("safehome.rpi_scanner")

# ---------------------------------------------------------------------------
# NSE Script Allowlist — plan.md 8-7 (결정): 정보 수집형 스크립트만 허용.
# `vuln` 계열(취약점 탐지, malformed 패킷 전송 가능성)은 임베디드 IoT 기기의
# 크래시/재부팅 리스크가 있어 절대 기본 파이프라인에 포함하지 않는다.
# 이 목록에 스크립트를 추가하려면 plan.md 8-7 갱신 + Orchestrator 승인이
# 먼저 필요하다 — rpi_scanner가 임의로 확장하지 않는다.
# ---------------------------------------------------------------------------
NSE_ALLOWLIST: list[str] = ["ssl-cert", "banner", "http-title"]

# ---------------------------------------------------------------------------
# Active Auth Probe Allowlist — plan.md 8-4 UNRESOLVED / rpi_scanner.md 6번
# 섹션 Orchestrator 결정: 승인된 계정/프로토콜/시도횟수 목록이 아직 어떤
# 문서에도 없다. 법적/윤리적으로 민감한 영역이라 rpi_scanner가 임의로 기본
# 계정 후보(admin/admin 등)를 만들어 넣지 않는다.
#
# 이 목록이 채워지기 전까지는 active_probing_consent=True여도 실제 로그인
# 시도를 전혀 하지 않고 passive와 동일하게 동작한다(collect_auth_probe 참고).
# auth_probe.method 필드는 요청받은 그대로("active")를 정직하게 보고하되,
# raw_result에 "allowlist가 비어 있어 시도하지 않았다"는 사실을 명시한다.
#
# 각 항목은 향후 {"protocol": str, "credentials": list[tuple[str,str]],
# "max_attempts": int} 형태가 될 것으로 예상하되, 실제 값은 Orchestrator/
# 사용자 승인 없이 채우지 않는다.
# ---------------------------------------------------------------------------
AUTH_PROBE_ALLOWLIST: list[dict[str, Any]] = []

# 자격증명/토큰류로 보이는 문자열을 NSE 출력 등 임의 텍스트에서 마스킹한다.
_SENSITIVE_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"password",
        r"passwd",
        r"pwd",
        r"token",
        r"cookie",
        r"secret",
        r"api[-_]?key",
        r"authorization",
        r"bearer\s+\S+",
    ]
]

_QUICK_SCAN_ARGS = "-T4 --top-ports 200"


class ScanError(Exception):
    """스캔 파이프라인 도중 발생한, 호출자가 알아야 하는 오류."""


def mask_sensitive(text: str | None) -> str | None:
    """자격증명/토큰/쿠키/비밀번호로 보이는 내용을 통째로 마스킹한다.

    부분 치환은 형식을 놓칠 위험이 있어, 민감 키워드가 한 번이라도 매치되면
    해당 줄 전체를 마스킹한다(과탐이 누락보다 안전하다).
    """
    if text is None:
        return None
    lines = text.splitlines() or [text]
    masked_lines = []
    for line in lines:
        if any(pat.search(line) for pat in _SENSITIVE_PATTERNS):
            masked_lines.append("[MASKED: possible credential/token-like content]")
        else:
            masked_lines.append(line)
    return "\n".join(masked_lines)


# ---------------------------------------------------------------------------
# 1. check_network() — 인터페이스 존재/UP, IP/넷마스크, Gateway, target_scope
#    허용 여부 확인
# ---------------------------------------------------------------------------


def get_interface_network(iface: str) -> tuple[ipaddress.IPv4Network | None, str | None]:
    """IoT 인터페이스(예: wlan0)의 실제 IPv4 서브넷과 IP를 조회한다.

    환경변수를 신뢰하지 않고, RPi에서 그 인터페이스의 실제 상태를 직접
    조회한다(rpi_scanner.md 3번 섹션 2항).
    """
    try:
        proc = subprocess.run(
            ["ip", "-o", "-4", "addr", "show", "dev", iface],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        logger.exception("interface_query_failed iface=%s", iface)
        return None, None

    if proc.returncode != 0:
        return None, None

    match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", proc.stdout)
    if not match:
        return None, None

    iface_intf = ipaddress.ip_interface(match.group(1))
    network = ipaddress.ip_network(f"{iface_intf.ip}/{iface_intf.network.prefixlen}", strict=False)
    return network, str(iface_intf.ip)


def is_interface_up(iface: str) -> bool:
    """인터페이스 존재/UP 여부. AP 인터페이스는 hostapd가 관리해 operstate가
    'unknown'으로 보고되는 경우가 흔해 'down'만 명시적으로 실패로 취급한다.
    """
    try:
        with open(f"/sys/class/net/{iface}/operstate", "r", encoding="utf-8") as fh:
            state = fh.read().strip().lower()
    except OSError:
        return False
    return state != "down"


def check_network(iface: str, target_scope: str) -> dict[str, Any]:
    """인터페이스/서브넷/target_scope 3중 검증(rpi_scanner.md 3번 섹션과 동일 규칙).

    실패 시 ScanError를 던진다. 성공 시 진단 정보를 dict로 반환한다(로그용,
    Backend에 보내는 JSON에는 포함하지 않는다).
    """
    if not is_interface_up(iface):
        raise ScanError(f"interface {iface} does not exist or is down")

    iface_network, iface_ip = get_interface_network(iface)
    if iface_network is None:
        raise ScanError(f"interface {iface} has no usable IPv4 address right now")

    try:
        requested = ipaddress.ip_network(target_scope, strict=False)
    except ValueError as exc:
        raise ScanError(f"invalid target_scope CIDR: {target_scope}") from exc

    if requested.prefixlen < iface_network.prefixlen:
        raise ScanError(
            f"target_scope {requested} is broader than the connected subnet {iface_network}"
        )
    if not (requested == iface_network or requested.subnet_of(iface_network)):
        raise ScanError(
            f"target_scope {requested} is not within the connected subnet {iface_network}"
        )

    return {
        "iface": iface,
        "iface_ip": iface_ip,
        "iface_network": str(iface_network),
        "target_scope": str(requested),
    }


# ---------------------------------------------------------------------------
# 2. discover_hosts() — -sn
# ---------------------------------------------------------------------------


def discover_hosts(target_scope: str) -> list[str]:
    scanner_ = nmap.PortScanner()
    try:
        scanner_.scan(hosts=target_scope, arguments="-sn")
    except nmap.PortScannerError:
        logger.exception("discover_hosts_failed target_scope=%s", target_scope)
        return []
    hosts = [h for h in scanner_.all_hosts() if scanner_[h].state() == "up"]
    return hosts


# ---------------------------------------------------------------------------
# 3. quick_port_scan() — -T4 (top ports만, 전체 포트 스캔 금지)
# ---------------------------------------------------------------------------


def quick_port_scan(hosts: list[str]) -> dict[str, list[int]]:
    """호스트별 열린 TCP 포트 목록(top-N만, -p- 금지)."""
    if not hosts:
        return {}
    scanner_ = nmap.PortScanner()
    try:
        scanner_.scan(hosts=" ".join(hosts), arguments=_QUICK_SCAN_ARGS)
    except nmap.PortScannerError:
        logger.exception("quick_port_scan_failed hosts=%s", hosts)
        return {}

    result: dict[str, list[int]] = {}
    for host in scanner_.all_hosts():
        open_ports = []
        if "tcp" in scanner_[host]:
            for port, info in scanner_[host]["tcp"].items():
                if info.get("state") == "open":
                    open_ports.append(int(port))
        result[host] = sorted(open_ports)
    return result


# ---------------------------------------------------------------------------
# 4. detailed_scan() — 발견된 포트에 대해서만 -sV/-O + 승인된 NSE allowlist
#    (--script vuln 계열은 절대 기본값으로 실행하지 않는다)
# ---------------------------------------------------------------------------


def detailed_scan(port_map: dict[str, list[int]]) -> dict[str, dict[str, Any]]:
    """호스트별 상세 정보(nmap raw dict 그대로 반환, 판단 없이).

    반환 형태: {host: {"os_matches": [...], "tcp": {port: {...}}}}
    """
    detail: dict[str, dict[str, Any]] = {}
    script_arg = ",".join(NSE_ALLOWLIST)

    for host, ports in port_map.items():
        if not ports:
            detail[host] = {"os_matches": [], "tcp": {}}
            continue

        port_str = ",".join(str(p) for p in ports)
        args = f"-sV -O --script {script_arg} -p {port_str}"
        scanner_ = nmap.PortScanner()
        try:
            scanner_.scan(hosts=host, arguments=args)
        except nmap.PortScannerError:
            logger.exception("detailed_scan_failed host=%s", host)
            detail[host] = {"os_matches": [], "tcp": {}}
            continue

        if host not in scanner_.all_hosts():
            detail[host] = {"os_matches": [], "tcp": {}}
            continue

        host_data = scanner_[host]
        detail[host] = {
            "os_matches": host_data.get("osmatch", []) or [],
            "tcp": host_data.get("tcp", {}) or {},
            "mac": host_data["addresses"].get("mac") if "addresses" in host_data else None,
            "hostname": host_data.hostname() if hasattr(host_data, "hostname") else None,
        }

    return detail


def _extract_os_fingerprint(os_matches: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    if not os_matches:
        return None, None
    best = os_matches[0]
    os_fingerprint = best.get("name")
    os_cpe = None
    for osclass in best.get("osclass", []) or []:
        cpes = osclass.get("cpe") or []
        if cpes:
            os_cpe = cpes[0]
            break
    return os_fingerprint, os_cpe


# ---------------------------------------------------------------------------
# 5. collect_tls() — 인증서 정보 추출(신뢰 여부 판단은 하지 않는다)
# ---------------------------------------------------------------------------


def _likely_tls_ports(host: str, tcp_info: dict[int, dict[str, Any]]) -> list[int]:
    tls_ports = []
    for port, info in tcp_info.items():
        service_name = (info.get("name") or "").lower()
        tunnel = (info.get("tunnel") or "").lower()
        if tunnel == "ssl" or "https" in service_name or "ssl" in service_name or port in (443, 8443, 993, 995, 465):
            tls_ports.append(int(port))
    return sorted(set(tls_ports))


def collect_tls(host: str, tcp_info: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    """TLS 포트에서 인증서/버전 정보를 관측한다. 자체 서명 인증서도 그대로
    관측 대상이며, 신뢰 여부(검증)는 판단하지 않는다(analysis 몫이 아님 —
    애초에 여기서는 판단 자체를 하지 않는다).
    """
    results: list[dict[str, Any]] = []
    for port in _likely_tls_ports(host, tcp_info):
        entry: dict[str, Any] = {
            "port": port,
            "tls_version": None,
            "cipher_suites": [],
            "cert_subject_cn": None,
            "cert_issuer": None,
            "cert_valid_from": None,
            "cert_valid_to": None,
            "hostname_match": None,
        }
        try:
            ctx = ssl._create_unverified_context()  # 관측 목적 — 신뢰 검증 아님
            with socket.create_connection((host, port), timeout=4) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    der_cert = tls_sock.getpeercert(binary_form=True)
                    cipher = tls_sock.cipher()
                    entry["tls_version"] = tls_sock.version()
                    if cipher:
                        entry["cipher_suites"] = [cipher[0]]

            if der_cert:
                cert = x509.load_der_x509_certificate(der_cert)
                subject_cn = _get_name_attr(cert.subject, NameOID.ORGANIZATION_NAME) or _get_name_attr(
                    cert.subject, NameOID.COMMON_NAME
                )
                issuer_cn = _get_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME) or _get_name_attr(
                    cert.issuer, NameOID.COMMON_NAME
                )
                entry["cert_subject_cn"] = subject_cn
                entry["cert_issuer"] = issuer_cn
                entry["cert_valid_from"] = _cert_dt(cert, "not_valid_before")
                entry["cert_valid_to"] = _cert_dt(cert, "not_valid_after")
                try:
                    entry["hostname_match"] = _hostname_matches(cert, host)
                except Exception:
                    entry["hostname_match"] = None
        except Exception as exc:  # 임베디드 기기의 비표준 TLS 스택이 흔함 — 관측 실패는 오류가 아님
            logger.info("tls_probe_failed host=%s port=%s reason=%s", host, port, type(exc).__name__)

        results.append(entry)
    return results


def _get_name_attr(name: x509.Name, oid) -> str | None:
    attrs = name.get_attributes_for_oid(oid)
    return attrs[0].value if attrs else None


def _cert_dt(cert: x509.Certificate, attr: str) -> str | None:
    # cryptography 42+는 not_valid_before_utc/not_valid_after_utc를 제공한다.
    utc_attr = attr + "_utc"
    dt = getattr(cert, utc_attr, None)
    if dt is None:
        dt = getattr(cert, attr, None)
        if dt is not None and dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat() if dt else None


def _hostname_matches(cert: x509.Certificate, host: str) -> bool | None:
    try:
        ssl.match_hostname  # type: ignore[attr-defined]
    except AttributeError:
        pass
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns_names = ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns_names = []
    if not dns_names:
        return None
    return host in dns_names


# ---------------------------------------------------------------------------
# 6. collect_auth_probe() — 동의 기반 능동/수동 인증 probe
# ---------------------------------------------------------------------------


def _passive_probe_summary(host: str, tcp_info: dict[int, dict[str, Any]]) -> str:
    if not tcp_info:
        return f"no open services observed on {host} for auth-relevant inference"
    parts = []
    for port, info in sorted(tcp_info.items()):
        name = info.get("name") or "unknown"
        product = info.get("product") or ""
        parts.append(f"port {port}/{name}{(' ' + product) if product else ''}: banner observed, no login attempted")
    return "; ".join(parts)


def collect_auth_probe(
    active_probing_consent: bool, host: str, tcp_info: dict[int, dict[str, Any]]
) -> dict[str, Any]:
    """동의 기반 인증 probe. AUTH_PROBE_ALLOWLIST는 의도적으로 비어 있다
    (plan.md 8-4, rpi_scanner.md 6번 섹션 참고) — active_probing_consent가
    True여도 실제 로그인 시도는 전혀 하지 않는다. method 필드는 요청받은
    그대로("active")를 정직하게 보고하고, raw_result에 그 사실을 명시한다.
    """
    passive_summary = mask_sensitive(_passive_probe_summary(host, tcp_info)) or ""

    if not active_probing_consent:
        return {"method": "passive", "raw_result": passive_summary}

    if not AUTH_PROBE_ALLOWLIST:
        raw = (
            "active probing consent was granted, but AUTH_PROBE_ALLOWLIST is "
            "intentionally empty pending explicit Orchestrator/user approval "
            "(plan.md item 8-4) — no login attempts were made. "
            "Passive observation only: " + passive_summary
        )
        return {"method": "active", "raw_result": raw}

    # 이 분기는 AUTH_PROBE_ALLOWLIST가 채워지기 전까지 절대 실행되지 않는다.
    # 향후 승인된 항목만 아래에서 소비한다 — active_probing_consent=False일
    # 때는 이 함수 자체가 위에서 이미 return해 절대 도달하지 않는다.
    attempts: list[str] = []
    for entry in AUTH_PROBE_ALLOWLIST:
        protocol = entry.get("protocol")
        max_attempts = entry.get("max_attempts", 0)
        attempts.append(f"{protocol}: allowlisted but not yet implemented (max_attempts={max_attempts})")
    return {"method": "active", "raw_result": "; ".join(attempts) or passive_summary}


# ---------------------------------------------------------------------------
# 7. build_device_result() — RpiDeviceResult(schemas.py 필드명과 정확히 일치)
# ---------------------------------------------------------------------------


def build_device_result(
    host: str,
    open_ports: list[int],
    detail: dict[str, Any],
    active_probing_consent: bool,
) -> dict[str, Any]:
    tcp_info: dict[int, dict[str, Any]] = detail.get("tcp", {}) or {}

    ports = [{"port": p, "protocol": "tcp", "state": "open"} for p in open_ports]

    services = []
    for port in open_ports:
        info = tcp_info.get(port, {}) or {}
        raw_banner = info.get("extrainfo") or None
        services.append(
            {
                "port": port,
                "service_name": info.get("name") or "unknown",
                "product": info.get("product") or None,
                "version": info.get("version") or None,
                "raw_banner": mask_sensitive(raw_banner),
            }
        )

    os_fingerprint, os_cpe = _extract_os_fingerprint(detail.get("os_matches", []))

    tls = collect_tls(host, tcp_info)

    nse_findings: list[str] = []
    for port, info in tcp_info.items():
        for script_id, output in (info.get("script") or {}).items():
            if script_id in NSE_ALLOWLIST:
                masked = mask_sensitive(f"{script_id}@{port}: {output}")
                if masked:
                    nse_findings.append(masked)

    auth_probe = collect_auth_probe(active_probing_consent, host, tcp_info)

    return {
        "ip": host,
        "mac": detail.get("mac"),
        "hostname": detail.get("hostname") or None,
        "ports": ports,
        "services": services,
        "os_fingerprint": os_fingerprint,
        "os_cpe": os_cpe,
        "tls": tls,
        "nse_findings": nse_findings,
        "auth_probe": auth_probe,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# 8. 파이프라인 오케스트레이션은 agent_server.py가 담당한다(각 단계 사이에
#    Backend로 stage progress를 보고해야 하므로, 여기서는 개별 함수만
#    제공하고 순서 조립은 agent_server.py의 _run_scan_background()가 한다).
# ---------------------------------------------------------------------------
