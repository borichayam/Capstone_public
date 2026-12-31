"""MAC/OUI, 관측정보 기반 제조사 식별 (analysis.md 5번 섹션).

원칙(analysis.md 5번, 다시 요약):
    - 단일 약한 근거만으로 제조사/제품을 확정하지 않는다.
    - Scanner가 전달한 문자열(TLS CN, os_fingerprint 등)을 사실로 재해석하지 않는다.
    - 식별 실패 시 값을 지어내지 않고 None(UNKNOWN)으로 남긴다.

이 모듈은 backend_api가 가정한 시그니처를 그대로 구현한다
(generated/api/dependencies.py::call_identify_device 참고):

    identify_device(device_info: DeviceInfo)
        -> tuple[vendor: str | None, model: str | None, firmware_version: str | None]
"""

from __future__ import annotations

import logging
import urllib.error
import urllib.request
from datetime import datetime, timezone

from generated.shared import db as data_db
from generated.shared.models import DeviceInfo

logger = logging.getLogger("safehome.analyzer")

# MAC OUI 조회 실패 시(네트워크 불가 등) 사용하는 아주 작은 로컬 폴백 표.
# 이건 "확정 데이터"가 아니라 흔한 임베디드/네트워크 장비 제조사 몇 개에 대한
# 최소 예시일 뿐이다 — 표에 없는 접두사는 절대 추측해서 채우지 않고 None으로
# 남긴다(존재하지 않는 매핑을 지어내지 않는다는 원칙).
_LOCAL_OUI_FALLBACK: dict[str, str] = {
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Trading Ltd",
    "E45F01": "Raspberry Pi Trading Ltd",
}

_OUI_LOOKUP_TIMEOUT_SECONDS = 3
_OUI_LOOKUP_URL = "https://api.macvendors.com/{mac}"


def _normalize_mac_prefix(mac: str) -> str:
    """"EC:B9:31:D3:82:FF" -> "ECB931" (mac_oui_cache.mac_prefix 포맷과 일치)."""
    hex_only = mac.replace(":", "").replace("-", "").upper()
    return hex_only[:6]


async def _lookup_oui_cache(conn, prefix: str) -> tuple[bool, str | None]:
    """캐시에 해당 prefix가 있으면 (True, vendor_or_None)을, 없으면 (False, None)."""
    cur = await conn.execute(
        "SELECT vendor_name FROM mac_oui_cache WHERE mac_prefix = ?", (prefix,)
    )
    row = await cur.fetchone()
    if row is None:
        return False, None
    return True, row["vendor_name"]


async def _store_oui_cache(conn, prefix: str, vendor: str | None) -> None:
    now = datetime.now(timezone.utc).isoformat()
    await conn.execute(
        "INSERT INTO mac_oui_cache (mac_prefix, vendor_name, looked_up_at) VALUES (?, ?, ?) "
        "ON CONFLICT(mac_prefix) DO UPDATE SET vendor_name = excluded.vendor_name, "
        "looked_up_at = excluded.looked_up_at",
        (prefix, vendor, now),
    )


def _query_oui_online(mac: str) -> tuple[bool, str | None]:
    """온라인 OUI 조회. Returns (reachable, vendor_or_None).

    reachable=False면 네트워크/서비스 자체에 도달하지 못한 것이고(캐시에
    기록하지 않아야 함 — 일시 장애일 수 있으므로 다음 조회 때 재시도 여지를
    남긴다), reachable=True인데 vendor=None이면 "조회는 됐지만 해당 벤더
    없음"이 확정된 것이다(404 등 — 이 경우는 캐시에 None으로 저장해도 된다).
    """
    try:
        req = urllib.request.Request(
            _OUI_LOOKUP_URL.format(mac=mac), headers={"User-Agent": "SafeHome-Analysis/1.0"}
        )
        with urllib.request.urlopen(req, timeout=_OUI_LOOKUP_TIMEOUT_SECONDS) as resp:
            if resp.status == 200:
                vendor = resp.read().decode("utf-8", errors="ignore").strip()
                return True, (vendor or None)
            return True, None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return True, None  # 조회는 됐지만 등록된 벤더 없음(확정)
        logger.info("OUI lookup HTTP error %s (treated as unreachable, not cached)", exc.code)
        return False, None
    except Exception as exc:  # noqa: BLE001 - 네트워크 예외는 모두 "도달 불가"로 처리
        logger.info("OUI lookup unreachable: %s", exc)
        return False, None


async def _resolve_vendor_by_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    prefix = _normalize_mac_prefix(mac)
    if len(prefix) < 6:
        return None

    async with data_db.get_connection() as conn:
        hit, cached_vendor = await _lookup_oui_cache(conn, prefix)
        if hit:
            return cached_vendor

        if prefix in _LOCAL_OUI_FALLBACK:
            vendor = _LOCAL_OUI_FALLBACK[prefix]
            async with data_db.transaction(conn):
                await _store_oui_cache(conn, prefix, vendor)
            return vendor

        reachable, vendor = _query_oui_online(_format_mac_for_api(mac))
        if reachable:
            async with data_db.transaction(conn):
                await _store_oui_cache(conn, prefix, vendor)
            return vendor

        # 도달 불가(네트워크 차단 등) — 캐시에 기록하지 않고 이번 호출만 None
        # 반환한다. "조회 실패"와 "조회했지만 벤더 없음"을 같은 상태로 만들지
        # 않는다(analysis.md 6번 섹션의 CVE 원칙과 동일한 정신을 벤더 조회에도
        # 적용한 것 — 이 프로젝트 실행 환경은 외부망 접근이 막혀 있을 수 있다).
        return None


def _format_mac_for_api(mac: str) -> str:
    hex_only = mac.replace(":", "").replace("-", "").upper()
    return ":".join(hex_only[i : i + 2] for i in range(0, len(hex_only), 2))


def _vendor_from_tls_cert(device_info: DeviceInfo) -> str | None:
    """TLS 인증서 Subject/Issuer의 organizationName을 아주 제한적으로만 신뢰한다.

    자체 서명 인증서(issuer == subject)는 누구나 임의 이름으로 만들 수 있는
    값이라 "단일 약한 근거"에 해당한다 — 이 경우 벤더로 채택하지 않는다(None).
    CA가 발급한 인증서(issuer != subject)의 organizationName만 벤더 후보로
    인정하되, 여전히 다른 신호(MAC OUI)로 재확정한 값을 우선한다.
    """
    for tls in device_info.tls:
        if not tls.cert_subject_cn or not tls.cert_issuer:
            continue
        if tls.cert_subject_cn.strip().lower() == tls.cert_issuer.strip().lower():
            continue  # 자체 서명 — 신뢰하지 않음
        return tls.cert_issuer
    return None


async def identify_device(
    device_info: DeviceInfo,
) -> tuple[str | None, str | None, str | None]:
    """(vendor, model, firmware_version)을 반환한다. 확인 안 되면 None.

    우선순위: MAC OUI(하드웨어 제조사 등록 정보, 가장 신뢰할 수 있는 단일
    근거) > CA 발급 TLS 인증서의 organizationName. 그 외 근거(hostname,
    os_fingerprint 자유 텍스트 등)는 그 자체로는 제조사를 확정하기에 너무
    약하므로 사용하지 않는다.

    model/firmware_version은 이 스캔 데이터(포트/서비스/OS 지문)만으로는
    신뢰성 있게 특정할 방법이 없는 경우가 대부분이라, 명확한 근거가 없으면
    항상 None을 반환한다 — 지어내지 않는다.
    """
    vendor = await _resolve_vendor_by_mac(device_info.mac)
    if vendor is None:
        vendor = _vendor_from_tls_cert(device_info)

    # model/firmware_version: 현재 관측값 구조(DeviceInfo)에는 기기 모델명이나
    # 펌웨어 버전을 직접 담는 필드가 없다(서비스 product/version은 "그 서비스
    # 소프트웨어"의 버전이지 "기기 펌웨어" 버전이 아니다 — 예: OpenSSH 10.0p2는
    # SSH 데몬 버전이지 라우터 펌웨어 버전이 아니다). 착각해서 채우지 않는다.
    model: str | None = None
    firmware_version: str | None = None

    return vendor, model, firmware_version
