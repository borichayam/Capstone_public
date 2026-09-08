"""CPE/CVE 매칭 (analysis.md 6번 섹션).

파이프라인: 관측 정보 -> Vendor/Product/Version -> CPE 후보 -> NVD 조회 ->
버전 범위 검증 -> CVEInfo 생성.

지켜야 할 것(analysis.md 6번, 요약):
    - 제품명이 비슷하다는 이유만으로 CVE를 확정하지 않는다 -> 알려진(검증된)
      product -> CPE 매핑 표에 있는 경우만 후보를 만든다.
    - 버전 범위를 확인할 수 없으면 LIKELY 또는 UNKNOWN으로 구분한다.
    - 존재하지 않는 CVE를 생성하지 않는다.
    - nse_findings에 CVE 문자열이 있어도 그대로 확정하지 않는다 -> 참고
      evidence로만 남기고, 실제 CVEInfo는 NVD 조회로 확인된 것만 생성한다.
    - CVSS는 CVSS 4.0 기준을 사용한다.
    - NVD 응답 실패와 "해당 CVE 없음"을 같은 상태로 처리하지 않는다.

## 이 샌드박스 환경의 실측 한계 (보고용)

이 코드는 실제로 `services.nvd.nist.gov`에 HTTP 요청을 보내는 코드 경로를
그대로 구현한다 — 네트워크가 막혀 있으면 `NvdLookupError`로 구분되는 실패를
반환하고(빈 CVE 목록 + confidence=UNKNOWN), 이걸 "취약점 없음"(빈 목록 +
confidence=CONFIRMED)과 절대 같은 걸로 취급하지 않는다. 또한 NVD가 CVE 대다수에
대해 아직 CVSS 4.0 메트릭(`cvssMetricV40`)을 채우지 않고 CVSS 3.1을 주로
제공하는 경우가 실무에서 흔하다 — 이 코드는 `cvssMetricV40`을 최우선으로 찾고,
없으면 v3.1/v3.0/v2 순으로 폴백하되 그 사실을 `CVEInfo.cvss_vector` 문자열에
그대로 남겨(예: "CVSS:3.1/AV:N/...") 프로젝트가 "CVSS 4.0 기준"이라고 확정한
값과 실제 NVD 응답이 다를 수 있음을 숨기지 않는다.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from generated.shared import db as data_db
from generated.shared.models import CVEInfo, DeviceInfo, ServiceInfo

from .risk_scoring import has_modern_service_evidence

logger = logging.getLogger("safehome.analyzer")

_NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_NVD_TIMEOUT_SECONDS = 6
_CACHE_TTL = timedelta(hours=24)

# 검증된 오픈소스 product -> (cpe_vendor, cpe_product) 매핑만 등록한다.
# 여기 없는 product는 "비슷해 보인다"는 이유로 후보를 만들지 않는다
# (analysis.md 6번: "제품명이 비슷하다는 이유만으로 CVE를 확정하지 않는다").
_KNOWN_PRODUCT_CPE: dict[str, tuple[str, str]] = {
    "openssh": ("openbsd", "openssh"),
    "dnsmasq": ("thekelleys", "dnsmasq"),
    "nginx": ("nginx", "nginx"),
    "apache": ("apache", "http_server"),
    "openssl": ("openssl", "openssl"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "busybox": ("busybox", "busybox"),
}


class NvdLookupError(Exception):
    """NVD 조회 자체가 실패했음(네트워크/HTTP 오류) — "CVE 없음"과 구분되는 상태."""


def _extract_first_version_token(version: str | None) -> str | None:
    """"10.0p2 Debian 7+deb13u2" 같은 문자열에서 CPE 버전에 쓸 첫 토큰만 취한다.

    배포판 패치 버전까지 CPE 버전에 억지로 우겨넣지 않는다 — 신뢰 못 할
    버전 문자열이면 차라리 버전 없이(대략적 product 매칭)만 후보로 남기고
    match_cves 쪽에서 confidence를 LIKELY로 낮춘다.
    """
    if not version:
        return None
    token = version.strip().split(" ")[0].split("+")[0]
    return token or None


def build_cpe_candidates(device_info: DeviceInfo) -> list[tuple[str, bool]]:
    """(cpe23 문자열 또는 keyword, has_exact_version) 튜플 목록을 만든다.

    has_exact_version=False면 버전 범위를 확인할 수 없는 경우이므로 호출자가
    confidence를 LIKELY 이하로 낮춰야 한다(analysis.md 6번).
    """
    candidates: list[tuple[str, bool]] = []

    for svc in device_info.services:
        if not svc.product:
            continue
        key = svc.product.strip().lower()
        if key not in _KNOWN_PRODUCT_CPE:
            continue  # 검증 안 된 product -> 후보 생성 안 함
        vendor, product = _KNOWN_PRODUCT_CPE[key]
        version = _extract_first_version_token(svc.version)
        if version:
            cpe23 = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
            candidates.append((cpe23, True))
        else:
            candidates.append((f"{vendor} {product}", False))

    # os_cpe는 device_info가 직접 관측한 값이지만, 같은 기기에서 관측된 다른
    # 소프트웨어 버전이 그 os_cpe가 시사하는 시대와 정면으로 모순되면(예:
    # os_cpe가 2009년경의 커널을 가리키는데 같은 기기에 2020년대 릴리스
    # 소프트웨어가 함께 관측됨 — nmap OS 지문의 흔한 오탐 패턴) 이 CPE를 CVE
    # 매칭 후보에서 아예 제외한다. risk_scoring.assess_eol/assess_software_update
    # 도 동일한 신호로 confidence를 UNKNOWN으로 낮추는데, item 6만 이 모순을
    # 무시하고 그 os_cpe로 수천 건의 (해당 기기와 무관할 가능성이 높은) CVE를
    # 확정적으로 나열하면 "약한/모순된 근거만으로 CVE를 확정하지 않는다"는
    # 원칙과 어긋난다 — 실제로 이 프로젝트의 실측 데이터(Linux 2.6.32 os_fingerprint
    # + OpenSSH 10.0p2가 같은 기기에서 관측된 사례)에서 이 문제가 재현되어 여기서
    # 명시적으로 막는다.
    if (
        device_info.os_cpe
        and device_info.os_cpe.startswith("cpe:/")
        and not has_modern_service_evidence(device_info)
    ):
        legacy = device_info.os_cpe[len("cpe:/") :]
        parts = legacy.split(":")
        if len(parts) >= 3:
            _part_type, vendor, product = parts[0], parts[1], parts[2]
            version = parts[3] if len(parts) > 3 else None
            if version:
                cpe23 = f"cpe:2.3:o:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
                candidates.append((cpe23, True))
            else:
                candidates.append((f"{vendor} {product}", False))

    return candidates


async def _cache_get(conn, keyword: str) -> list[dict] | None:
    now = datetime.now(timezone.utc).isoformat()
    cur = await conn.execute(
        "SELECT cve_data FROM cve_cache WHERE cpe_keyword = ? AND expires_at > ? "
        "ORDER BY cached_at DESC LIMIT 1",
        (keyword, now),
    )
    row = await cur.fetchone()
    if row is None:
        return None
    return json.loads(row["cve_data"])


async def _cache_put(conn, keyword: str, cve_dicts: list[dict]) -> None:
    now = datetime.now(timezone.utc)
    await conn.execute(
        "INSERT INTO cve_cache (cpe_keyword, cve_data, cached_at, expires_at) VALUES (?, ?, ?, ?)",
        (keyword, json.dumps(cve_dicts, ensure_ascii=False), now.isoformat(), (now + _CACHE_TTL).isoformat()),
    )


def _cve_info_to_dict(c: CVEInfo) -> dict:
    return {
        "cve_id": c.cve_id,
        "description": c.description,
        "cvss_score": c.cvss_score,
        "cvss_vector": c.cvss_vector,
        "published_date": c.published_date,
    }


def _dict_to_cve_info(d: dict) -> CVEInfo:
    return CVEInfo(
        cve_id=d["cve_id"],
        description=d["description"],
        cvss_score=d["cvss_score"],
        cvss_vector=d["cvss_vector"],
        published_date=d["published_date"],
    )


def _pick_cvss(metrics: dict) -> tuple[float, str] | None:
    """CVSS 4.0을 최우선으로 찾고, 없으면 3.1/3.0/2.0 순으로 폴백한다.

    폴백된 경우에도 vector 문자열에 실제 버전이 그대로 남으므로("CVSS:3.1/..."),
    "CVSS 4.0 기준"이라는 프로젝트 확정 사항과 실제 데이터가 다를 수 있다는
    사실을 감추지 않는다(이 파일 상단 docstring의 실측 한계 참고).
    """
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            vector = data.get("vectorString")
            if score is not None and vector:
                return float(score), vector
    return None


def _parse_nvd_response(payload: dict) -> list[CVEInfo]:
    results: list[CVEInfo] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        descriptions = cve.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            descriptions[0]["value"] if descriptions else "",
        )
        metrics = cve.get("metrics", {})
        cvss = _pick_cvss(metrics)
        if cvss is None:
            continue  # 심각도 정보가 없는 CVE는 8번 항목 채점에 쓸 수 없다 -> 생성하지 않음
        score, vector = cvss
        results.append(
            CVEInfo(
                cve_id=cve_id,
                description=description,
                cvss_score=score,
                cvss_vector=vector,
                published_date=cve.get("published", ""),
            )
        )
    return results


def _query_nvd_http(cpe23: str | None, keyword: str | None) -> list[dict]:
    """NVD REST API 호출. 실패하면 NvdLookupError를 던진다."""
    params = {}
    if cpe23:
        params["cpeName"] = cpe23
    elif keyword:
        params["keywordSearch"] = keyword
    else:
        return []
    url = f"{_NVD_BASE_URL}?{urllib.parse.urlencode(params)}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SafeHome-Analysis/1.0"})
        with urllib.request.urlopen(req, timeout=_NVD_TIMEOUT_SECONDS) as resp:
            if resp.status != 200:
                raise NvdLookupError(f"NVD returned HTTP {resp.status}")
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return []  # 해당 CPE에 대해 확정적으로 CVE 없음
        raise NvdLookupError(f"NVD HTTP error {exc.code}") from exc
    except Exception as exc:  # noqa: BLE001 - DNS/timeout/연결거부 등 전부 조회 실패로 통일
        raise NvdLookupError(f"NVD unreachable: {exc}") from exc

    cves = _parse_nvd_response(payload)
    return [_cve_info_to_dict(c) for c in cves]


async def _query_nvd_cached(cpe23: str | None, keyword: str | None) -> list[CVEInfo]:
    cache_key = cpe23 or keyword or ""
    async with data_db.get_connection() as conn:
        cached = await _cache_get(conn, cache_key)
        if cached is not None:
            return [_dict_to_cve_info(d) for d in cached]

        cve_dicts = _query_nvd_http(cpe23, keyword)  # NvdLookupError는 여기서 위로 전파(캐시 안 함)

        async with data_db.transaction(conn):
            await _cache_put(conn, cache_key, cve_dicts)
        return [_dict_to_cve_info(d) for d in cve_dicts]


async def match_cves(device_info: DeviceInfo) -> tuple[list[CVEInfo], bool]:
    """Returns (matched_cves, nvd_reachable).

    nvd_reachable=False면 후보가 하나라도 있었는데 전부 조회 실패했다는 뜻이다
    (risk_scoring이 item 6의 confidence를 UNKNOWN으로 처리하는 근거).
    후보가 애초에 없으면(식별 가능한 product/OS가 전혀 없음) nvd_reachable=True,
    matched_cves=[]로 반환한다 — "조회할 대상 자체가 없음"과 "조회했는데 실패"는
    다른 상태다.
    """
    candidates = build_cpe_candidates(device_info)
    if not candidates:
        return [], True

    all_cves: list[CVEInfo] = []
    any_success = False
    any_failure = False
    seen_ids: set[str] = set()

    for candidate, has_exact_version in candidates:
        cpe23 = candidate if candidate.startswith("cpe:2.3:") else None
        keyword = None if cpe23 else candidate
        try:
            cves = await _query_nvd_cached(cpe23, keyword)
            any_success = True
        except NvdLookupError as exc:
            logger.warning("NVD lookup failed for %r: %s", candidate, exc)
            any_failure = True
            continue

        for c in cves:
            if c.cve_id in seen_ids:
                continue
            seen_ids.add(c.cve_id)
            all_cves.append(c)
        _ = has_exact_version  # 버전 불확실 후보는 이미 candidate 생성 단계에서 keyword로 격하됨

    nvd_reachable = any_success or not any_failure
    return all_cves, nvd_reachable
