# DRAFT v1 -- pending Orchestrator/user review, see plan.md 8-3
"""8개 Risk Category 가중치와 risk_level cutoff — analysis Agent가 확정한 초안.

plan.md 8-3(UNRESOLVED)이 명시하듯, `risk_score` 최대값 9.60과 CVSS 4.0 기준
외에는 어떤 문서에도 항목별 가중치/등급 cutoff 수치가 없었다. plan.md 8-3 본문이
"analysis Agent가 최초 구현 시 scoring_rules.py에 초안 수치를 만들고 그 근거를
문서화한 뒤 Orchestrator 승인을 받는 절차로 진행할 것을 권고"했으므로, 이 파일이
그 초안이다. `SCORING_RULE_VERSION`(RiskItemResult.scoring_rule_version)과
`RISK_CALCULATION_VERSION`(AnalysisResult.risk_calculation_version)을 "draft-v1"로
못 박아 두고, 이후 가중치가 바뀌면 이 버전 문자열만 올리고 과거 계산값은 그대로
보존한다(과거 결과와 현재 상태를 섞지 않는다는 CLAUDE.md 10번 원칙과 동일).

## RiskItemResult.raw_value의 의미

models.py에 이미 고정되어 있듯, 8개 항목 각각의 raw_value는 {0, 0.5, 1} 중 하나다.

    0   = 이 항목에서 위험 징후가 관측되지 않았다(confidence로 "확신 정도"는 별도 표현)
    0.5 = 중간 수준 위험(부분적 노출, 불확실하지만 무시할 수 없는 근거, 내부 모순 등)
    1   = 명확한 위험이 직접 관측되었거나 강하게 뒷받침된다

raw_value는 "위험 크기의 최선 추정치"이고 confidence는 "그 추정을 얼마나
확신하는지"이며, 이 둘은 서로 다른 축이다. 근거가 전혀 없을 때 raw_value를
인위적으로 0.5로 끌어올려 "모르면 무조건 위험"으로 처리하지 않는다 — 그건
반대 방향의 조작(존재하지 않는 위험을 만들어내는 것)이다. 대신 confidence를
정직하게 UNKNOWN으로 남겨서 "raw_value=0이지만 확인된 안전이 아니다"라는 사실을
그대로 보존한다. 이 값을 화면에서 "안전"으로 표시하지 않는 것은 이 값을 소비하는
쪽(backend_api/guide/frontend)의 책임이며(AGENTS.md 3번/CLAUDE.md 10번), analysis는
confidence를 흐리지 않는 것으로 자신의 몫을 다한다.

## 가중치 선정 근거

8개 항목의 raw_value=1(전부 최댓값)일 때 가중합이 정확히 9.60이 되도록 아래처럼
배분한다. 근거는 "이 항목이 실제로 기기가 침해당하는 경로에 얼마나 직접적으로
연결되는가"를 기준으로 한다 — 순수 감(感)이 아니라, 항목 간 상대적 우선순위를
설명 가능한 형태로 남기는 것이 이 초안의 목적이다(Orchestrator가 다르게 판단하면
이 표와 아래 WEIGHTS만 교체하면 되도록 설계했다).

| # | 항목                     | 가중치 | 근거 |
|---|--------------------------|--------|------|
| 1 | 안전한 통신 프로토콜     | 1.20   | 평문 프로토콜은 통신 내용 전체(자격증명 포함)를 도청에 노출시키는 광범위한 위험이다 |
| 2 | 불필요한 서비스 포트     | 1.00   | 공격 표면을 넓히지만, 그 자체로 즉시 침해로 이어지지는 않는 간접 위험이다 |
| 3 | 취약한 인증정보          | 1.60   | 기본/취약 계정은 IoT 기기가 실제로 장악당하는 가장 흔한 단일 경로(Mirai류 사례)다 |
| 4 | TLS 버전                 | 0.80   | 중요하지만 1/5번과 "HTTPS 미사용"이라는 근본 원인을 공유하는 경우가 많아(plan.md 5-2) 중복 반영을 피하려 상대적으로 낮게 배분했다 |
| 5 | 인증서 유효성/신뢰성     | 0.80   | 4번과 동일한 이유 — 근본 원인 공유 그룹, 단 자체 서명/비정상 유효기간처럼 그 자체로 명백한 관측 사실은 raw_value/severity에서 충분히 반영된다 |
| 6 | CVE/CVSS(4.0 기준)       | 2.00   | 실제로 공개된 악용 가능한 취약점은 "잠재적 위험"이 아니라 "구체적으로 증명된 위험"이므로 8개 항목 중 최고 가중치를 부여한다 |
| 7 | 소프트웨어 업데이트      | 1.20   | 업데이트가 안 되는 기기는 비공개 취약점이 누적될 가능성이 매우 높은 선행지표다 |
| 8 | EOL                      | 1.00   | 장기적 위험(향후 패치 자체가 불가능)이지만 7번과 상관관계가 높아 중복을 고려해 7번보다 낮게 배분했다 |

합계: 1.20+1.00+1.60+0.80+0.80+2.00+1.20+1.00 = **9.60**

## Risk Level cutoff

가중합 `risk_score`(0~9.60)를 4구간으로 나눈다. 25%/50%/75% 지점을 기본 경계로
삼되, 아래 "심각도 override"로 보정한다(순수 가중합만으로는 "매우 심각한 개별
항목 1개"가 다른 항목들의 raw_value=0에 희석되어 낮은 등급으로 나올 수 있다는
구조적 약점이 있기 때문 — 예: CVE 항목만 raw_value=1이고 나머지 7개가 전부 0이면
2.00/9.60 = 20.8%로 LOW 구간에 들어간다. 확인된 CVE나 확인된 취약 인증정보 같은
"단독으로도 이미 심각한" 항목은 override로 최소 등급을 보장한다).

| risk_level | 가중합 구간(원본, 0~9.60) | 비율 |
|---|---|---|
| LOW      | score < 2.40           | < 25%     |
| MEDIUM   | 2.40 <= score < 4.80   | 25%~50%   |
| HIGH     | 4.80 <= score < 7.20   | 50%~75%   |
| CRITICAL | score >= 7.20          | >= 75%    |

### 심각도 override(구조적 희석 방지)

- 항목 6(CVE/CVSS)의 raw_value == 1 → risk_level을 최소 CRITICAL로 올린다.
  (CVSS 4.0 기준 HIGH/CRITICAL 대역의 CVE가 실제 매칭됐다는 뜻이므로, 다른
  항목이 전부 양호해도 "이미 공개된 고위험 취약점이 있는 기기"를 LOW/MEDIUM으로
  보여줄 수 없다.)
- 항목 3(취약한 인증정보)의 raw_value == 1 AND confidence == CONFIRMED
  → risk_level을 최소 HIGH로 올린다.
  (능동 Probe로 실제 기본/취약 계정 로그인이 확인된 경우에만 적용 — 수동
  추론(LIKELY)만으로는 override하지 않는다. 추론만으로 등급을 강제로
  올리는 것은 "LIKELY를 CONFIRMED로 승격"하는 것과 실질적으로 같은 문제이기
  때문이다.)

이 override는 가중합 자체를 바꾸지 않는다 — `risk_score` 필드는 항상 순수
가중합 값 그대로이고, override는 `risk_level` 산정에만 적용된다(원본 점수와
등급 판정 로직을 분리해서, 이후 override 규칙이 바뀌어도 과거 risk_score의
의미가 바뀌지 않게 하기 위함).
"""

from __future__ import annotations

from generated.shared.models import Confidence, RiskLevel

# ---------------------------------------------------------------------------
# 버전 문자열 — 가중치/등급 규칙이 바뀌면 이 값만 올린다. 과거 저장된
# risk_items.scoring_rule_version / risk_assessments.risk_calculation_version
# 은 그대로 유지되므로 과거 결과가 새 규칙으로 재해석되지 않는다.
# ---------------------------------------------------------------------------

SCORING_RULE_VERSION = "draft-v1"
RISK_CALCULATION_VERSION = "draft-v1"

# 8개 항목 가중치 (합계 9.60)
WEIGHTS: dict[int, float] = {
    1: 1.20,  # 안전한 통신 프로토콜
    2: 1.00,  # 불필요한 서비스 포트
    3: 1.60,  # 취약한 인증정보
    4: 0.80,  # TLS 버전
    5: 0.80,  # 인증서 유효성/신뢰성
    6: 2.00,  # CVE/CVSS
    7: 1.20,  # 소프트웨어 업데이트
    8: 1.00,  # EOL
}

RAW_VALUE_MAX = 9.60  # 검증용 상수. sum(WEIGHTS.values()) 와 일치해야 한다.

# Risk Level cutoff (원본 0~9.60 구간)
_LOW_MAX = 2.40      # < 2.40 -> LOW
_MEDIUM_MAX = 4.80    # < 4.80 -> MEDIUM
_HIGH_MAX = 7.20      # < 7.20 -> HIGH, 그 이상 -> CRITICAL

# CVSS 4.0 정성 등급 구간(NVD가 CVSS 3.x와 동일하게 재사용하는 기준) —
# item 6의 raw_value를 CVSS 점수로부터 계산할 때 사용한다.
CVSS_HIGH_THRESHOLD = 7.0     # >= 7.0 (High/Critical) -> raw_value 1
CVSS_MEDIUM_THRESHOLD = 4.0   # >= 4.0 (Medium) -> raw_value 0.5


def compute_weighted_score(raw_values: dict[int, float]) -> float:
    """8개 item_number -> raw_value 매핑을 받아 가중합을 계산한다.

    누락된 item_number는 0으로 취급하지 않고 KeyError를 낸다 — 8개 전부
    채점되지 않은 상태로 조용히 넘어가는 것을 막기 위함이다(완료 조건:
    "8개 RiskItemResult가 생성된다").
    """
    missing = set(WEIGHTS) - set(raw_values)
    if missing:
        raise ValueError(f"missing raw_value for item_number(s): {sorted(missing)}")
    return round(sum(WEIGHTS[n] * raw_values[n] for n in WEIGHTS), 4)


def compute_risk_level(
    risk_score: float,
    raw_values: dict[int, float],
    confidences: dict[int, Confidence],
) -> RiskLevel:
    """가중합 기반 등급 + 심각도 override(위 docstring 참고)를 적용한다."""
    if risk_score < _LOW_MAX:
        level = RiskLevel.LOW
    elif risk_score < _MEDIUM_MAX:
        level = RiskLevel.MEDIUM
    elif risk_score < _HIGH_MAX:
        level = RiskLevel.HIGH
    else:
        level = RiskLevel.CRITICAL

    _order = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]

    def _floor(level: RiskLevel, minimum: RiskLevel) -> RiskLevel:
        return minimum if _order.index(minimum) > _order.index(level) else level

    if raw_values.get(6) == 1:
        level = _floor(level, RiskLevel.CRITICAL)
    if raw_values.get(3) == 1 and confidences.get(3) == Confidence.CONFIRMED:
        level = _floor(level, RiskLevel.HIGH)

    return level


def severity_for_raw_value(raw_value: float, *, item_number: int, confidence: Confidence) -> RiskLevel:
    """개별 SecurityIssue.severity를 raw_value로부터 정한다.

    RiskItemResult(항목 채점)와 SecurityIssue.severity(개별 문제 심각도)는
    서로 다른 축이지만(analysis.md 10번), 초안에서는 raw_value를 기반으로
    합리적인 기본 매핑을 제공한다.

    - raw_value == 1.0 -> HIGH (단, item 6은 CVE 자체가 이미 CVSS
      HIGH/CRITICAL 대역이라는 뜻이므로 CRITICAL, item 3은 CONFIRMED일
      때만 CRITICAL로 올린다 — 위 risk_level override와 동일한 논리)
    - raw_value == 0.5 -> MEDIUM
    - raw_value == 0.0 -> 이 함수를 호출할 필요가 없다(SecurityIssue를
      만들지 않는다) — 호출되면 LOW를 반환한다(방어적 기본값)
    """
    if raw_value >= 1.0:
        if item_number == 6:
            return RiskLevel.CRITICAL
        if item_number == 3 and confidence == Confidence.CONFIRMED:
            return RiskLevel.CRITICAL
        return RiskLevel.HIGH
    if raw_value >= 0.5:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


assert abs(sum(WEIGHTS.values()) - RAW_VALUE_MAX) < 1e-9, "WEIGHTS must sum to 9.60"
