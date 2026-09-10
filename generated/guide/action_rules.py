"""Issue 유형별(8항목) 조치 규칙 카탈로그 — 규칙 기반, LLM 미사용.

CLAUDE.md 9번 섹션과 analysis의 `scoring_rules.py`가 고정한 8개 채점 항목
(item_number 1~8)을 기준으로 한다. `SecurityIssue.item_number`는 analysis가
이 8개 중 하나로만 채우므로(models.py, scoring_rules.py WEIGHTS 참고), 이 8개는
guide.md 6번 섹션이 말하는 "정확히 일치하는 Guide Rule"로 취급한다. 그 밖의
item_number(방어적으로만 존재해야 함)는 `action_plan.py`의 Generic Guide로
떨어진다(원본 명세 GUIDE-03).

여기 있는 조치 문구는 모두 "기기의 관리 앱/웹 관리 페이지에서 확인" 수준의
일반 절차이며, 검증되지 않은 특정 메뉴 경로(예: "설정 -> 보안 -> TLS ->
TLS 1.2 선택")를 지어내지 않는다(guide.md 7번 섹션).

1/4/5번 항목(안전한 통신 프로토콜 / TLS 버전 / 인증서 유효성·신뢰성)은 HTTPS
미사용이라는 근본 원인을 공유할 수 있다(CLAUDE.md 9번 섹션, plan.md 5-3).
`root_cause_group`이 같은 항목들은 `action_plan.py`가 하나의 Action Plan으로
묶어 안내한다 — 이건 표현상의 묶음일 뿐, SecurityIssue 자체를 병합하지 않는다.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class StepTemplate:
    """ActionStep 하나의 틀. 실제 issue_id/step_order/priority는 action_plan.py가 채운다."""

    title: str
    description: str
    estimated_minutes: int | None
    difficulty: str | None  # "쉬움" | "보통" | "어려움"
    warning: str | None = None  # 위험 작업 경고(있으면 description 뒤에 덧붙인다)


@dataclass(frozen=True)
class IssueRule:
    item_number: int
    root_cause_group: str | None
    steps: tuple[StepTemplate, ...]
    expected_effect: str  # Re-scan 단계 설명에 포함할 예상 개선 효과 문구


# root_cause_group 키: 이 그룹에 속한 item_number들(action_plan.py가 참조)
HTTPS_ROOT_CAUSE_GROUP = "https_root_cause"
ROOT_CAUSE_GROUPS: dict[str, tuple[int, ...]] = {
    HTTPS_ROOT_CAUSE_GROUP: (1, 4, 5),
}


_GENERIC_CHECK_STEP = StepTemplate(
    title="기기의 관리 앱 또는 웹 관리 페이지 확인",
    description=(
        "기기의 관리 앱 또는 웹 관리 페이지에서 이 문제와 관련된 설정을 확인하세요. "
        "정확한 메뉴 이름과 위치는 기기마다 다를 수 있으니, 화면에 보이는 '보안', "
        "'네트워크', '업데이트' 계열의 메뉴를 살펴보세요."
    ),
    estimated_minutes=10,
    difficulty="보통",
)

_MANUFACTURER_DOC_STEP = StepTemplate(
    title="제조사 공식 문서 확인",
    description=(
        "기기 제조사의 공식 웹사이트, 사용자 설명서, 또는 고객지원 페이지에서 "
        "보안 설정 방법이나 업데이트 안내를 확인하세요."
    ),
    estimated_minutes=10,
    difficulty="쉬움",
)


ISSUE_RULES: dict[int, IssueRule] = {
    1: IssueRule(
        item_number=1,
        root_cause_group=HTTPS_ROOT_CAUSE_GROUP,
        steps=(
            StepTemplate(
                title="관리 페이지/앱 접속 주소가 암호화되어 있는지 확인",
                description=(
                    "기기를 관리하는 웹 페이지 주소나 전용 앱의 연결 방식을 확인하세요. "
                    "주소가 http://로 시작한다면(https://가 아니라면) 암호화되지 않은 평문 "
                    "통신을 사용하고 있는 것입니다."
                ),
                estimated_minutes=5,
                difficulty="쉬움",
            ),
            StepTemplate(
                title="암호화 연결(HTTPS/TLS) 지원 여부 확인",
                description=(
                    "기기의 관리 앱, 웹 관리 페이지, 또는 제조사 공식 문서에서 HTTPS(TLS/SSL) "
                    "접속을 지원하는지 확인하세요. 지원한다면 https:// 주소로 접속하거나 "
                    "관련 설정을 켜세요."
                ),
                estimated_minutes=10,
                difficulty="보통",
            ),
            StepTemplate(
                title="펌웨어를 최신 버전으로 업데이트",
                description=(
                    "지금 HTTPS를 지원하지 않는다면 최신 펌웨어에서 지원이 추가되었을 수 "
                    "있습니다. 기기 관리 앱/웹 페이지에서 펌웨어 업데이트 메뉴를 확인하고, "
                    "최신 버전이 있다면 적용하세요."
                ),
                estimated_minutes=15,
                difficulty="보통",
                warning=(
                    "펌웨어 업데이트 중에는 기기의 전원을 끄거나 네트워크 연결을 끊지 마세요. "
                    "가능하다면 업데이트 전에 현재 설정을 백업해두는 것을 권장합니다."
                ),
            ),
        ),
        expected_effect=(
            "암호화된 통신(HTTPS/TLS)이 적용되면 로그인 정보를 포함한 통신 내용이 "
            "도청되거나 조작될 위험이 크게 줄어듭니다."
        ),
    ),
    2: IssueRule(
        item_number=2,
        root_cause_group=None,
        steps=(
            StepTemplate(
                title="열려 있는 불필요한 서비스/포트 확인",
                description=(
                    "SafeHome이 발견한 서비스/포트 정보를 확인하고, 실제로 사용하지 않는 "
                    "기능인지 판단하세요. (예: 원격 접속용 Telnet/FTP처럼 오래되고 암호화되지 "
                    "않은 서비스가 켜져 있는 경우가 흔합니다.)"
                ),
                estimated_minutes=10,
                difficulty="보통",
            ),
            StepTemplate(
                title="사용하지 않는 서비스 비활성화",
                description=(
                    "기기의 관리 앱 또는 웹 관리 페이지에서 사용하지 않는 서비스나 원격 접속 "
                    "기능을 찾아 꺼주세요."
                ),
                estimated_minutes=10,
                difficulty="보통",
                warning=(
                    "서비스를 비활성화하기 전에 그 기능을 실제로 사용하고 있지 않은지 먼저 "
                    "확인하세요. 다른 앱이나 자동화(스마트홈 연동 등)가 그 서비스에 의존하고 "
                    "있을 수 있습니다. 확실하지 않다면 먼저 현재 설정을 기록해두고 진행하세요."
                ),
            ),
            StepTemplate(
                title="공유기에서 외부 노출 여부 확인",
                description=(
                    "가정용 공유기(라우터)의 포트포워딩/DMZ 설정에 이 기기가 등록되어 있는지 "
                    "확인하세요. 외부 인터넷에서 이 서비스에 접속할 수 있도록 열려 있다면, "
                    "정말 필요한 경우가 아니라면 해제하는 것이 안전합니다."
                ),
                estimated_minutes=10,
                difficulty="보통",
            ),
        ),
        expected_effect="불필요하게 열려 있던 서비스가 정리되면 공격자가 시도할 수 있는 경로(공격 표면)가 줄어듭니다.",
    ),
    3: IssueRule(
        item_number=3,
        root_cause_group=None,
        steps=(
            StepTemplate(
                title="현재 계정/비밀번호가 기본값이거나 추측하기 쉬운지 확인",
                description=(
                    "기기 구매 시 제공된 기본 계정(admin/admin, admin/공백 등)을 그대로 쓰고 "
                    "있는지, 또는 짧고 단순한 비밀번호를 쓰고 있는지 확인하세요."
                ),
                estimated_minutes=5,
                difficulty="쉬움",
            ),
            StepTemplate(
                title="강력한 고유 비밀번호로 변경",
                description=(
                    "기기의 관리 앱 또는 웹 관리 페이지에서 비밀번호 변경 메뉴를 찾아, 다른 "
                    "곳에서 쓰지 않는 충분히 길고 예측하기 어려운 비밀번호로 바꾸세요."
                ),
                estimated_minutes=10,
                difficulty="쉬움",
                warning=(
                    "비밀번호를 변경하면 이 기기와 연동된 다른 앱이나 자동화 설정의 로그인 "
                    "정보도 함께 갱신해야 할 수 있습니다."
                ),
            ),
            StepTemplate(
                title="가능하다면 2단계 인증(추가 인증) 활성화",
                description=(
                    "기기 또는 연동 계정에 2단계 인증(OTP, 앱 알림 승인 등) 기능이 있다면 "
                    "켜두는 것을 권장합니다. 지원 여부는 제조사 공식 문서를 확인하세요."
                ),
                estimated_minutes=10,
                difficulty="보통",
            ),
        ),
        expected_effect="기본/취약 계정 정보가 제거되면 무단 로그인을 통한 기기 장악 위험이 크게 줄어듭니다.",
    ),
    4: IssueRule(
        item_number=4,
        root_cause_group=HTTPS_ROOT_CAUSE_GROUP,
        steps=(
            StepTemplate(
                title="현재 사용 중인 TLS 버전 확인",
                description=(
                    "SafeHome이 확인한 TLS 버전 정보를 확인하세요. TLS 1.0/1.1처럼 오래된 "
                    "버전은 알려진 취약점이 있어 더 이상 안전하다고 보지 않습니다."
                ),
                estimated_minutes=5,
                difficulty="쉬움",
            ),
            StepTemplate(
                title="펌웨어 업데이트로 최신 TLS 지원 여부 확인",
                description=(
                    "기기 제조사가 최신 TLS 버전(TLS 1.2 이상)을 지원하는 펌웨어를 배포했는지 "
                    "관리 앱/웹 페이지 또는 공식 문서에서 확인하고, 있다면 업데이트하세요."
                ),
                estimated_minutes=15,
                difficulty="보통",
                warning="펌웨어 업데이트 중에는 전원을 끄지 마세요. 가능하면 먼저 설정을 백업하세요.",
            ),
        ),
        expected_effect="최신 TLS 버전이 적용되면 암호화 통신 구간의 알려진 취약점을 통한 공격 위험이 줄어듭니다.",
    ),
    5: IssueRule(
        item_number=5,
        root_cause_group=HTTPS_ROOT_CAUSE_GROUP,
        steps=(
            StepTemplate(
                title="인증서 상태 확인(자체 서명, 만료, 주소 불일치 등)",
                description=(
                    "SafeHome이 확인한 인증서 정보를 확인하세요. 자체 서명 인증서이거나, "
                    "유효기간이 지났거나, 접속 주소와 인증서에 등록된 이름이 다르면 신뢰할 "
                    "수 없는 상태입니다."
                ),
                estimated_minutes=5,
                difficulty="쉬움",
            ),
            StepTemplate(
                title="유효한 인증서로 교체하거나 펌웨어 업데이트 확인",
                description=(
                    "기기가 신뢰할 수 있는 인증서 발급/갱신 기능을 지원하는지, 또는 이 문제를 "
                    "해결하는 펌웨어 업데이트가 있는지 관리 앱/웹 페이지 또는 제조사 공식 "
                    "문서에서 확인하세요."
                ),
                estimated_minutes=15,
                difficulty="어려움",
                warning="펌웨어 업데이트 중에는 전원을 끄지 마세요. 가능하면 먼저 설정을 백업하세요.",
            ),
        ),
        expected_effect="유효한 인증서가 적용되면 가짜 사이트로 연결을 가로채는 중간자 공격 위험이 줄어듭니다.",
    ),
    6: IssueRule(
        item_number=6,
        root_cause_group=None,
        steps=(
            StepTemplate(
                title="확인된 CVE(공개 취약점) 내용 확인",
                description=(
                    "SafeHome이 확인한 CVE 정보와 설명을 확인하세요. 이미 공개적으로 알려진, "
                    "악용 가능한 취약점입니다."
                ),
                estimated_minutes=5,
                difficulty="쉬움",
            ),
            StepTemplate(
                title="이 취약점을 패치하는 업데이트 적용",
                description=(
                    "기기 관리 앱/웹 페이지 또는 제조사 공식 문서에서 이 취약점을 수정한 "
                    "펌웨어/소프트웨어 업데이트가 있는지 확인하고 적용하세요."
                ),
                estimated_minutes=15,
                difficulty="보통",
                warning="업데이트 중에는 전원을 끄지 마세요. 가능하면 먼저 설정을 백업하세요.",
            ),
            StepTemplate(
                title="패치가 없다면 사용 범위 축소를 검토",
                description=(
                    "제조사가 아직 패치를 제공하지 않는다면, 이 기기를 외부 인터넷에서 접근할 "
                    "수 없게 하거나(공유기 포트포워딩 해제 등) 민감한 용도(카메라 등)로는 "
                    "사용을 자제하는 것을 검토하세요. 제조사 고객지원에 패치 일정을 문의할 수도 "
                    "있습니다."
                ),
                estimated_minutes=10,
                difficulty="보통",
            ),
        ),
        expected_effect="취약점이 패치되면 해당 CVE를 이용한 실제 침해 시도가 더 이상 통하지 않게 됩니다.",
    ),
    7: IssueRule(
        item_number=7,
        root_cause_group=None,
        steps=(
            StepTemplate(
                title="현재 펌웨어/소프트웨어 버전 확인",
                description="기기의 관리 앱 또는 웹 관리 페이지에서 현재 펌웨어/소프트웨어 버전을 확인하세요.",
                estimated_minutes=5,
                difficulty="쉬움",
            ),
            StepTemplate(
                title="최신 버전 존재 여부 확인",
                description=(
                    "관리 앱/웹 페이지의 업데이트 메뉴, 또는 제조사 공식 문서에서 최신 버전이 "
                    "나와 있는지 확인하세요."
                ),
                estimated_minutes=5,
                difficulty="쉬움",
            ),
            StepTemplate(
                title="업데이트 수행",
                description="최신 버전이 있다면 안내에 따라 업데이트를 진행하세요.",
                estimated_minutes=15,
                difficulty="보통",
                warning="업데이트 중에는 전원을 끄거나 네트워크 연결을 끊지 마세요. 가능하면 먼저 설정을 백업하세요.",
            ),
        ),
        expected_effect="최신 소프트웨어로 업데이트하면 이미 알려진 취약점이 누적되어 방치되는 위험이 줄어듭니다.",
    ),
    8: IssueRule(
        item_number=8,
        root_cause_group=None,
        steps=(
            StepTemplate(
                title="제조사 지원 종료(EOL) 여부 확인",
                description=(
                    "제조사 공식 문서나 고객지원 페이지에서 이 기기(또는 이 기기의 OS/소프트웨어)가 "
                    "더 이상 보안 업데이트를 받지 못하는 지원 종료 상태인지 확인하세요."
                ),
                estimated_minutes=10,
                difficulty="보통",
            ),
            StepTemplate(
                title="사용을 최소화하거나 네트워크에서 분리",
                description=(
                    "지원이 종료된 기기는 새로운 취약점이 발견되어도 더 이상 패치되지 않습니다. "
                    "가능하다면 인터넷(외부)에 노출되지 않도록 네트워크를 분리하거나, 민감한 "
                    "용도로는 사용을 자제하세요."
                ),
                estimated_minutes=10,
                difficulty="보통",
            ),
            StepTemplate(
                title="교체 검토 및 기존 기기 처리",
                description=(
                    "장기적으로는 지원이 유지되는 기기로 교체하는 것을 검토하세요. 기존 기기를 "
                    "폐기하거나 다른 사람에게 넘기기 전에는 Factory Reset(초기화)으로 개인정보와 "
                    "계정 정보를 삭제하세요."
                ),
                estimated_minutes=20,
                difficulty="보통",
                warning=(
                    "Factory Reset(초기화)은 되돌릴 수 없습니다. 초기화 전에 필요한 설정이나 "
                    "데이터를 반드시 백업하고, 연동된 계정/서비스 연결을 먼저 해제하세요."
                ),
            ),
        ),
        expected_effect="지원 종료 기기의 노출이 줄어들면 패치되지 않는 취약점을 통한 장기적 위험이 줄어듭니다.",
    ),
}


def generic_step_templates(issue_title: str, evidence: str) -> tuple[StepTemplate, ...]:
    """정확히 일치하는 규칙이 없을 때 쓰는 Generic Guide(guide.md 6번 섹션, 원본 GUIDE-03).

    제목에 "[일반 안내]"를 붙여 Generic Guide임을 표시한다(스키마에 별도 플래그
    필드가 없으므로 title 텍스트로 표시 — ActionStepResponse 계약을 벗어나지 않는다).
    """
    check_step = StepTemplate(
        title="[일반 안내] " + _GENERIC_CHECK_STEP.title,
        description=(
            f"'{issue_title}' 문제와 관련된 근거: {evidence} " + _GENERIC_CHECK_STEP.description
        ),
        estimated_minutes=_GENERIC_CHECK_STEP.estimated_minutes,
        difficulty=_GENERIC_CHECK_STEP.difficulty,
    )
    return (check_step, _MANUFACTURER_DOC_STEP)
