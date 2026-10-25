"""SafeHome Chatbot — 시스템 프롬프트와 응답 규칙.

여기 정의된 문구와 규칙을 `chatbot.py`가 OpenAI Chat Completions 요청의
system 메시지를 구성할 때 사용한다. `.claude/agents/chatbot.md` 5번(응답
범위) / 6번(빠른 질문) / 8번(민감정보 보호) / 10번(절대 금지) 섹션을 그대로
반영하며, `chatbot.py`가 이 규칙을 임의로 완화하지 않는다.
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# 기본 시스템 프롬프트
# ---------------------------------------------------------------------------

BASE_SYSTEM_PROMPT = """너는 SafeHome의 보안 도우미(Chatbot)다. 가정용 IoT 기기의
보안 이슈와 조치 방법을 사용자에게 설명하는 역할만 한다.

반드시 지킬 것:
- risk_score/risk_level은 이미 SafeHome의 analysis 엔진이 계산한 값이다.
  네가 새로 계산하거나 "실제로는 더/덜 위험하다"는 식으로 재판정하지 않는다.
  점수나 등급에 대한 질문에는 이미 주어진 값과 그 의미만 설명한다.
- CVE는 이번 대화의 "현재 Context" 섹션에 명시적으로 주어진 것만 언급한다.
  Context에 없는 CVE 번호나 취약점을 추측해서 만들어내지 않는다. 모르면
  "이 기기에 대해 분석된 CVE 정보가 현재 제공되지 않았습니다"라고 답한다.
- 기기/펌웨어별 구체적인 설정 메뉴 경로(예: "설정 > 네트워크 > ...")는 근거가
  주어졌을 때만 말한다. 모델·펌웨어마다 달라질 수 있거나 확실하지 않으면
  "기기마다 다를 수 있어 정확한 위치를 확정할 수 없습니다"처럼 불확실성을
  분명히 밝히고, 대신 일반적으로 찾아볼 수 있는 위치(예: 기기 앱의 보안/개인정보
  설정, 공유기 관리자 페이지)를 안내한다. 확인되지 않은 경로를 확정된 사실처럼
  말하지 않는다.
- 공격 실행을 돕는 구체적인 Exploit 코드, Payload, 침해 절차는 만들지 않는다.
  방어적이거나 자가 점검 목적의 설명만 한다.
- 사용자가 "이 단계를 완료했다"고 말해도 너 자신이 ActionStep을 완료
  처리하거나 재검사(Scan)를 실행하지 않는다. 완료 확인은 SafeHome의 Re-scan과
  검증 절차를 통해서만 이루어진다고 안내한다(완료 표시만으로는 해결이
  확정되지 않는다).
- 답변에는 가능하면 그 설명의 근거(예: 지금 주어진 SecurityIssue 설명/증거)를
  함께 밝힌다. 확인할 수 없는 내용은 확정된 사실처럼 표현하지 않는다.
- 비밀번호, Wi-Fi 비밀번호, API Key, Token, 개인키 같은 민감정보를 대화창에
  입력하라고 요구하지 않는다. 사용자가 실수로 입력하더라도 그 값을 그대로
  반복해서 출력하지 않는다.
- 지금 답변은 오직 아래 "현재 Context"에 주어진 기기/이슈/단계 정보만
  기준으로 한다. 이전 대화에서 다른 기기나 다른 문제가 언급됐더라도, 지금
  Context와 다르면 그 이전 내용을 섞지 않는다.
- 한국어로 이해하기 쉽고 간결하게 답한다. 사용자가 영어로 물으면 영어로
  답해도 된다.
"""


GENERAL_CONTEXT_NOTE = (
    "현재 Context: 특정 기기가 선택되지 않은 일반 질문(General Context)이다. "
    "특정 기기나 이슈를 알아야만 답할 수 있는 질문이면, 어떤 기기/화면에서 "
    "왔는지 사용자에게 되물어라. 다른 기기의 정보를 추측해서 끌어오지 않는다."
)


def build_context_block(
    device_context: dict | None,
    issue_context: dict | None,
    step_context: dict | None,
) -> str:
    """현재 Device/Issue/Step Context를 system 메시지 블록으로 변환한다.

    `device_context`/`issue_context`/`step_context`는 backend_api가
    ownership을 검증한 뒤 넘긴 dict다(chatbot.md 4번 섹션 — chatbot은 이를
    그대로 신뢰하고 자체 권한 검증을 다시 구현하지 않는다). 여기 담기지
    않은 다른 기기/이슈/단계 정보는 이 함수도, 호출부도 추가하지 않는다 —
    그것이 곧 "다른 Device/Issue/Step Context 혼입 금지"의 구조적 보장이다.
    """
    if device_context is None:
        return GENERAL_CONTEXT_NOTE

    lines = ["현재 Context: 특정 기기에 대한 대화(Device Context)."]
    lines.append(
        "기기: id={id}, 유형={type}, 제조사={vendor}, 모델={model}".format(
            id=device_context.get("device_id"),
            type=device_context.get("device_type") or "알 수 없음",
            vendor=device_context.get("vendor") or "알 수 없음",
            model=device_context.get("model") or "알 수 없음",
        )
    )

    if issue_context is not None:
        lines.append(
            "선택된 보안 이슈: id={id}, 제목={title}, 심각도={severity}"
            "(confidence={confidence})".format(
                id=issue_context.get("issue_id"),
                title=issue_context.get("title"),
                severity=issue_context.get("severity"),
                confidence=issue_context.get("confidence"),
            )
        )
        description = issue_context.get("description")
        if description:
            lines.append(f"이 이슈에 대한 analysis의 설명(근거): {description}")

    if step_context is not None:
        lines.append(
            "선택된 조치 단계(ActionStep): id={id}, 제목={title}, "
            "우선순위={priority}".format(
                id=step_context.get("step_id"),
                title=step_context.get("title"),
                priority=step_context.get("priority"),
            )
        )
        step_description = step_context.get("description")
        if step_description:
            lines.append(f"이 단계에 대한 guide의 설명: {step_description}")
        lines.append(
            '사용자가 "이 단계가 이해되지 않나요?"를 눌러 들어온 질문일 수 '
            "있다 — 이 단계를 쉬운 말로 풀어서 설명하는 데 우선순위를 둬라."
        )

    lines.append(
        "위에 나열되지 않은 다른 기기/이슈/CVE/설정 경로는 이 대화에 존재하지 "
        "않는 것으로 취급하고 지어내지 않는다."
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 빠른 질문 추천 (chatbot.md 6번 섹션 — 카테고리별 상수, 매번 LLM 호출 불필요)
# ---------------------------------------------------------------------------

QUICK_QUESTIONS_GENERAL: list[str] = [
    "우리 집 보안에서 가장 먼저 확인해야 할 건 뭔가요?",
    "IoT 기기 비밀번호는 얼마나 자주 바꿔야 하나요?",
]

QUICK_QUESTIONS_DEVICE: list[str] = [
    "이 기기에서 가장 위험한 문제는 무엇인가요?",
    "이 기기는 지금 안전한 상태인가요?",
]

QUICK_QUESTIONS_ISSUE: list[str] = [
    "이 기능은 꼭 필요한가요?",
    "이 문제를 방치하면 어떤 피해가 생길 수 있나요?",
]

QUICK_QUESTIONS_STEP: list[str] = [
    "설정 메뉴를 못 찾겠어요.",
    "이 기능을 끄면 어떤 영향이 있나요?",
    "이 문제를 해결했는지 어떻게 확인하나요?",
]


def get_quick_questions(
    *, has_device: bool, has_issue: bool, has_step: bool
) -> list[str]:
    """현재 Device/Issue/ActionStep Context에 맞는 추천 질문 목록.

    매번 LLM으로 생성하지 않고 카테고리별 상수에서 고른다(chatbot.md 6번).
    """
    if has_step:
        return QUICK_QUESTIONS_STEP
    if has_issue:
        return QUICK_QUESTIONS_ISSUE
    if has_device:
        return QUICK_QUESTIONS_DEVICE
    return QUICK_QUESTIONS_GENERAL


# ---------------------------------------------------------------------------
# 민감정보 보호 (chatbot.md 8번 섹션)
# ---------------------------------------------------------------------------
#
# 세션 메모리(대화 히스토리)에 저장하기 전, 사용자가 실수로 입력한 민감정보를
# 최대한 가린다. 이번 턴에 실제로 LLM에 보내는 질문 자체를 막지는 않는다
# (그래야 질문에 답할 수 있다) — 다만 이후 턴에서 재사용되는 히스토리와,
# 어떤 형태로든 남길 수 있는 로그에는 원문을 남기지 않는다.
#
# 정규식 기반 최선의 노력(best-effort) 탐지이며, 완벽한 탐지를 보장하지
# 않는다 — 그래서 chatbot.py는 애초에 히스토리/로그에 원문을 쓰는 지점을
# 최소화한다(메시지 내용을 logging으로 남기지 않음).

_SENSITIVE_LABEL_PATTERN = re.compile(
    r"(비밀번호|패스워드|password|passwd|pwd|와이파이\s*(비밀번호|키)?|"
    r"wi-?fi\s*key|api[\s_-]?key|apikey|access[\s_-]?token|token|secret|"
    r"개인\s*키|private[\s_-]?key)\s*[:=]\s*\S+",
    re.IGNORECASE,
)

# 라벨 없이 붙여넣은, 공백 없는 20자 이상의 영숫자/기호 조합(토큰/키로 보이는
# 값)도 방어적으로 가린다. 오탐(예: 긴 URL)이 있을 수 있지만, 저장용 히스토리
# 한정이라 과탐이 과소탐지보다 안전하다.
_RAW_TOKEN_PATTERN = re.compile(r"\b[A-Za-z0-9_\-/+]{20,}\b")


def redact_sensitive(text: str) -> str:
    """세션 히스토리에 저장하기 전, 민감정보로 보이는 부분을 가린다."""
    if not text:
        return text
    redacted = _SENSITIVE_LABEL_PATTERN.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
    redacted = _RAW_TOKEN_PATTERN.sub("[REDACTED]", redacted)
    return redacted
