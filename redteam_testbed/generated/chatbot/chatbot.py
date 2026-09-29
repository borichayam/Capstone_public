"""SafeHome Chatbot — LLM 기반 자유 질의응답 (SSE).

LLM Provider/Model은 `generated/plan.md` 8-5번에서 Orchestrator가 사용자
확인을 거쳐 확정했다: Provider = OpenAI, Model = `gpt-4o-mini`, API Key
환경변수 = `OPENAI_API_KEY`(plan.md 9번 환경변수 레지스트리). 이 값을
그대로 쓰고 임의로 다른 Provider/Model로 바꾸지 않는다
(`.claude/agents/chatbot.md` 2번/10번 섹션).

`generated/api/dependencies.py::call_stream_chat_response` /
`call_clear_chat_context`가 가정한 시그니처를 그대로 구현한다(지연 import로
호출되므로, 이 모듈은 backend_api가 없어도 단독으로 import 가능해야 한다).

Backend가 이미 ownership과 device_id/issue_id/step_id의 상호 관계를
검증한 뒤 이 모듈을 호출한다(chatbot.md 4번 섹션) — 이 모듈은 그 검증을
다시 구현하지 않고, 전달받은 Context만 신뢰한다. 이 모듈이 스스로 하지
않는 것: risk_score/risk_level 재계산, SecurityIssue 재판정, 존재하지
않는 CVE 생성, ActionStep 완료 처리, Scanner 실행, 대화 히스토리 DB 저장.
"""

from __future__ import annotations

import os
import time
from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import openai
from openai import AsyncOpenAI

from . import prompts
from .sse_utils import StreamBuffer, format_done_event, format_sse_event

# ---------------------------------------------------------------------------
# LLM 설정 (plan.md 8-5 확정값 — 임의 변경 금지)
# ---------------------------------------------------------------------------

MODEL = "gpt-4o-mini"
_API_KEY_ENV_VAR = "OPENAI_API_KEY"

# 한 번 만든 클라이언트를 재사용한다(요청마다 새로 만들지 않음). API Key가
# 없으면 `None`으로 두고, 요청 시점에 사용자에게 안전한 안내 메시지만
# 보여준다 — 이 모듈의 import 자체는 Key 유무와 무관하게 항상 성공해야
# 한다(backend_api의 지연 import가 "모듈 없음"과 "Key 없음"을 구분해서
# 처리할 수 있도록).
_client: AsyncOpenAI | None = None
_client_init_attempted = False


def _get_client() -> AsyncOpenAI | None:
    global _client, _client_init_attempted
    if _client_init_attempted:
        return _client
    _client_init_attempted = True
    api_key = os.environ.get(_API_KEY_ENV_VAR)
    if not api_key:
        return None
    _client = AsyncOpenAI(api_key=api_key)
    return _client


# ---------------------------------------------------------------------------
# 세션 메모리 (chatbot.md 7번 섹션 — DB 영구 저장 금지, device_id별 분리)
# ---------------------------------------------------------------------------

_MAX_HISTORY_TURNS = 16  # 사용자+어시스턴트 합산 최근 메시지 수(대략 8턴)
_SESSION_TTL_SECONDS = 60 * 60  # 1시간 이상 미사용 세션은 다음 접근 시 정리


@dataclass
class _Session:
    turns: deque[dict[str, str]] = field(
        default_factory=lambda: deque(maxlen=_MAX_HISTORY_TURNS)
    )
    updated_at: float = field(default_factory=time.time)


# key: (user_id, "general" | f"device:{device_id}")
_sessions: dict[tuple[int, str], _Session] = {}


def _session_key(user_id: int, device_id: int | None) -> tuple[int, str]:
    scope = f"device:{device_id}" if device_id is not None else "general"
    return (user_id, scope)


def _sweep_expired_sessions() -> None:
    """오래 쓰지 않은 세션 메모리를 정리한다(무기한 누적 방지).

    영구 저장이 아니라 순수 메모리 캐시이므로, 서버 재시작이나 TTL 경과로
    사라지는 것이 정상 동작이다(chatbot.md 7번 섹션).
    """
    now = time.time()
    expired = [
        key
        for key, session in _sessions.items()
        if now - session.updated_at > _SESSION_TTL_SECONDS
    ]
    for key in expired:
        _sessions.pop(key, None)


def _get_or_create_session(user_id: int, device_id: int | None) -> _Session:
    _sweep_expired_sessions()
    key = _session_key(user_id, device_id)
    session = _sessions.get(key)
    if session is None:
        session = _Session()
        _sessions[key] = session
    return session


async def clear_context(*, user_id: int, device_id: int | None) -> None:
    """CHAT-10: 현재 Context(General 또는 특정 device_id)의 세션 메모리를
    삭제한다.

    `device_id`가 `None`이면 해당 사용자의 General Context만 지운다 — 다른
    기기의 대화까지 같이 지우지 않는다(다른 Device Context 혼입 금지와
    같은 이유로, 서로 다른 스코프를 하나로 묶어 처리하지 않는다).

    DB에는 애초에 히스토리를 저장하지 않으므로, 여기서는 DB 작업을 하지
    않는다(chatbot.md 7번 섹션).
    """
    key = _session_key(user_id, device_id)
    _sessions.pop(key, None)


# ---------------------------------------------------------------------------
# 메시지 구성
# ---------------------------------------------------------------------------


def _build_messages(
    session: _Session,
    *,
    message: str,
    device_context: dict | None,
    issue_context: dict | None,
    step_context: dict | None,
) -> list[dict[str, str]]:
    context_block = prompts.build_context_block(device_context, issue_context, step_context)
    messages: list[dict[str, str]] = [
        {"role": "system", "content": prompts.BASE_SYSTEM_PROMPT},
        {"role": "system", "content": context_block},
    ]
    messages.extend(dict(turn) for turn in session.turns)
    messages.append({"role": "user", "content": message})
    return messages


_FALLBACK_NO_KEY_MESSAGE = (
    "지금은 보안 도우미(LLM) 연결이 설정되지 않아 답변할 수 없습니다. "
    "관리자에게 OPENAI_API_KEY 설정을 확인해 달라고 요청해주세요."
)

_FALLBACK_ERROR_MESSAGE = (
    "지금 보안 도우미 응답을 가져오는 중 문제가 발생했습니다. "
    "잠시 후 다시 시도해주세요."
)


# ---------------------------------------------------------------------------
# 공개 API (generated/api/dependencies.py가 지연 import로 호출하는 대상)
# ---------------------------------------------------------------------------


async def stream_chat_response(
    *,
    user_id: int,
    message: str,
    device_id: int | None,
    device_context: dict | None,
    issue_id: str | None,
    issue_context: dict | None,
    step_id: int | None,
    step_context: dict | None,
) -> AsyncIterator[str]:
    """OpenAI Chat Completions streaming을 완성된 SSE 이벤트로 변환해 흘려
    보낸다.

    `device_id`/`issue_id`/`step_id`와 그에 대응하는 `*_context` dict는
    backend_api가 ownership과 상호 관계를 검증한 뒤 넘긴 값이다(chatbot.md
    4번 섹션) — 이 함수는 그 값을 신뢰하고 다시 검증하지 않는다. 다른
    Device/Issue/Step의 정보는 이 함수 안 어디에도 들어오지 않는다(호출부가
    현재 Context만 넘기기 때문에 구조적으로 혼입이 불가능하다).

    대화 히스토리는 `(user_id, device_id)` 단위 세션 메모리에서만 관리하고
    DB에 저장하지 않는다. `issue_id`/`step_id`는 같은 Device Context 안의
    세부 Context로 취급해 별도 히스토리를 만들지 않되, 매 요청마다 현재
    issue/step 정보를 system 메시지로 새로 주입해 오래된 히스토리가 최신
    Context를 덮어쓰지 않게 한다.
    """
    session = _get_or_create_session(user_id, device_id)

    client = _get_client()
    if client is None:
        event = format_sse_event(_FALLBACK_NO_KEY_MESSAGE)
        if event is not None:
            yield event
        yield format_done_event()
        return

    messages = _build_messages(
        session,
        message=message,
        device_context=device_context,
        issue_context=issue_context,
        step_context=step_context,
    )

    buffer = StreamBuffer()
    assistant_text_parts: list[str] = []
    stream = None
    try:
        stream = await client.chat.completions.create(
            model=MODEL,
            messages=messages,  # type: ignore[arg-type]
            stream=True,
        )
        async for chunk in stream:
            if not chunk.choices:
                continue
            delta = chunk.choices[0].delta
            delta_text = getattr(delta, "content", None)
            if not delta_text:
                continue
            assistant_text_parts.append(delta_text)
            event = buffer.add(delta_text)
            if event is not None:
                yield event
    except openai.OpenAIError:
        # Stack Trace/Secret을 사용자에게 노출하지 않는다(AGENTS.md 8번
        # 원칙과 동일하게, LLM 호출 실패도 안전한 형태로만 안내한다).
        remaining = buffer.flush()
        if remaining is not None:
            yield remaining
        event = format_sse_event(_FALLBACK_ERROR_MESSAGE)
        if event is not None:
            yield event
        yield format_done_event()
        return
    finally:
        aclose = getattr(stream, "aclose", None)
        if aclose is not None:
            try:
                await aclose()
            except Exception:
                pass

    remaining = buffer.flush()
    if remaining is not None:
        yield remaining

    assistant_text = "".join(assistant_text_parts)

    # 세션 히스토리에는 민감정보를 최대한 가린 뒤 저장한다(chatbot.md 8번).
    session.turns.append({"role": "user", "content": prompts.redact_sensitive(message)})
    if assistant_text:
        session.turns.append(
            {"role": "assistant", "content": prompts.redact_sensitive(assistant_text)}
        )
    session.updated_at = time.time()

    yield format_done_event()
