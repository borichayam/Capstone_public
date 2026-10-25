"""SSE 이벤트 생성 / 버퍼링 / 종료 처리.

`.claude/agents/chatbot.md` 9번 섹션(SSE 스트리밍) 규칙을 구현한다.

역할 경계(chatbot.md 9번):

    LLM -> chatbot(여기, SSE Event 생성) -> backend_api(HTTP 연결/전달) -> Frontend

이 모듈은 완성된 SSE 이벤트 문자열만 만든다. 인증/HTTP 연결/
`text/event-stream` Response 자체는 backend_api의 책임이다
(`generated/api/routers/chatbot.py`가 이 모듈이 만든 async generator를
그대로 `StreamingResponse`에 넘긴다).

Frontend 계약(`generated/frontend/lib/api.ts::streamChatMessage`,
`generated/frontend/components/Chat.tsx`)과 반드시 맞춘다:

- 이벤트는 `"data: ...\\n\\n"` 형태다. 여러 줄인 경우 각 줄에 `"data: "`
  접두사를 붙이고, Frontend가 그 줄들을 다시 `"\\n"`으로 합쳐 복원한다.
- 이벤트의 `data` 내용은 JSON이 아니라, 화면 메시지에 그대로 이어붙이는
  순수 텍스트 delta다.
- 스트림 종료는 정확히 `"data: [DONE]\\n\\n"` 한 이벤트로 표시한다.

SSE 처리 규칙(chatbot.md 9번, 절대 금지 목록과 동일):

- 완성된 이벤트만 내보낸다 — 미완성 조각을 그대로 이벤트로 만들지 않는다.
- 네트워크/LLM 스트리밍 Chunk 경계와 SSE Event 경계를 동일하게 취급하지
  않는다 — 작은 delta들은 버퍼에 모았다가 적당한 크기가 됐을 때만 이벤트로
  내보낸다.
- 지나치게 작은 단위(글자 하나하나)로 이벤트를 전송하지 않는다.
- 스트림 종료 시 명시적인 종료 이벤트(`[DONE]`)를 반드시 전달한다.
"""

from __future__ import annotations

DONE_MARKER = "[DONE]"

# 버퍼가 이 정도 길이가 되고, 동시에 문장/어절 경계 근처면 그때 이벤트로
# 내보낸다 — 너무 잘게(글자 단위) 보내는 것을 막기 위한 최소 크기.
_MIN_FLUSH_CHARS = 24

# 경계 문자를 못 만나더라도 이 길이를 넘으면 무조건 내보낸다 — LLM이 긴
# delta를 한 번에 주거나, 문장부호 없는 텍스트가 계속될 때 버퍼가 무한정
# 커지는 것을 막기 위한 상한.
_MAX_BUFFER_CHARS = 400

# 문장/어절이 끝났다고 볼 수 있는 경계 힌트(한국어 종결 문장부호 포함).
_BOUNDARY_CHARS = set(" \n\t.,!?)。，！？）")


def format_sse_event(text: str) -> str | None:
    """완성된 SSE 이벤트 문자열 하나를 만든다.

    `text`에 개행이 포함되어 있으면 각 줄에 `"data: "` 접두사를 붙인다
    (SSE 멀티라인 규약). `text`가 비어 있으면 불필요한 빈 이벤트를 만들지
    않기 위해 `None`을 반환한다.
    """
    if not text:
        return None
    lines = text.split("\n")
    payload = "\n".join(f"data: {line}" for line in lines)
    return f"{payload}\n\n"


def format_done_event() -> str:
    """스트림 종료를 알리는 명시적 SSE 이벤트."""
    return f"data: {DONE_MARKER}\n\n"


class StreamBuffer:
    """LLM에서 오는 작은 delta 조각들을 모아, 너무 잘게 쪼개지 않은 단위로만
    완성된 SSE 이벤트를 내보내기 위한 버퍼.

    `chatbot.py`는 OpenAI streaming에서 받은 delta 텍스트 조각을 `add()`에
    넣는다. 반환값이 있으면(문장/어절 경계에 도달했거나 상한을 넘었으면)
    그대로 클라이언트로 흘려보낼 완성된 SSE 이벤트다. 스트림이 끝나면
    `flush()`로 버퍼에 남은 나머지를 마지막 이벤트로 내보낸다.
    """

    def __init__(
        self,
        min_flush_chars: int = _MIN_FLUSH_CHARS,
        max_buffer_chars: int = _MAX_BUFFER_CHARS,
    ) -> None:
        self._parts: list[str] = []
        self._len = 0
        self._min_flush_chars = min_flush_chars
        self._max_buffer_chars = max_buffer_chars

    def add(self, delta: str) -> str | None:
        """delta 조각을 버퍼에 추가한다. 플러시할 때가 되면 완성된 SSE
        이벤트 문자열을 반환하고, 아직 아니면 `None`을 반환한다."""
        if not delta:
            return None
        self._parts.append(delta)
        self._len += len(delta)

        if self._len >= self._max_buffer_chars:
            return self._flush_now()
        if self._len >= self._min_flush_chars and delta[-1] in _BOUNDARY_CHARS:
            return self._flush_now()
        return None

    def flush(self) -> str | None:
        """스트림 종료 시 버퍼에 남은 텍스트를 마지막 이벤트로 내보낸다."""
        if self._len == 0:
            return None
        return self._flush_now()

    def pending_text(self) -> str:
        """아직 이벤트로 내보내지 않은 누적 텍스트(디버깅/로깅 목적이 아닌
        상태 확인용). 민감정보를 로그로 남기는 용도로 쓰지 않는다."""
        return "".join(self._parts)

    def _flush_now(self) -> str | None:
        text = "".join(self._parts)
        self._parts = []
        self._len = 0
        return format_sse_event(text)


class IncompleteChunkBuffer:
    """원시 SSE 텍스트 스트림을 완성된 이벤트 단위(`"...\\n\\n"`로 끝나는
    조각)로만 재조립하는 유틸.

    네트워크 Chunk 경계와 SSE Event 경계는 같지 않다(chatbot.md 9번) — 이
    클래스는 그 경계 불일치를 방어적으로 처리한다. `feed()`에 원시 조각을
    넣으면 그 시점까지 완성된 이벤트 목록만 반환하고, 아직 끝나지 않은
    나머지는 내부 버퍼에 남겨 다음 `feed()` 호출과 결합한다. 완성되지 않은
    조각을 완성된 이벤트로 처리하는 일은 없다.
    """

    def __init__(self) -> None:
        self._buf = ""

    def feed(self, chunk: str) -> list[str]:
        if not chunk:
            return []
        self._buf += chunk
        events: list[str] = []
        while True:
            idx = self._buf.find("\n\n")
            if idx == -1:
                break
            events.append(self._buf[: idx + 2])
            self._buf = self._buf[idx + 2 :]
        return events

    def remainder(self) -> str:
        """아직 완성되지 않아 버퍼에 남아있는 조각(디버깅/테스트용)."""
        return self._buf
