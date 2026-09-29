"""SafeHome Chatbot Agent package (generated/chatbot/).

LLM(OpenAI `gpt-4o-mini`, plan.md 8-5 확정값) 기반 자유 질의응답을 담당한다.
`guide`(규칙 기반 Action Plan)와는 완전히 별개 기능이며, 이 프로젝트에서
LLM은 오직 이 패키지에서만 사용한다(CLAUDE.md 3번 섹션).

이 패키지는 다음을 하지 않는다(chatbot.md 10번 섹션):

- risk_score / risk_level 재계산 또는 재판정
- analysis 결과에 없는 CVE 생성
- 다른 Device / Issue / Step Context 혼입
- Action 완료 처리 / Scanner 실행
- 대화 히스토리 DB 영구 저장

`backend_api`는 `generated.chatbot.chatbot`의 `stream_chat_response`와
`clear_context`를 지연 import로 호출한다(`generated/api/dependencies.py`
"타 Agent 호출 어댑터" 섹션 참고). 이 패키지는 자체 ownership 검증 로직을
다시 구현하지 않고, backend_api가 검증한 Context만 신뢰한다.
"""
