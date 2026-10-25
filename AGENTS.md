# SafeHome - Common Agent Rules

모든 SafeHome Agent가 공통으로 따라야 하는 규칙이다.

전체 실행 순서와 Orchestration은 `CLAUDE.md`,
Agent별 상세 구현은 `.claude/agents/{agent_name}.md`를 따른다.

## 1. 공통 원칙

- 자신의 담당 범위만 수정한다.
- 기존 코드를 먼저 확인한 뒤 수정한다.
- 다른 Agent의 책임을 대신 구현하지 않는다.
- 기존 기능을 이유 없이 삭제하거나 재설계하지 않는다.
- 요구사항과 실제 코드가 충돌하면 임의 판단하지 않고 보고한다.

## 2. Source of Truth

Domain Model:
`generated/shared/models.py`

HTTP API Contract:
`generated/api/schemas.py`

UI/UX:
`uiux/`

위 기준을 다른 위치에서 재정의하지 않는다.

## 3. 핵심 Domain 구분

`RiskItemResult`
- 8개 위험 항목의 점수 계산 단위
- Analysis 내부 위험도 계산에 사용

`SecurityIssue`
- 실제 발견된 개별 보안 문제
- Risk List / Detail / Guide / Action Plan의 기준

`StepProgress`
- 사용자가 조치를 수행했다고 표시한 자가보고

`IssueResolution`
- Re-scan에서 문제가 재탐지되지 않아 검증된 해결 상태

다음 관계를 반드시 유지한다.

RiskItemResult ≠ SecurityIssue

StepProgress ≠ IssueResolution

## 4. Agent 경계

Scanner는 관찰한다.
Analysis는 판단한다.
Guide는 해결 방법을 제시한다.
Chatbot은 설명한다.
Data는 상태를 저장한다.
Backend API는 권한과 모듈 연결을 담당한다.
Frontend는 결과를 표현한다.
Secure Coding은 점검한다(탐지와 제안만 하고 직접 고치지 않는다).

Agent는 다른 Agent의 판단이나 책임을 가져오지 않는다.

## 5. Risk 원칙

`risk_score`와 `risk_level`은 Analysis만 계산한다.

Guide, Chatbot, Frontend, Backend는 이를 재계산하거나 재판단하지 않는다.

존재하지 않는 CVE를 생성하지 않는다.

확인되지 않은 결과는 확정된 사실처럼 표현하지 않는다.

## 6. Scan 원칙

실제 네트워크 탐색은 Raspberry Pi에서 수행한다.

Backend가 직접 Scanner를 실행하지 않는다.

RPi ↔ Backend는 JSON/HTTP 계약으로만 통신한다.

사용자가 소유하거나 허가한 네트워크만 검사한다.

무차별 인증 시도, 인증 우회, Exploit 실행, DoS성 검사는 금지한다.

## 7. Security / Privacy

모든 사용자 데이터 API는 서버 측 ownership을 검증한다.

다음을 코드나 로그에 남기지 않는다.

- Password
- Wi-Fi Key
- API Key
- JWT Secret
- RPi Token
- Private Key
- Backup Encryption Key

실제 `.env`, 운영 DB, DB dump, Secret을 GitHub에 포함하지 않는다.

## 8. API 원칙

외부 입력은 검증한다.

에러 응답에 다음 정보를 노출하지 않는다.

- Stack Trace
- 내부 파일 경로
- DB Query
- Secret
- 내부 Token

HTTP 요청/응답 형태는 `generated/api/schemas.py`를 따른다.

## 9. Frontend 원칙

Frontend의 시각적 기준은 `uiux/`다.

API 기능을 연결하기 위해 기존 UI를 임의로 다시 디자인하지 않는다.

Frontend는 Backend API를 통해서만 시스템 기능에 접근한다.

## 10. 테스트 원칙

테스트를 통과시키기 위해 다음을 하지 않는다.

- Assertion 삭제
- 기대값 임의 완화
- 테스트 Skip
- Authorization 제거
- Input Validation 제거
- Security Check 우회

실패하면 테스트를 약화시키지 말고 구현 원인을 찾는다.

## 11. 작업 완료 시

각 Agent는 작업 후 다음을 보고한다.

- 생성/수정한 파일
- 구현한 기능
- 실행한 검증
- 검증 결과
- 남은 문제
- 다른 Agent 또는 Contract에 미치는 영향

Agent별 추가 완료 조건은 `.claude/agents/{agent_name}.md`를 따른다.


## 12. 보안 검증 요청

사용자가 레드티밍, 보안 검사, 공격 표면 분석을 요청하면
`security/README.md`의 실행·보고·승인 상호작용 규칙을 따른다.

세부 역할과 경계는 `.claude/agents/security_orchestrator.md`와
`.claude/agents/red_team.md`를 따른다. 사용자가 매번 이 파일들을
프롬프트에 나열할 필요는 없다.

`generated/` 아래 Python 코드를 바꾼 작업은 Orchestrator가 secure_coding을 `changed` 모드로 실행한 뒤에 완료로 본다(CLAUDE.md 7-1).

