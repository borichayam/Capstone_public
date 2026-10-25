# SafeHome Security Subsystem

SafeHome의 12개 구현 에이전트와 분리된 보안 검증 계층이다. 메인 Orchestrator는
구현 에이전트를 직접 레드티밍하지 않고 `security_orchestrator`에 검증을 요청한다.

```text
Target application
  → Attack surface discovery
  → Threat modeling
  → Attack scenario planning
  → Attack Memory (all discovered routes)
  → Approval registry + adapter check
      ├─ approved → reviewed declarative spec generation
      │              → actual runtime capability/mock/service validation
      ├─ READY → Policy gate → Attack execution
      └─ PENDING_APPROVAL / STALE / APPROVED_PENDING_ADAPTER → hold
  → Result validation
      ├─ INCONCLUSIVE/일시 오류 → Reflection → bounded Re-planning → 재실행
      └─ VULNERABLE → Impact analysis
  → End-of-run approval proposal (next run only)
```

현재 실행 구현은 `red_team/`에 있다. 역할이 다른 세 저장소를 분리한다.

- `red_team/reports/attack_memory.jsonl`: 발견과 실행 이력. 승인 근거가 아니며 범위를 늘리지 못한다.
- `red_team/approval_registry.json`: 사용자가 승인한 메서드·경로·소스 지문. 다음 실행에서부터만 적용된다.
- `red_team/generated_adapters/`: 승인 후 분석 근거에서 자동 컴파일한 fixture·대조군·공격·observer·validator·mock 사양. 런타임 안전성 검증을 통과해야 실행한다.

승인된 후보는 `adapter_builder`가 메서드·경로·함수·소스 지문까지 검토된 catalog와
일치시킨 뒤 선언형 spec으로 만든다. spec 생성 성공은 실행 가능을 뜻하지 않는다.
runtime은 spec이 요구하는 fixture provider, 상태 observer, validator, teardown,
정확한 mock seam과 대상 서비스의 ASGI transport가 실제로 준비됐는지 확인한다.
하나라도 부족하면 `APPROVED_PENDING_ADAPTER`, 변조되거나 현재 코드와 맞지 않으면
`GENERATION_FAILED`로 남기며 요청을 보내지 않는다.

각 실행 보고서, 승인 제안서, Attack Memory는 `red_team/reports/`에 저장되며
Git 대상이 아니다. 메모리는 토큰, 자격증명, 응답 본문, 실제 사용자
식별자를 저장하지 않는다. 공격 범위 승인은 앱 코드 수정 승인과 다르며,
실제 패치는 향후 `secure_coding`과 소유 Agent 단계에서 별도로 다룬다.
직접 TTY에서 실행하면 승인 제안서 생성 후 대화형 선택을 받고, CI와
파이프 실행은 입력을 기다리지 않는다.

## Codex 앱 실행 계약

사용자가 Codex 앱에서 `레드티밍 실행해줘`, `보안 검사해줘`처럼 보안 검증을
요청하면 `security_orchestrator`는 이 요청을 전체 보안 파이프라인 실행 승인으로
해석한다. 사용자가 매번 실행 명령, 보고서 경로 또는 승인 선택지를 프롬프트에
적게 하지 않는다.

1. `CLAUDE.md`, `.claude/agents/security_orchestrator.md`,
   `.claude/agents/red_team.md`, `red_team/README.md`에서 현재 경계와 실행 조건을
   확인한다.
2. 앱이 import 가능한지 확인하고 `python -m red_team --no-approval-prompt`를
   별도 프로세스로 실행한다. Codex 앱이 실행을 조율할 때는 터미널 입력을 기다리지
   않고 결과를 앱 대화로 가져온다.
3. JSON·Markdown 보고서와 Attack Memory 갱신 결과를 검토해 실행 결과,
   미확정 원인, 보류 후보, 어댑터 상태를 사용자에게 설명한다.
4. 보류 후보가 있으면 보고서 링크 뒤에 승인 선택을 평문으로 제시한다. Codex 앱은
   별도 브라우저나 로컬 승인 서버를 열지 않는다. 먼저
   `조회만 승인 / 보류 / 개별 선택 / 전체 승인 중 선택해주세요.`라고 안내하고,
   바로 아래에 네 항목을 목록으로 표시한다.

   - **보류:** 승인 registry를 변경하지 않는다.
   - **조회만 승인:** 안전 분류가 `READ_ONLY`인 후보만 승인한다.
   - **개별 선택:** 후보 ID와 근거를 보여주고 사용자가 고른 ID만 승인한다.
   - **전체 승인:** 상태 변경·삭제·외부 부작용 가능성을 다시 요약하고 명시적인
     전체 승인 확인을 한 번 더 받은 뒤 승인한다.

5. 선택된 후보는 승인 registry에 기록하고 가능한 선언형 어댑터를 생성한다.
   승인과 어댑터 생성 결과는 현재 실행을 재개하지 않으며 다음 red-team 실행부터
   적용한다.

Codex 앱 자체가 표시하는 명령 실행 권한 승인은 로컬 도구 실행 권한이다. 위 네
항목은 red-team 공격 범위 승인이다. 둘을 같은 승인으로 취급하거나 한쪽 승인으로
다른 쪽을 갈음하지 않는다.

## 직접 터미널 실행 계약

사용자가 CMD 또는 PowerShell에서 `python -m red_team`을 직접 실행하면 기존
대화형 `[N/R/I/A]` 메뉴를 사용한다. 의미와 적용 시점은 Codex 앱의 네 선택과
동일하다. TTY가 아닌 CI·파이프 실행은 질문을 생략하고 승인 제안서만 저장한다.

## Agent 경계

| Agent | 책임 | 코드 수정 권한 |
|---|---|---|
| security_orchestrator | 보안 단계와 결과 전달 조율 | `security/` 문서만 |
| adapter_builder | 승인 후보의 검토된 선언형 spec 생성과 runtime capability 검증 | `red_team/`의 adapter 계층만 |
| red_team | 격리 환경에서 공격 검증과 증거 수집 | `red_team/`만 |
| secure_coding (향후) | 수정 제안과 보안 회귀 테스트 설계 | 제안 산출물만 |
| 기존 소유 Agent/debugger | 승인된 실제 패치 적용 | 자신의 소유 영역만 |

위협 가설과 영향 분석은 애플리케이션의 `SecurityIssue`, `RiskItemResult`,
`risk_score`, `risk_level`을 대체하지 않는다. 이 값들은 기존 Source of Truth와
analysis 책임을 그대로 유지한다.
