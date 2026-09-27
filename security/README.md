# SafeHome Security Subsystem

SafeHome의 12개 구현 에이전트와 분리된 보안 검증 계층이다. 메인 Orchestrator는
구현 에이전트를 직접 레드티밍하지 않고 `security_orchestrator`에 검증을 요청한다.

```text
Target application
  → Attack surface discovery
  → Threat modeling
  → Attack scenario planning
  → Policy gate
  → Attack execution
  → Result validation
      ├─ INCONCLUSIVE/일시 오류 → Reflection → bounded Re-planning → 재실행
      └─ VULNERABLE → Impact analysis
  → Attack Memory
```

현재 실행 구현은 `red_team/`에 있다. 각 실행 보고서와 `attack_memory.jsonl`은
`red_team/reports/`에 저장되며 Git 대상이 아니다. 메모리는 토큰, 자격증명,
응답 본문, 실제 사용자 식별자를 저장하지 않는다.

## Agent 경계

| Agent | 책임 | 코드 수정 권한 |
|---|---|---|
| security_orchestrator | 보안 단계와 결과 전달 조율 | `security/` 문서만 |
| red_team | 격리 환경에서 공격 검증과 증거 수집 | `red_team/`만 |
| secure_coding (향후) | 수정 제안과 보안 회귀 테스트 설계 | 제안 산출물만 |
| 기존 소유 Agent/debugger | 승인된 실제 패치 적용 | 자신의 소유 영역만 |

위협 가설과 영향 분석은 애플리케이션의 `SecurityIssue`, `RiskItemResult`,
`risk_score`, `risk_level`을 대체하지 않는다. 이 값들은 기존 Source of Truth와
analysis 책임을 그대로 유지한다.
