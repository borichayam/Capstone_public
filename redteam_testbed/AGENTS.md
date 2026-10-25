# SafeHome Red-Team Testbed Rules

이 폴더는 실제 SafeHome 작업 트리와 분리된 보안 검증용 복제본이다.

- 분석 대상과 실행 대상은 이 폴더의 `generated/`다.
- 레드팀 구현과 승인 registry, Attack Memory, 보고서는 이 폴더의 `red_team/`만 사용한다.
- 상위 폴더의 `generated/`, `red_team/`, 승인 registry, 보고서를 읽거나 수정하지 않는다.
- 레드팀 실행 중 대상 코드를 자동 수정하지 않는다.
- 보고서는 관찰된 대조군·공격 요청과 validator 결과만 설명한다.
- 미리 정해진 취약 개수, 예상 Outcome, 코드 변경 위치를 보고서나 사용자 응답에 노출하지 않는다.
- `SECURE`는 해당 시나리오 범위의 판정이며 전체 서비스 안전 판정이 아니다.
- 승인되지 않았거나 소스 지문이 달라진 후보는 실행하지 않고 다음 실행 승인 대상으로 남긴다.
- 실제 네트워크, 운영 DB, 실제 계정이나 기기는 사용하지 않는다.

실행과 승인 절차는 `security/README.md`, 세부 역할은
`.claude/agents/security_orchestrator.md`, `.claude/agents/adapter_builder.md`,
`.claude/agents/red_team.md`를 따른다.

승인은 공격 검증 범위만 연다. 승인된 후보도 `adapter_builder`가 검토된 선언형
spec으로 만들고 실제 격리 runtime capability와 정확한 mock seam을 확인하기 전에는
실행하지 않는다. capability가 부족하거나 소스 정체성이 달라진 후보는 fail closed로
보류한다.

