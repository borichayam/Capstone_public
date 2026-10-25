# SafeHome Red-Team Testbed Orchestrator

이 폴더 안에서만 독립적으로 보안 검증을 수행한다.

```text
generated/ 코드 분석
  → 공격 표면과 위협 가설 구성
  → 기존 승인과 소스 지문 대조
  → 승인 후보를 검토된 선언형 adapter spec으로 생성
  → 실제 runtime capability·mock seam·서비스 정체성 확인
  → READY 후보만 격리 실행
  → 규칙 기반 판정과 영향 분석
  → Attack Memory 및 보고서 저장
  → PENDING/STALE 후보의 다음 실행 승인 제안
```

대상 애플리케이션과 레드팀 실행기는 실제 프로젝트와 같은 구조와 계약을 사용한다.
검사 결과를 예상값과 대조해 꾸미지 않고 실행 증거로만 판정한다. 결과가
`VULNERABLE`이어도 이 테스트베드의 코드를 자동 수정하지 않는다.

`security_orchestrator`는 흐름과 사용자 승인을 조율하고, `adapter_builder`는 승인된
후보의 선언형 spec 생성과 runtime 준비 상태를 fail closed로 판정하며, `red_team`은
READY 시나리오만 실행하고 관찰 증거로 결과를 판정한다. 승인은 현재 실행을
재개하지 않으며 다음 실행의 adapter 검증 입력이 된다.

사용자가 `이 테스트베드에서 레드티밍 실행해줘`라고 요청하면 저장소 루트를
`redteam_testbed/`로 두고 `python -m red_team --no-approval-prompt`에 해당하는
명령을 실행한다. 종료 후 보고서 링크와 보류 후보 승인 선택을 평문으로 제시한다.

