# SafeHome Red-Team Testbed

SafeHome 애플리케이션 소스와 동일한 구조의 독립 복제본을 실제 레드팀 실행기로
검증하는 공간이다. 상위 프로젝트의 앱 코드, DB, 승인 registry, Attack Memory와
보고서를 공유하지 않는다.

코드 분석, 후보 생성, 기존 승인 지문 확인, fixture 준비, 대조군, 공격 요청,
validator, Reflection, 영향 분석, 보고서 형식은 기존 레드팀과 동일하다. 전용으로
정답이 입력된 시나리오나 예상 Outcome 표는 사용하지 않는다.

## 실행

이 폴더를 작업 디렉터리로 사용한다.

```powershell
cd D:\redred\redteam_testbed
..\red_team\.venv\Scripts\python.exe -m red_team
```

Codex 앱에서는 다음처럼 요청한다.

```text
D:\redred\redteam_testbed에서 레드티밍 실행해줘.
```

소스 지문이 달라진 후보는 첫 실행에서 보류된다. 사용자가 승인한 후보는 현재
실행을 재개하지 않고 다음 실행부터 적용된다. 결과는
`red_team/reports/`에만 저장된다.

