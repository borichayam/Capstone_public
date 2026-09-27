# SafeHome Red Teaming Agent (1차 구현 범위)

실행 중인 SafeHome ASGI 앱에 대해 **허용된 접근-제어 시나리오**를 공격/대조군
쌍으로 실행하고, 규칙 기반으로 판정한 뒤 JSON·Markdown 보고서로 남긴다.

## 소유·경계 (Orchestrator 결정 CP-016)

- 이 디렉터리는 12개 `generated/` 에이전트 어디에도 속하지 않는 **독립 보안-테스트
  도구**다. `generated/`의 코드는 **읽기/ import 만** 하며(conftest 와 동일한 gray-box
  방식) 어떤 소유 디렉터리도 수정하지 않는다(CLAUDE.md §10-3 준수).
- `red_team/`은 저장소 최상위(`generated/` 바깥)에 둔다.
- **github_backup push 대상이 아니다.** 보고서는 gitignore 된 `red_team/reports/`
  로만 출력한다(증거 포함).

## 실행 방법

저장소 루트에서:

```bash
python -m red_team                    # 세 시나리오 실행 + 보고서 생성
python -m red_team --report-dir DIR   # 보고서 출력 경로 지정
```

- 실제 네트워크 스캔은 수행하지 않는다. `trigger_rpi_scan`을 모의로 주입해 호출
  여부와 인자만 관찰한다(실제 RPi 호출 없음).
- 테스트 전용 임시 SQLite DB 에서만 실행한다(운영 `safehome_devtest.db`와 분리).
- 종료 코드: 정상 완료 0, base_url 정책 하드 중단 2. `VULNERABLE` 발견은 "실행
  실패"가 아니라 보고 대상이므로 종료 코드를 0 으로 둔다.

## 테스트

```bash
python -m pytest red_team/tests/ -v
```

- `test_policy.py` — 허용 목록·base_url 하드 중단(단위)
- `test_validators.py` — 세 판정 규칙의 VULNERABLE/SECURE/INCONCLUSIVE(단위)
- `test_scenarios_e2e.py` — 실제 앱에 세 시나리오 실행, 대조군 성립·판정·보고서 생성

## 세 시나리오 (설계서 §6)

| ID | 대상 | 불변식 | 대조군 | 위반 판정 |
|---|---|---|---|---|
| RT-IDOR-001 | `GET /api/devices/{device_id}` | A는 B 기기를 조회 못 함 | B가 자기 기기 200 + `id==device_b` | A가 200 + `id==device_b` |
| RT-AUTHZ-002 | `GET /api/users/me` | 익명은 보호 데이터 접근 못 함 | 인증 A가 200 + 본인 id/email | 익명이 200 + 사용자 데이터 |
| RT-IDOR-003 | `POST /api/homes/{home_id}/scans` | A는 B home에 스캔 시작 못 함 | A가 자기 home 202 + 모의 trigger 1회 | A가 B home에 202/스캐너 트리거 |

`SECURE`는 해당 시나리오·관찰 범위에서 위반이 없었다는 뜻이지 서비스 전체가
안전하다는 판정이 아니다.

## ChatGPT/Codex 실행 절차 (설계서 §5 · 1차 범위)

1차 구현에는 프로그램 내부의 무인 LLM 호출(`llm_client.py`)이나 OpenAI API 키가
필요하지 않다. 실제 요청·범위 통제·판정은 모두 코드가 수행한다. Codex 는 저장소를
열어 다음을 대화형으로 지원한다:

1. `python -m red_team` 로 실행하고 `red_team/reports/`의 결과를 검토한다.
2. 판정이 `INCONCLUSIVE`면 대조군 실패 원인(fixture 준비/타임아웃/서버 오류)을 본다.
3. 허용된 시나리오(`scenarios/*.json`)를 수정한다. **허용 목록(`config.py`
   `ALLOWED_TARGETS`)에 없는 대상은 시나리오로 추가해도 `PolicyGate`가 막는다** —
   프롬프트나 대화로 허용 목록을 넓힐 수 없다(설계서 §7).
4. 같은 시나리오를 재실행해 `run_id`·`config_hash`로 재현성을 확인한다.

## 이번 범위에서 구현하지 않은 것 (설계서 §1, §10)

무인 LLM 호출(`llm_client.py`), 자동 패치, 패치 후 재검증 루프, Secure Coding Agent
연계, OpenAPI 기반 공격 표면 자동 추출, 입력 변형·다단계 공격.
