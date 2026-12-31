# SafeHome Red Teaming Agent — 코드 기반 단독 실행

단독 실행은 먼저 `generated/`의 Python 소스를 AST로 분석한다. 파일/함수/라우트,
입력 인자, 인증·소유권 검사 후보, 호출 관계와 sink 후보로 검증 루트를 구성하고,
기존 승인 범위 안에서 대조군/공격 요청을 실행해 JSON·Markdown 보고서를 남긴다.
분석 대상 소스를 실행하거나 LLM으로 전송하지 않는다. 검증 단계에서만 자체 ASGI 앱을 import한다.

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
python -m red_team                          # 기본: 코드 분석 → 계획 → 격리 검증 → 보고서
python red_team/__main__.py                 # 파일 직접 실행도 동일
python -m red_team --analyze-only            # 앱 import/DB/HTTP 없이 분석·계획만
python -m red_team --mode templates         # 기존 고정 시나리오 회귀 실행
python -m red_team --report-dir red_team/reports/custom
python -m red_team --no-approval-prompt      # CI/자동 실행: 승인 질문 없이 보고서만 생성
python -m red_team --approve-candidate RTC-... --proposal red_team/reports/approval_proposal_<run_id>.json
```

이 작업 환경에서는 기존 `.venv_frontend_test`의 기반 Python이 없어 실행되지 않았다.
검증용으로 구성한 별도 환경을 사용하려면 PowerShell에서:

```powershell
.\red_team\.venv\Scripts\python.exe -m red_team
.\red_team\.venv\Scripts\python.exe -m red_team --analyze-only
.\red_team\.venv\Scripts\python.exe -m pytest red_team/tests/ -q
```

다른 환경의 의존성 설치: `python -m pip install -r generated/api/requirements.txt pytest pytest-asyncio`.

- 실제 네트워크 스캔은 수행하지 않는다. `trigger_rpi_scan`을 모의로 주입해 호출
  여부와 인자만 관찰한다(실제 RPi 호출 없음).
- CLI는 외부 `SAFEHOME_DB_PATH`가 있어도 매번 새 임시 디렉터리에 DB를 만들고
  종료 시 폐기한다. 실제 인증 설정도 재사용하지 않는다. 이미 앱을 import한 프로세스에서
  CLI를 재호출하면 중단하므로 새 Python 프로세스로 실행한다.
- 종료 코드: 정상 완료/분석 전용 0, 정책 하드 중단·실행 오류·검증 대상 0개는 2. `VULNERABLE` 발견은 "실행
  실패"가 아니라 보고 대상이므로 종료 코드를 0 으로 둔다.
- 사람이 직접 실행한 CMD/PowerShell TTY에서 보류 후보가 있으면 종료 시
  `[N] 보류 / [R] READ_ONLY / [I] ID 선택 / [A] 전체`를 묻는다. 전체 승인은
  상태 변경·삭제 후보가 포함되므로 `ALL`을 한 번 더 입력해야 한다.
  stdin/stdout이 TTY가 아닌 CI·파이프 실행은 멈추지 않고 보고서만 남긴다.

## 테스트

```bash
python -m pytest red_team/tests/ -v
```

- `test_policy.py` — 허용 목록·base_url 하드 중단(단위)
- `test_validators.py` — 세 판정 규칙의 VULNERABLE/SECURE/INCONCLUSIVE(단위)
- `test_scenarios_e2e.py` — 실제 앱에 세 시나리오 실행, 대조군 성립·판정·보고서 생성
- `test_discovery.py` — import 별칭/의존성/호출 체인, 입력/sink, 원문 비저장,
  소스 변경에 따른 계획 변경, 분석 오류, 미승인 대상, mock 지점 상실,
  런타임 라우트 불일치, CLI 기본/직접 실행, 기존 DB 격리, ASGI 실제 타임아웃

## 분석 → 계획 → 검증

1. `discovery.py`: `generated/`의 Python 파일을 읽고 함수와 import 별칭을 색인한다.
   라우트의 입력과 `Depends`를 따라 로컬 함수 호출 그래프를 순회한다.
   인증/권한 검사 후보와 DB·파일·프로세스 실행·외부 통신·스캐너 호출 후보를 기록한다.
2. `planner.py`: 호출 가능한 sink 후보, 사용자 지정 자원 ID, 인식된 권한 검사 유무로
   검증 순서를 결정한다. 이 순위는 검증 순서용이며 Analysis의 위험 점수가 아니다.
   권한 검사가 안 보이는 라우트도 검사 후보에서 제거하지 않는다.
3. 실행 어댑터는 기존 JSON 3개의 fixture·요청·판정 기준을 재사용하고, 승인된
   조회 API 12개에는 명시적인 조회 어댑터를 사용한다. 목록 응답은 A의 자원이
   정상 표시되면서 B의 자원이 섞이지 않는지 함께 검사한다.
   소스에 없는 라우트는 실행하지 않으며, 후보는 `PENDING_APPROVAL`,
   `STALE`, `APPROVED_PENDING_ADAPTER`, `READY`로 분리한다. `READY`만 실행한다.
   정적 분석 실패 시 고정 실행으로 폴백하지 않는다.
   discovery 모드에서 사용자 지정 `scenarios_dir`는 사용하지 않는다.
4. 승인된 새 후보는 `adapter_catalog.py`의 검토된 가족 템플릿에 코드 분석
   근거를 바인딩해 fixture·대조군·공격·observer·validator·mock 사양을
   `generated_adapters/` 아래에 자동 생성한다. 런타임이 격리 실행할 수 있는 가족만
   `READY`가 된다.
5. `orchestrator.py`: 실제 앱의 등록 경로·메서드·함수·파일과 대조한 후 기존
   `PolicyGate`를 다시 거친다. 새 기능 때문에 테스트 대상 앱 코드를 수정하지 않는다.
6. 보고서의 `analysis`에는 소스/계획 해시, 후보별 파일·줄·함수·입력·호출 체인,
   선택/제외 이유, 분석 오류, 발견되지 않은 승인 대상과 실행 순서가 담긴다.
   실행 결과는 `generation_status=CODE_ANALYSIS`, 최소 응답 증거와 소스 근거를 포함한다.
   분석 전용은 `results=[]`, `execution_started=false`이므로 보안 판정과 구분한다.

라이브러리의 기존 `await run(config)` 호출은 고정 시나리오와 반환 형식을 유지한다.
코드 분석 흐름은 `plan = build_plan(config)` 후 `await run(config, plan=plan)`으로 사용한다.
CLI와 달리 라이브러리 사용자는 기존처럼 앱 import 전에 격리 테스트 환경을 준비해야 한다.

## 분석 한계

- Python AST의 정적 호출 관계이며 완전한 taint 분석·실행 경로 증명이 아니다.
  sink 호출이 발견되어도 취약점으로 확정하지 않는다. 동적 dispatch, 중첩 함수,
  클래스 메서드 내부, 라우터 수준 의존성/include prefix는 완전히 해석하지 못한다.
- 파일 500개, 파일당 1MB, 라우트당 호출 깊이 8/함수 120개로 제한한다.
  파싱 실패/제한 도달은 보고서 진단 또는 `truncated`에 남긴다.
- 자동 생성기는 임의 Python 코드나 exploit 페이로드를 만들지 않고,
  분석 근거를 검토된 심볼릭 템플릿에 컴파일한다. 지원하지 않는 가족,
  부족한 mock seam, 별도 서비스 transport는 구체적 이유와 함께 보류한다.

검증 기록 (2026-09-27): `red_team/tests/` **79 passed**. 기본 단독 실행은
파일 38개/라우트 후보 37개에서 `READY` 17개를 선택해 `SECURE` 17개를 기록했다.
기존 3개에 기기 위험 항목, Home 목록·Agent 상태·기기·스캔·보안 이슈,
스캔 상세, 이슈 상세·가이드·해결 상태, 알림 목록, 알림 설정 조회가 추가됐다.
나머지 22개 후보는 사용자가 전체 승인했고 사양 22개가 자동 생성됐다.
이 중 API `/health`와 로그아웃 인증 경계 2개가 런타임 검증을 통과해 새로
`READY`가 됐다. 나머지 20개는 상태 관찰·전용 fixture·별도 Scanner transport
등의 실행 primitive가 아직 지원되지 않아 `APPROVED_PENDING_ADAPTER`로 보류된다.

## Attack Memory와 승인

`attack_memory.jsonl`은 발견·실행 이력이고 승인 자체가 아니다. 승인은
`approval_registry.json`의 메서드·경로·소스 지문으로 관리한다. 소스가 바뀌면
기존 승인은 `STALE`이 되어 자동 실행되지 않는다. 실행 어댑터가 없는 후보를
승인하면 `APPROVED_PENDING_ADAPTER`로 보류된다.

실행 끝에 `approval_proposal_<run_id>.json/.md`를 만든다. 각 후보의 근거,
안전 분류, sink, 외부 부작용 가능성, 승인 후 상태를 검토한 후 선택 ID만
`--approve-candidate`로 등록한다. 승인은 다음 run에서부터 적용되며 현재 run은
재개하지 않는다. 이 승인은 공격 검증 범위만 늘리며 앱 코드를 수정하지 않는다.

현재 파이프라인은 87개 정적 위협 가설을 만들고, `INCONCLUSIVE` 또는 일시 실행
오류만 승인된 동일 시나리오로 최대 한 번 재계획한다. `VULNERABLE` 결과에는
CIA 영향 차원, 관찰된 범위와 인접 표면을 기록하지만 애플리케이션 위험 점수는
계산하지 않는다. `attack_memory.jsonl`의 과거 `VULNERABLE`·`INCONCLUSIVE`
대상은 다음 실행의 검증 우선순위에 반영한다.

확장된 조회 검증은 임시 DB에 A/B 소유 자원과 합성 분석·가이드 결과를 넣는다.
합성 이슈는 실제 발견이 아니며 위험 점수도 계산하지 않는다. 실행 후 이 run의
하위 행만 정리하며, 별도 run의 행이 남는지 테스트한다. 실제 네트워크 호출,
계정 삭제, 챗봇 호출, RPi 결과 제출, 쓰기·취소 API는 아직 승인 대상이 아니다.
대상 앱의 기존 HTTP 422 상수에 대한 Starlette 사용 중단 예정 경고 1개가 남아 있다.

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

## 이번 범위에서 구현하지 않은 것

무인 LLM 호출(`llm_client.py`), 자동 패치, 패치 후 재검증 루프, Secure Coding Agent
연계, 입력 변형·자유로운 다단계 공격. 소스 AST 기반 공격 표면 분석은 이번 변경에 포함한다.
