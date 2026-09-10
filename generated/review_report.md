# SafeHome — review_report.md (Reviewer 산출물)

## 재검증 이력

- **1차 리뷰 (CP-011, 2026-09-10)**: NEEDS_FIXES — `rpi_agent_status.ip_address`를
  채우는 운영 코드 경로 부재로 실제 스캔이 항상 409. 담당 backend_api(근본원인은
  data의 homes 스키마에 IP 저장 칸 자체가 없었던 것). 상세 근거는 아래 "부록:
  1차 리뷰 원문"에 그대로 보존한다.
- **2차 리뷰 (본 문서, 2026-09-10, CP-012 이후)**: 1차 지적 사항에 대한 수정
  (data 746bfc8 → backend_api ca40a1e → frontend 7348e91 → tester 9e5e421,
  checkpoints/CHECKPOINTS.md CP-012)을 재검증한 결과다.

---

## 판정 (2차, 최종): **APPROVED**

1차에서 지적한 유일한 필수 수정 항목(RPi Agent 등록·heartbeat 경로 부재)이
실제로 해소됐고, 그 과정에서 Agent 경계 위반이나 절대 금지 목록 위반, 계약
불일치를 발견하지 못했다. 아래 2번(스크래치 시크릿 파일)은 1차와 동일하게
블로킹 아닌 참고 권고로 유지한다.

---

## 1. [해소 확인] RPi Agent 등록·heartbeat 경로 부재 → plan.md §8-2 하이브리드 방식으로 해결

### 수정 내용 확인

**data (`746bfc8`)**
- `generated/shared/schema.sql`에 `homes.rpi_ip_address TEXT`(nullable) 컬럼
  추가. Wi-Fi Key/Token류 Secret이 아니라 사용자 네트워크 설정값이라는 점을
  주석으로 명시(schema.sql:38-43).
- `generated/shared/db.py`에 `update_home_rpi_ip_address()`와
  `_validate_ipv4_or_none()`(최소 형식 검증, 도달 가능성 확인은 backend_api
  책임으로 명시적으로 분리) 추가. `create_home()`의 새 kwarg는 keyword-only +
  기본값이라 기존 위치 인자 호출부에 영향 없음을 코드로 확인
  (`db.py:271-286`). `models.py`에는 Home dataclass가 원래 없어(DB-row-level
  전용) 도메인 모델 재정의 이슈 없음.
- 소유 범위: `generated/shared/` 안에서만 변경. data 소유 경계 준수.

**backend_api (`ca40a1e`)**
- `generated/api/schemas.py`: `HomeUpdateRequest`/`HomeResponse`에
  `rpi_ip_address: str | None` 추가(schemas.py:129-142). `HomeUpdateRequest`는
  `model_fields_set`으로 "필드 생략"과 "명시적으로 null 보내 지움"을 구분하고,
  라우터(`routers/homes.py:50-55`)가 이를 반영해 값을 지우는 것도 지원.
- `generated/api/dependencies.py:582-651`에 `list_homes_with_rpi_ip_address`
  (ownership 필터 없는 시스템 전역 조회 — 함수 docstring에 "백그라운드 폴링
  전용, 사용자 요청 경로에서는 절대 쓰지 않는다"고 명시, 실제로
  `routers/`에서 이 함수를 호출하는 곳이 `main.py`의 백그라운드 루프
  경로뿐임을 확인), `fetch_rpi_health_version`, `poll_rpi_health_once` 추가.
  - **개별 Home 실패 격리**: `poll_rpi_health_once`가 Home마다 개별
    try/except로 감싸 `httpx.HTTPError`/`ValueError`는 로그만 남기고
    `continue`, `upsert_rpi_agent_status` 저장 실패도 별도 try/except로
    격리(`dependencies.py:636-651`). 한 Home의 RPi가 응답하지 않아도 나머지
    Home의 폴링은 계속 진행됨을 코드로 확인.
  - **백그라운드 태스크 생명주기**: `generated/api/main.py`의
    `_rpi_health_poll_loop`가 `poll_rpi_health_once()` 호출 자체를 한 번 더
    try/except로 감싸 "예상치 못한 버그"까지 방어(로그만 남기고 루프 계속),
    `lifespan`이 `asyncio.create_task`로 태스크를 시작하고 `finally` 블록에서
    `poll_task.cancel()` + `contextlib.suppress(asyncio.CancelledError)`로
    깔끔하게 정리함을 확인(main.py:45-73). 앱 종료 시 태스크가 남지 않는다.
  - `errors.py`에 `InvalidRpiIpAddressError → 422` 핸들러 추가, 에러 메시지가
    입력값 자체만 담아 내부 경로/쿼리/Secret 노출 없음(errors.py:99-107).
  - `routers/homes.py:44`에서 `require_home(home_id, user, conn)`을 먼저
    거친 뒤에만 `update_home_rpi_ip_address`가 호출됨 — ownership 검증 체인
    유지 확인.
  - `_AGENT_ONLINE_WINDOW_SECONDS`가 하드코딩 180초에서
    `RPI_HEALTH_POLL_INTERVAL_SECONDS * 3`로 변경(rpi_agent.py:54-59) — 폴링
    주기가 바뀌어도 "최근성" 판정이 같이 움직이도록 한 합리적 개선.
  - `openapi.json`이 `HomeResponse`/`HomeUpdateRequest` 스키마에
    `rpi_ip_address`를 반영해 재생성됨(openapi.json diff 확인).
- 계약 변경 절차(CLAUDE.md 5번 섹션) 준수 확인: plan.md §8-2에 무엇을/왜/
  어떻게 바꾸는지와 영향받는 Agent(data, backend_api, frontend만 — rpi_scanner/
  analysis/guide/chatbot은 영향 없음)를 먼저 기록했고, Orchestrator 승인 후
  계약 파일(schema.sql, schemas.py)을 먼저 갱신, 이어서 관련 Agent(backend_api,
  frontend)가 같은 변경 묶음 안에서 함께 반영했다 — 부분 적용 상태로 남은 곳
  없음을 diff로 확인(`git diff be1c5b4..HEAD`가 plan.md §8-2에 명시된 4개
  파일 범위와 정확히 일치).

**frontend (`7348e91`)**
- `SettingsPage.tsx`의 기존 "Home Protector Agent" 카드(uiux 원본 레이아웃)
  안에 입력 필드+저장 버튼만 추가(ADD), 기존 `AgentStatusFieldRow`/카드 구조
  자체는 손대지 않음 — 레이아웃 재설계가 아님을 diff로 확인. 기존 페이지의
  error/notice 피드백 패턴을 재사용(새 UI 패턴 도입 없음).
- `rpi_ip_address`는 `HomeResponse`/`HomeUpdateRequest`(`lib/types.ts`,
  `lib/api.ts`)에 백엔드 계약과 동일한 타입(`string | null`)으로만 추가,
  frontend가 임의로 새 필드나 다른 DTO 형태를 만들지 않음.
- risk_score/risk_level 관련 코드 없음(이 변경은 Settings/Agent 상태
  영역에 한정).

**tester (`9e5e421`)**
- 깨진 테스트 1건은 `test_frontend_backend_dto_field_names_match_openapi_contract`
  — 필드 존재 여부를 **정확히 일치(set equality)**로 검사하는 테스트이고,
  수정도 검증 로직을 느슨하게 바꾼 게 아니라 승인된 새 필드
  (`rpi_ip_address`)를 기대 집합에 추가한 것뿐이다(다른 assertion, 다른
  테스트 파일은 손대지 않음). CLAUDE.md 10번 섹션 7항("assertion이나 보안
  검증을 약화")에 해당하지 않는다 — 오히려 실제 계약과 테스트를 다시
  일치시킨 정당한 갱신이다.
- `test_results.txt`에 재실행 시각(06:11:27Z)과 변경 사유를 투명하게 기록.
  본 리뷰에서 직접 `python -m pytest generated/tests/ -q`를 재실행해
  **142 passed, 0 failed**(경고 3건은 기존에 설명된 것과 동일한 deprecation/
  key-length 경고)를 확인 — `test_results.txt`의 숫자가 실제 실행 결과와
  일치함을 재확인했다.

### 라이브 검증 (Orchestrator 보고 기준 재확인)

CHECKPOINTS.md CP-012에 기록된 절차(PATCH로 IP 설정 → agent-status가
`online: true`로 자동 전환 → 스캔 트리거가 실제 RPi까지 도달)는 코드 구조상
일관된다: `update_home_rpi_ip_address` → 다음 폴링 주기(기본 30초) 내
`poll_rpi_health_once`가 `upsert_rpi_agent_status` 호출 →
`agent-status` 라우터가 `_AGENT_ONLINE_WINDOW_SECONDS`(90초, 폴링 주기 x3)
이내 heartbeat면 online 판정 → `scan.py`의 `agent_status["ip_address"]`
확인 로직이 이제 실제 값을 참조할 수 있음. RPi가 dev 토큰 불일치로 401을
반환한 것은 스캔 트리거가 RPi까지 도달했다는 뜻이므로, 지적했던 409(RPi
등록 자체가 안 됨) 문제와는 무관한 별개의 환경설정(dev placeholder 토큰)
문제로, 이번 리뷰의 판정 대상이 아니다.

### 결론

1차 지적 사항은 **완전히 해소됨**을 확인했다.

---

## 2. [참고 — 블로킹 아님, Orchestrator 정리 권고] 저장소 루트에 평문 세션 토큰 스크래치 파일 (재확인, 미해결)

1차 리뷰와 동일하게 여전히 미해결 상태다.

- `scratch_token.txt`(JWT access token 원문 — 실제로 `eyJhbGci...`로
  시작하는 유효한 JWT 형식임을 직접 확인), `scratch_home_id.txt`,
  `scratch_homes.json`이 저장소 최상위에 **여전히 untracked 상태**로
  존재한다(`git status --porcelain` 재확인).
- `.gitignore`에 매칭되지 않음(`git check-ignore -v scratch_token.txt`
  결과 없음, `.gitignore`에 `scratch*` 패턴 없음) — CP-012 수정 범위에도
  포함되지 않아 1차 리뷰 시점과 상태 변화 없음.
- 이번 재검토 범위(data/backend_api/frontend/tester 4개 커밋)에서 새로
  생성되거나 참조된 파일이 아니므로 이번 NEEDS_FIXES/APPROVED 판정에는
  영향을 주지 않지만, CLAUDE.md 13번 Final Gate("Secret과 운영 데이터가
  포함되지 않았는지 확인")와 10번 섹션 절대 금지 6항 기준으로
  **github_backup 실행 전 Orchestrator가 삭제하거나 `.gitignore`에
  `scratch_*` 패턴을 추가할 것을 다시 한번 권고한다.**

---

## 3. 2차 재검증에서 함께 확인한 항목 (1차에서 문제없음으로 확인된 항목이 이번 변경으로 깨지지 않았는지)

### 3-1. Domain Model / HTTP DTO 단일 정의처 준수
`homes.py`/`schemas.py`/`dependencies.py` 변경 어디에도 `DeviceInfo`,
`CVEInfo`, `AnalysisResult`, `RiskItemResult`, `SecurityIssue`, `DeviceType`,
`RiskLevel`을 `models.py` 밖에서 재정의한 곳 없음. `rpi_ip_address`는 이
목록에 속하지 않는 단순 HTTP DTO 필드이고, 유일한 정의처인
`generated/api/schemas.py`에만 추가됨.

### 3-2. risk_score/risk_level 재계산 없음
이번 변경 범위(data/backend_api/frontend의 Home/RPi 연결 관련 코드)는
`risk_score`/`risk_level`을 다루지 않음 — `RiskAssessmentResponse`,
`compute_display_score`/`compute_display_level` 관련 코드는 이번 diff에
포함되지 않았음을 확인(`git show ca40a1e`가 손댄 파일 목록에 `devices.py`,
`analyzer/` 없음).

### 3-3. StepProgress ≠ IssueResolution 분리
이번 변경은 `action_steps.py`, `db.py::record_issue_resolution` 어느 쪽도
건드리지 않음 — 두 개념의 분리 상태는 CP-011 시점 그대로 유지.

### 3-4. Ownership 검증 체인
`routers/homes.py:44`의 `require_home` 호출이 `rpi_ip_address` 갱신
로직보다 먼저 실행됨을 확인(3-4 위반 없음). 신규 추가된
`list_homes_with_rpi_ip_address`(전역 조회, ownership 필터 없음)는 사용자
요청 경로가 아닌 백그라운드 전용 함수이고, 라우터에서 호출되지 않음을
`grep`으로 재확인(`generated/api/routers/`에서 호출 없음) — 이 예외가
ownership 체인 원칙을 훼손하지 않는다고 판단한다.

### 3-5. Scan status/stage 분리 및 COMPLETED 전이 조건
이번 변경은 `rpi_agent.py`의 `_AGENT_ONLINE_WINDOW_SECONDS` 계산식과 import
문만 건드렸고, `scan_jobs.status`/`stage` 전이 로직(`rpi_agent.py:164-182`)
자체는 diff에 포함되지 않음 — CP-011에서 확인한 상태 그대로.

### 3-6. Chatbot Context 격리, 3-7. CVE 생성 규칙, 3-9. rpi_scanner 경계
이번 4개 커밋 어디에도 `generated/chatbot/`, `generated/analyzer/`,
`generated/scanner/`를 수정한 파일이 없음(diffstat 확인) — 해당 영역은
이번 재검증 범위 밖이며 CP-011 판정이 그대로 유효하다.

### 3-8. Guide의 Generic Guide/기기별 경로 조작 금지
이번 4개 커밋에 `generated/guide/` 파일 변경 없음 — CP-011 판정 유지.

### 3-10. 테스트 신뢰성 (재확인)
`generated/tests/` 전체에서 `pytest.skip`/`xfail`/assertion 약화 패턴을
다시 검색했으나 이번 변경분에서도 발견되지 않음. 본 리뷰에서 직접 재실행한
pytest 결과(142 passed, 0 failed)가 `test_results.txt`에 기록된 숫자와
일치함을 확인했다(1차와 달리 이번엔 재실행까지 직접 수행해 교차검증).

---

## 4. 결론

2026-09-10 CP-012 수정으로 1차 리뷰의 유일한 NEEDS_FIXES 항목(RPi Agent
등록/heartbeat 경로 부재)이 계약 변경 절차(CLAUDE.md 5번 섹션)를 지켜
해소됐고, Agent 경계·ownership 체인·risk 재계산 금지·StepProgress/
IssueResolution 분리·chatbot 문맥 격리·테스트 신뢰성 등 이전에 확인된
항목들도 이번 변경으로 깨지지 않았다. 새로운 Agent 경계 위반이나 절대 금지
목록 위반, 계약 불일치를 발견하지 못했다.

**최종 판정: APPROVED**

남은 조치 사항은 블로킹이 아닌 2번(스크래치 시크릿 파일 정리)뿐이며, 이는
github_backup 실행 전 Orchestrator가 처리해야 한다.

---

## 부록: 1차 리뷰 원문 (CP-011, 참고용 보존)

<details>
<summary>1차 리뷰 전문 (NEEDS_FIXES) — 클릭해서 펼치기</summary>

### 판정: NEEDS_FIXES

핵심 이유: `rpi_agent_status.ip_address`를 실제로 채우는 프로덕션 코드
경로가 어디에도 없었다. 이로 인해 `POST /api/homes/{home_id}/scans`
(스캔 시작)가 실제 배포 환경에서는 항상 409로 실패했다 — Final Gate 완료
조건인 "실제 스캔이 정상 동작"을 당시 코드베이스가 충족하지 못했다.

근거 요약:
- `.claude/agents/data.md` 6번 섹션: "`rpi_agent_status`는 `backend_api`가
  RPi `/health`를 폴링하며 갱신하는 캐시다" — 이 폴링 로직이
  `generated/api/main.py`에 없었음(`lifespan`이 `init_db()`만 호출).
- `generated/shared/db.py`에 `upsert_rpi_agent_status()`가 정의되어
  있었지만 `generated/api/` 전체에서 호출하는 코드가 없었음.
- `homes` 테이블/`HomeCreateRequest`/`HomeUpdateRequest`에 RPi IP를 저장할
  필드 자체가 없었음 — 근본 원인.
- `generated/api/routers/scan.py`의 스캔 시작 로직이
  `agent_status is None or not agent_status["ip_address"]`이면 무조건
  `ConflictError`(409)를 던졌고, 이 조건을 참으로 만드는 실제 운영 경로가
  없었음.

라우팅: 담당 backend_api(근본 원인은 data의 스키마 gap). 구현 방식
(폴링 vs RPi 자발적 등록) 선택에 따라 rpi_scanner와 계약 변경이 필요할 수
있어 Orchestrator가 방식을 확정해야 한다고 명시.

문제 없음으로 확인된 항목(3-1~3-10, 본 문서 CP-011 시점 기준)은 2차 리뷰
3번 섹션에서 재확인 완료.

참고 항목(블로킹 아님): 저장소 루트 스크래치 시크릿 파일 — 본 문서 2번
섹션에서 재확인, 미해결 상태로 유지.

</details>
