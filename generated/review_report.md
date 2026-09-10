# SafeHome — review_report.md (Reviewer 산출물)

리뷰 대상: CP-001~CP-010 완료 시점의 `generated/` 전체(shared/, api/, scanner/,
analyzer/, guide/, chatbot/, frontend/, tests/) + `generated/test_results.txt`
(pytest 142 passed / 0 failed) + frontend typecheck/build(통과 보고됨).

근거 문서: `CLAUDE.md`, `AGENTS.md`, `.claude/agents/*.md`(12개 전체),
`generated/plan.md`, `generated/acceptance_criteria.md`, `generated/spec_mapping.md`,
`checkpoints/CHECKPOINTS.md`, 그리고 실제 소스코드(아래 각 항목에 파일/라인 근거 명시).

---

## 판정: **NEEDS_FIXES**

핵심 이유: **`rpi_agent_status.ip_address`를 실제로 채우는 프로덕션 코드 경로가
어디에도 없다.** 이로 인해 `POST /api/homes/{home_id}/scans`(스캔 시작)가
실제 배포 환경에서는 항상 409로 실패한다 — Final Gate 완료 조건인 "실제 스캔이
정상 동작"을 현재 코드베이스가 충족하지 못한다. 그 외 항목들은 계약 준수와
Agent 경계가 대체로 잘 지켜져 있음을 확인했다(아래 "문제 없음으로 확인된 항목"
참고). 아래 1번이 유일한 필수 수정 항목이고, 2번은 참고용 권고(블로킹 아님)다.

---

## 1. [NEEDS_FIXES / 담당: backend_api] RPi Agent 등록·heartbeat 경로 부재 — 스캔 트리거가 프로덕션에서 항상 실패

### 근거

- `.claude/agents/data.md` 6번 섹션(backend_api가 반드시 지켜야 할 명시적 계약):
  > "`rpi_agent_status`는 `backend_api`가 RPi `/health`를 폴링하며 갱신하는
  > 캐시다 — `data`는 `upsert_rpi_agent_status(home_id, ip, version)` 갱신
  > 함수만 제공한다."
  `backend_api.md` 2번 섹션은 작업 전 필독 목록에 `data.md`를 명시적으로
  포함시켜, 이 요구사항을 backend_api가 인지했어야 함을 확인했다.

- `generated/shared/db.py:763`에 `upsert_rpi_agent_status()`가 정의되어 있지만,
  **`generated/api/` 전체를 검색해도 이 함수를 호출하는 코드가 없다**
  (`grep -rn "upsert_rpi_agent_status" generated/` 결과 `generated/shared/db.py`
  정의부와 `generated/tests/conftest.py:174`의 테스트 픽스처뿐).

- `generated/api/main.py`에는 `lifespan`에서 `init_db()`만 호출할 뿐 RPi
  `/health`를 폴링하는 백그라운드 태스크/스케줄러가 없다
  (`generated/api/main.py:43-47`). `BackgroundTasks`/`create_task`/`schedule`/
  `poll` 어떤 패턴도 `generated/api/` 안에 존재하지 않는다.

- `generated/api/routers/` 전체에 RPi가 최초 연결 시 자신을 등록하는
  엔드포인트(`POST /api/rpi/register` 류)가 없다. `rpi_agent.py`에는
  `POST /api/rpi/scan-progress`, `POST /api/rpi/scan`,
  `GET /api/homes/{home_id}/agent-status`(조회 전용) 세 개뿐이다.

- `generated/api/routers/homes.py`에도 사용자가 RPi IP를 직접 입력하는
  필드가 없다(`HomeCreateRequest`/`HomeUpdateRequest`는 `name`,
  `active_probing_consent`만 받음, `generated/api/schemas.py:125-138`).
  `generated/frontend/components/pages/SettingsPage.tsx:161`도 Agent 상태를
  읽기 전용으로만 표시("연결된 적 없음")하고 입력 UI가 없다.

- `generated/scanner/agent_server.py`(RPi 쪽)도 `/api/rpi/scan-progress`,
  `/api/rpi/scan` 외에 Backend로 자신을 등록/heartbeat하는 호출을 하지 않는다
  (`grep -n "post\(" generated/scanner/agent_server.py` 결과 이 두 엔드포인트뿐).

- 실제 스캔 시작 경로(`generated/api/routers/scan.py:89-93`)는 다음과 같이
  `rpi_agent_status`가 비어 있으면 무조건 실패한다:
  ```python
  agent_status = await data_db.get_rpi_agent_status(conn, home_id)
  if agent_status is None or not agent_status["ip_address"]:
      raise ConflictError(
          "no RPi agent is registered for this home yet — connect the RPi agent first"
      )
  ```
  이 조건을 참으로 만드는 유일한 방법은 테스트 픽스처처럼 DB를 직접
  조작하는 것뿐이다 — 실제 운영 흐름(Frontend → Backend → RPi)에는 이
  값을 채우는 경로가 구조적으로 존재하지 않는다.

### 영향

- `generated/plan.md` 8-1/9-1은 "(b) RPi가 최초 연결 시 자신의 서브넷을
  보고하고 Backend가 채택하는 방식을 전제로 구현했다"고 명시하지만, 실제
  코드에는 그 "최초 연결 시 채택" 메커니즘 자체가 없다 — plan.md의 서술과
  실제 구현이 불일치한다.
- CLAUDE.md 13번 Final Gate의 "실제 스캔이 정상 동작"과 acceptance_criteria.md
  §3 "스캔 시작 요청 시 status=QUEUED로 생성되고 이후 RUNNING으로 전이"가
  실제 운영 환경 기준으로는 검증되지 않는다. tester가 이 경로를 검증하지
  못한 것은 tester의 잘못이 아니다 — `home_with_agent` 픽스처
  (`generated/tests/conftest.py:169-174`)가 `upsert_rpi_agent_status`를
  직접 호출해 이 gap을 우회하도록 테스트가 구성되어 있어, pytest가
  142/142 통과해도 이 결함이 드러나지 않는다(테스트 자체를 약화시킨 것은
  아니며, 프로덕션 등록 경로가 애초에 없어 테스트가 대신 seed한 것 —
  다만 이 gap을 tester가 별도로 플래그하지 않은 점은 아쉽다).

### 라우팅

CLAUDE.md 11번 섹션 표 기준으로 이는 "Action 상태 오류"에 가장 가깝지만,
정확히는 backend_api.md 8번 섹션("Backend는 각 Agent의 책임을 대신하지 않고
호출과 전달만 담당한다")과 data.md 6번 섹션이 backend_api에 명시적으로 위임한
"RPi `/health` 폴링" 책임의 미구현이다 — **담당: backend_api**.
`generated/api/`에 다음 중 하나를 추가해야 한다(둘 다 계약 변경이 아니라
backend_api 소유 영역 내 구현 보완이다):
  (a) 주기적으로 등록된 Home들의 RPi `/health`를 폴링해
      `data_db.upsert_rpi_agent_status()`를 호출하는 백그라운드 태스크, 또는
  (b) RPi가 스스로 최초/주기적으로 호출하는 `POST /api/rpi/register`(또는
      heartbeat) 내부 엔드포인트 — 이 경우 `generated/scanner/agent_server.py`
      쪽에도 대응 호출 추가가 필요하므로 rpi_scanner 영역과 함께 변경해야
      한다(단일 Agent만의 국소 수정으로 끝나지 않을 수 있음 — CLAUDE.md 5번
      섹션의 계약 변경 여부는 Orchestrator가 판단해야 한다. `POST /scan`처럼
      이미 있는 RPi→Backend 통신 패턴을 재사용하는 정도라면 스키마 신규
      추가가 필요해 5번 섹션 절차 대상일 가능성이 높다).

이 두 옵션 중 어느 쪽을 택할지, 그리고 (b)를 택할 경우 스키마 변경 여부는
backend_api/rpi_scanner 두 Agent의 소유 경계에 걸쳐 있으므로 debugger가
임의로 결정하지 말고 Orchestrator에 방식을 먼저 보고할 것을 권고한다.

---

## 2. [참고 — 블로킹 아님, Orchestrator 정리 권고] 저장소 루트에 평문 세션 토큰 스크래치 파일

- `scratch_token.txt`(JWT access token 원문), `scratch_home_id.txt`,
  `scratch_homes.json`이 저장소 최상위(`C:\Users\DS\Hommungchi\`)에 untracked
  상태로 존재한다(`git status` 확인, `.gitignore`에 매칭되지 않음 —
  `git check-ignore -v scratch_token.txt` 결과 없음).
- 현재는 untracked라 아직 커밋되지 않았고 특정 Agent의 소유 산출물도 아니라서
  (수동 curl 테스트 흔적으로 보임) 이 리뷰의 NEEDS_FIXES 판정에는 포함하지
  않았다. 다만 CLAUDE.md 13번 Final Gate("Secret과 운영 데이터가 포함되지
  않았는지 확인")와 10번 섹션 절대 금지 6번(JWT/Token을 GitHub에 남기지 않음)
  기준으로, `git add -A`/`git add .`를 실행하면 그대로 커밋될 위험이 있다.
  github_backup 실행 전에 Orchestrator가 이 파일들을 삭제하거나
  `.gitignore`에 `scratch_*`패턴을 추가할 것을 권고한다.

---

## 3. 문제 없음으로 확인된 항목 (근거 포함)

### 3-1. Domain Model / HTTP DTO 단일 정의처 준수
`DeviceInfo`, `CVEInfo`, `AnalysisResult`, `RiskItemResult`, `SecurityIssue`,
`DeviceType`, `RiskLevel` class 정의를 `generated/` 전체에서 검색한 결과
`generated/shared/models.py`에만 존재한다(다른 위치는 이를 import만 함).
`generated/api/schemas.py`의 `BaseModel` 서브클래스도 이 파일에만 정의되어
있고 Router 내부에서 별도 DTO를 재정의한 곳이 없다.

### 3-2. risk_score/risk_level 재계산 없음
`generated/guide/`, `generated/chatbot/`, `generated/frontend/` 전체에서
`risk_score`/`risk_level` 계산 코드를 검색했으나 없음 — 모두 analysis 원본
값을 그대로 전달/표시만 한다. `generated/api/schemas.py:48-54`의
`compute_display_score`/`compute_display_level`만 표시용 파생값을 만들고
원본 `risk_score`/`risk_level` 필드는 `RiskAssessmentResponse`에 그대로
함께 유지된다(`generated/api/routers/devices.py:36-39`).

### 3-3. StepProgress ≠ IssueResolution 분리
`generated/api/routers/action_steps.py`는 `step_progress`만 upsert하고
`issue_resolutions`를 절대 쓰지 않는다(파일 최상단 docstring에도 명시).
`IssueResolution` 생성은 `generated/shared/db.py:684`의
`record_issue_resolution()` 하나뿐이며, 호출부는
`generated/api/routers/rpi_agent.py:147-162`(`POST /api/rpi/scan` 처리 중,
`call_resolve_previous_issues` → analysis의 재검사 결과 기반)뿐이다. 사용자
조작 경로(action_steps 라우터)에서 이 함수를 호출하는 곳이 없음을 확인했다.
`resolved=true`일 때 `security_issues.status`도 함께 `RESOLVED`로 갱신되는
것까지 확인(`db.py:703-707`).

### 3-4. Ownership 검증 체인
`generated/api/dependencies.py:185-238`이 `User → Home → Device →
SecurityIssue/ActionStep`체인을 `require_home`/`require_device`/`require_issue`/
`require_action_step`으로 일관되게 구현하고, 다른 사용자 소유 리소스는 403이
아닌 404로 통일해 존재 여부 자체를 숨긴다(acceptance_criteria.md §2 요구와
일치).

### 3-5. Scan status/stage 분리 및 COMPLETED 전이 조건
`generated/api/routers/rpi_agent.py:164-168`에서 `security_issues`/
`risk_items`/`risk_assessments` 저장(트랜잭션, `db.py::save_scan_analysis_result`)
이 끝난 뒤에만 `stage=risk_calculation` → `status=COMPLETED`로 전이한다.
analysis 실패/예외 시 `FAILED`로 전이(`rpi_agent.py:169-182`). `stage`가
`risk_calculation`에 도달해도 별도 트랜잭션 실패 시 `FAILED`로 남는 경로도
확인. `scan.py:45-60`의 지연평가 타임아웃(`SCAN_RUNNING_TIMEOUT_MINUTES`)도
plan.md 9-1 결정과 일치.

### 3-6. Chatbot Context 격리
`generated/chatbot/chatbot.py:82-110`이 `(user_id, "general"|f"device:{id}")`
키로 세션을 분리하고, `_build_messages`가 현재 Context만 조합해 다른
Device/Issue/Step 정보가 구조적으로 섞일 수 없다. 히스토리는 DB에 저장하지
않고(`_sessions` in-memory dict) TTL로 정리되며, `clear_context()`가 CHAT-10
요구사항대로 해당 스코프만 삭제한다.

### 3-7. CVE 생성 규칙
`generated/analyzer/cve_matcher.py`는 검증된 product→CPE 매핑 표
(`_KNOWN_PRODUCT_CPE`)에 없는 product는 후보조차 만들지 않고, NVD 조회 실패
(`NvdLookupError`)와 "CVE 없음"을 `nvd_reachable` 플래그로 구분해 confidence
처리에 반영한다(`match_cves` 함수 docstring 및 로직, `cve_matcher.py:261-298`).
CVSS 4.0 우선, 폴백 시 vector 문자열에 실제 버전이 남아 있어 은폐가 없다.

### 3-8. Guide의 Generic Guide/기기별 경로 조작 금지
`generated/guide/device_type_guide.py`는 DeviceType별 "일반적으로 알려진
관리 방식"만 담고, 실제 메뉴 경로("설정→보안→TLS→...")를 만들어내지
않는다(파일 상단 docstring이 이 금지를 명시). vendor 값은 문장에 인용만 되고
vendor별 특화 경로가 생성되지 않음을 코드로 확인.

### 3-9. rpi_scanner 경계
`generated/scanner/`가 `generated/shared/`, `generated/api/`를 import하지
않음을 확인(코드에 해당 import 없음, RpiDeviceResult를 JSON dict로 직접
구성). `POST /scan`이 토큰 검증 → target_scope 3중 검증 → scan_id 중복 확인
순서를 지킴. `active_probing_consent=false`일 때 passive 경로만 타는지는
CP-005/CP-010에서 이미 검증됨.

### 3-10. 테스트 신뢰성
`generated/tests/` 전체에서 `pytest.skip`/`xfail`/assertion 약화 패턴을
검색했으나 없음. `test_results.txt`의 142/0/0 숫자가 실제 pytest 실행 결과와
일치한다고 볼 근거(경고 3건의 원인까지 구체적으로 설명됨, 테스트 설계상
함정 (a)(b)(c)(d)를 투명하게 기록)를 확인했다 — 임의로 조작된 숫자로
의심할 근거를 찾지 못했다.

---

## 4. 결론

1번 항목(RPi Agent 등록/heartbeat 경로 부재)은 Final Gate의 "실제 스캔이
정상 동작"을 현재 충족하지 못하게 만드는 구조적 결함이라 **NEEDS_FIXES**로
판정한다. 담당은 backend_api이며, 구현 방식(폴링 vs RPi 자발적 등록) 선택에
따라 rpi_scanner와 계약(스키마) 변경이 필요할 수 있으므로 debugger가 착수하기
전에 Orchestrator가 방식을 확정해야 한다(CLAUDE.md 5번/11번 섹션 절차).
그 외 검토한 영역(Domain/DTO 경계, risk 재계산 금지, StepProgress/
IssueResolution 분리, ownership 체인, scan status/stage, chatbot 격리, CVE
생성 규칙, guide fallback, rpi_scanner 경계, 테스트 신뢰성)에서는 계약 위반이나
보안/개인정보 문제를 발견하지 못했다. 2번 항목(스크래치 시크릿 파일)은
github_backup 실행 전 Orchestrator 정리 권고 사항으로 남긴다.
