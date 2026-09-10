# SafeHome — plan.md (Planner 산출물)

작성 Agent: planner
근거 문서: `CLAUDE.md`, `AGENTS.md`, `.claude/agents/*.md`(12개), `uiux/app/page.tsx` 등 uiux 전체
`SafeHome_기능명세표_원본.md`는 저장소 어디에도 존재하지 않는다 — 자세한 내용과 대체 근거는
`generated/spec_mapping.md` 참고.

이 문서와 `.claude/agents/{agent}.md`가 충돌하면 `.claude/agents/{agent}.md`가 이미 각
Agent의 상세 구현(예: `data.md`의 스키마, `analysis.md`의 8항목 정의)까지 확정해 둔 상태이므로,
이 plan.md는 그걸 다시 재정의하지 않고 **구조 요약과, 여러 Agent에 걸친 조율이 필요한 부분**만
다룬다. 상세 필드/알고리즘은 각 Agent 파일이 우선한다.

---

## 0. 기존 구현 분류 (KEEP / MODIFY / ADD / REMOVE)

`generated/`는 착수 시점에 존재하지 않았다(그린필드 확인 완료 — `ls generated` 실패).
따라서 **애플리케이션 코드는 전부 ADD**다. 코드가 아닌 기존 산출물은 다음과 같이 분류한다.

| 대상 | 분류 | 근거 |
|---|---|---|
| `CLAUDE.md`, `AGENTS.md` | KEEP | 이미 전체 구조·경계·Gate를 확정한 최상위 계약. Planner가 재정의하지 않음 |
| `.claude/agents/*.md` (12개) | KEEP | 각 Agent의 산출물·금지사항까지 이미 상세 확정됨(특히 `data.md`의 schema.sql, `analysis.md`의 8항목·Confidence, `rpi_scanner.md`의 스캔 파이프라인·인증 정책, `guide.md`의 Generic Guide 규칙, `chatbot.md`의 Context 격리, `backend_api.md`의 display_score 변환식, `frontend.md`의 uiux 우선순위) |
| `uiux/app/page.tsx` 및 `uiux/app/*.css` | KEEP | 단일 파일 React 목업이지만 로그인, Dashboard, Scan, Devices, DeviceDetail, Vulnerabilities(Risk List/Detail), Guides, DeviceGuide, ActionPlan, Settings, Chat까지 CLAUDE.md 전체 흐름과 정확히 대응하는 화면이 이미 존재함. frontend는 이 구조를 재설계하지 않고 이식한다 |
| `SafeHome_기능명세표_원본.md` | 없음(REMOVE 대상 아님, 애초에 부재) | `spec_mapping.md`에 gap으로 기록. 다른 Agent 파일들이 `GUIDE-03`/`SCAN-02`/`DEV-02`/`DEV-03`/`GUIDE-08`/`CHAT-10` 같은 ID를 인용하는 것으로 보아 과거 존재했을 가능성이 있으나 현재 접근 불가 |
| 최상위 `agents/` 빈 디렉터리 | 무관 | `.claude/agents/`와 별개의 빈 폴더. 리포지토리 레이아웃(0번 섹션)에 없는 디렉터리이므로 이후 정리 필요 여부만 Orchestrator에 보고, Planner가 임의 삭제하지 않음 |

기존 구현과 요구사항 사이의 충돌은 발견되지 않았다. 다만 uiux 목업과 도메인 모델 사이에
몇 가지 **아직 화면화되지 않은 요구사항**이 있어 8번 섹션에 기록한다(예: 능동 Probe 동의 토글).

---

## 1. 시스템 구조

```text
Frontend → Backend API → RPi Scanner (별도 호스트)
                         ↓
                      Analysis
                         ↓
                        Data

Analysis → Guide
Analysis → Chatbot
```

### Agent 경계 (요약 — 상세는 각 `.claude/agents/*.md`)

| Agent | 관측/판단/표현 | 소유 디렉터리 |
|---|---|---|
| rpi_scanner | 관측만. CVE·위험도·가이드·LLM 없음 | `generated/scanner/` |
| analysis | 판단. CPE/CVE 매칭, 8항목 채점, SecurityIssue, risk_score/level/confidence | `generated/analyzer/` |
| guide | 해결책 제시(규칙 기반, LLM 미사용) | `generated/guide/` |
| chatbot | 설명(LLM, SSE). 재계산/재판정/스캔실행/Action완료 없음 | `generated/chatbot/` |
| data | 상태 저장(Domain/DB/암호화 백업) | `generated/shared/` |
| backend_api | 권한/연결/상태 전이(REST, DTO) | `generated/api/` |
| frontend | 표현(uiux 이식) | `generated/frontend/` |

---

## 2. 디렉터리 구조

```text
generated/
├── plan.md, acceptance_criteria.md, spec_mapping.md   (planner)
├── review_report.md                                    (reviewer)
├── test_results.txt                                    (tester)
├── shared/       # data       — models.py, db.py, schema.sql, backup.py
├── api/          # backend_api — main.py, schemas.py, dependencies.py, errors.py, openapi.json, routers/
├── scanner/      # rpi_scanner — agent_server.py, scanner.py, requirements.txt (RPi에 배포)
├── analyzer/     # analysis   — vuln_analyzer.py, vendor_lookup.py, cve_matcher.py, risk_scoring.py, scoring_rules.py
├── guide/        # guide      — action_plan.py, action_rules.py, device_type_guide.py
├── chatbot/      # chatbot    — chatbot.py, prompts.py, sse_utils.py
├── frontend/     # frontend   — uiux 이식 결과(실행 대상)
└── tests/        # tester
```

`uiux/`는 `generated/` 바깥에 있고 실행 대상이 아니다(`frontend`의 시각적 기준일 뿐).
`.gitignore`에 `uiux/` 자체가 등록되어 있어(별도 nested git repo) `github_backup`이 이를
push하지 않는 것이 이미 구조적으로 보장된다.

---

## 3. Domain / Database

핵심 구분(반드시 유지):

```text
RiskItemResult ≠ SecurityIssue   (8항목 채점값 vs 사용자가 풀어야 할 개별 문제)
StepProgress   ≠ IssueResolution (자가보고 vs 재검사로 검증된 해결)
```

전체 스키마와 dataclass 정의는 `data.md`가 이미 확정했다(`models.py`/`schema.sql` 골격 포함).
Planner는 이를 재정의하지 않고, 테이블 단위 목적/관계/제약만 요약한다.

| 테이블 | 목적 | 주요 관계 | 주요 제약 |
|---|---|---|---|
| `users` | 계정 | `homes.owner_user_id` 등 다수 FK 대상 | `email` UNIQUE, `deleted_at`로 soft delete |
| `password_reset_tokens` | 비밀번호 재설정 토큰 | → `users` | 토큰은 추측 불가능한 난수, `used` 플래그 |
| `notification_settings` | 사용자별 알림 on/off | 1:1 `users` | PK = `user_id` |
| `homes` | 검사 대상 네트워크 단위 | → `users`(owner) | `active_probing_consent`로 능동 Probe 동의 스냅샷 원본 보관 |
| `devices` | 발견/등록된 기기 | → `homes` | `vendor`/`model`/`firmware_version`은 analysis 확정값만; `mac` nullable |
| `scan_jobs` | 스캔 1회 실행 단위 | → `homes`, `users`(requested_by) | `status`(lifecycle) ≠ `stage`(진행표시, 5-2 참고); `consent_snapshot`으로 요청 시점 동의 고정 |
| `scan_results` | 기기별 원시 관측값(JSON) | → `scan_jobs`, `devices` | `raw_deviceinfo`는 `DeviceInfo` JSON 직렬화 |
| `cve_cache` | NVD 조회 캐시 | CPE 키워드 기준 | `expires_at`로 TTL 관리 |
| `mac_oui_cache` | MAC OUI→벤더 캐시 | MAC 접두 6자리 PK | 조회 실패 시 NULL 허용 |
| `risk_items` | 8항목 채점 결과(RiskItemResult) | → `scan_results` | `item_number` 1~8, `scoring_rule_version` 보존 |
| `risk_assessments` | risk_score/level 확정값 | → `devices`, `scan_results` | `risk_calculation_version` 보존 |
| `security_issues` | 개별 발견 문제(SecurityIssue) | → `devices`, `scan_results` | 사람이 읽는 PK(예: `CONFIG-0021`), `status` open/resolved |
| `action_steps` | Guide가 만든 조치 단계 | → `security_issues` | `priority` required/recommended |
| `step_progress` | 사용자 자가보고 | → `action_steps`, `users` | `(step_id, user_id)` UNIQUE — upsert 대상, 게이트 없음 |
| `issue_resolutions` | 재검사로 검증된 해결 | → `security_issues`, `scan_results`(검증 스캔) | `resolved`는 analysis만 기록, StepProgress로 대체 불가 |
| `notifications` | 사용자 알림 | → `users`, `homes` | `type` enum, `is_read` |
| `rpi_agent_status` | RPi 연결 상태 캐시 | 1:1 `homes` | backend_api가 `/health` 폴링으로 갱신 |
| `audit_log` | 민감 변경 감사 기록 | → `users`(nullable) | 계정탈퇴/토큰회전/스코어 규칙 변경 등 |

실제 Domain Model(`models.py`)과 DB 구현(`schema.sql`, `db.py`, `backup.py`)은 `data` Agent
소유이며, 위 표와 어긋나면 `data.md`가 우선한다(더 상세하므로).

---

## 4. API 계약 (기능적 계약만 — DTO 세부 필드는 backend_api가 확정)

| Method | Path | Purpose | 주요 Request | 주요 Response | Auth / Ownership |
|---|---|---|---|---|---|
| POST | `/api/auth/signup` | 회원가입 | email, password, name | user 요약 | 없음(공개) |
| POST | `/api/auth/login` | 로그인, `remember_me` 분기 | email, password, remember_me | access token | 없음(공개) |
| POST | `/api/auth/logout` | 로그아웃/세션 무효화 | - | 204 | 인증 필요 |
| POST | `/api/auth/password-reset/request` | 재설정 토큰 발급 | email | 202 (존재 여부 노출 안 함) | 없음(공개) |
| POST | `/api/auth/password-reset/confirm` | 재설정 완료 | token, new_password | 204 | 없음(토큰이 곧 인증) |
| GET/PATCH | `/api/users/me` | 내 정보 조회/수정 | (수정 시) name 등 | user 상세 | 인증 필요, 본인만 |
| DELETE | `/api/users/me` | 회원 탈퇴(soft delete) | - | 204 | 인증 필요, 본인만 |
| GET/PATCH | `/api/users/me/notification-settings` | 알림 설정 | on/off 필드 | 설정 값 | 인증 필요, 본인만 |
| GET/POST | `/api/homes` | 내 Home 목록/생성 | (생성 시) name | Home 목록/단건 | 인증 필요, 소유자만 |
| PATCH | `/api/homes/{home_id}` | Home 설정 변경(예: `active_probing_consent`) | 변경 필드 | Home 상세 | 인증+ownership |
| GET/POST | `/api/homes/{home_id}/devices` | 기기 목록 조회 / 수동 등록 | (등록 시) ip 등 | Device 목록/단건 | 인증+ownership |
| GET/PATCH | `/api/devices/{device_id}` | 기기 상세 조회 / `display_name` 등 수정 | 수정 필드 | Device 상세 | 인증+ownership(→home) |
| POST | `/api/homes/{home_id}/scans` | 스캔 시작(트리거) | (target_scope는 Backend가 Home/RPi 등록 서브넷 기준 자동 결정 — 8-1 참고) | scan_id, status=QUEUED | 인증+ownership |
| GET | `/api/scans/{scan_id}` | 스캔 상태/단계 조회 | - | status, stage, error | 인증+ownership |
| GET | `/api/homes/{home_id}/scans` | 스캔 이력 | - | scan 목록 | 인증+ownership |
| POST | `/api/rpi/scan-progress` | RPi→Backend 진행 보고(내부) | scan_id, stage | 202 | `RPI_INTERNAL_TOKEN` |
| POST | `/api/rpi/scan` | RPi→Backend 최종 결과(내부) | `RpiDeviceResult[]` | 202 | `RPI_INTERNAL_TOKEN` |
| GET | `/api/homes/{home_id}/agent-status` | RPi Agent 연결 상태 표시 | - | ip, last_heartbeat_at, version | 인증+ownership |
| GET | `/api/homes/{home_id}/security-issues` | Risk List | 필터(심각도 등) | SecurityIssue 목록(표시용 변환 포함) | 인증+ownership |
| GET | `/api/security-issues/{issue_id}` | Risk Detail | - | 근거/기술정보/예상 개선효과 | 인증+ownership(→device→home) |
| GET | `/api/devices/{device_id}/risk-items` | 8항목 채점 상세(선택) | - | RiskItemResult 8개 | 인증+ownership |
| GET | `/api/security-issues/{issue_id}/guide` | Guide/Action Plan 조회 | - | ActionStep 목록 | 인증+ownership |
| POST | `/api/action-steps/{step_id}/progress` | 완료 표시(StepProgress) | completed: bool | StepProgress | 인증+ownership |
| GET | `/api/security-issues/{issue_id}/resolution` | IssueResolution 조회 | - | resolved, verified_scan_result_id | 인증+ownership |
| POST | `/api/chatbot/messages` | 챗봇 질의(SSE 응답) | message, device_id?/issue_id?/step_id? | `text/event-stream` | 인증+ownership(각 id) |
| DELETE | `/api/chatbot/context` | 대화 삭제(CHAT-10) | scope(device_id 등) | 204 | 인증(세션 메모리만 삭제) |
| GET | `/api/notifications` | 알림 목록 | - | notification 목록 | 인증 필요, 본인만 |
| PATCH | `/api/notifications/{id}` | 읽음 처리 | is_read | notification | 인증 필요, 본인만 |

Ownership 검증 체인은 항상 `User → Home → Device → SecurityIssue/ActionStep/ScanResult`
순서로 서버 측에서 확인한다(`backend_api.md` 5번 섹션과 동일).

### Source of Truth

```text
Domain Model  → generated/shared/models.py
HTTP DTO      → generated/api/schemas.py
OpenAPI       → Backend Routes + schemas.py → generated/api/openapi.json
```

이 두 파일을 변경할 때는 CLAUDE.md 5번 섹션의 4단계 절차(영향 Agent 명시 → Orchestrator
승인 → 계약 갱신 → 영향받는 모든 Agent 동시 반영)를 반드시 따른다.

---

## 5. 핵심 시스템 흐름

### 5-1. Scan

```text
Frontend → Backend(스캔 시작) → RPi(POST /scan, 202 즉시 응답)
→ RPi 백그라운드 탐색 → Backend(POST /api/rpi/scan-progress ×3, POST /api/rpi/scan 최종)
→ Backend → analysis 호출 → data 저장(risk_items+risk_assessments+security_issues, 단일 트랜잭션)
→ Backend status=COMPLETED
```

`target_scope`는 사용자가 매 스캔마다 입력하지 않는다(uiux `ScanPage`에 입력 필드가 없음) —
Backend가 Home에 등록된 RPi의 IoT 서브넷(예: `rpi_agent_status`/Home 설정에 저장된 값)을
기준으로 자동 결정하고, `rpi_scanner.md` 3번 섹션의 3중 검증(CIDR 형식 → 실제 연결된
서브넷 포함 여부 → 과도한 prefix 거부)은 RPi 쪽에서 최종 방어선으로 유지한다.

#### status vs stage

| 필드 | 역할 | 완료 판정 |
|---|---|---|
| `status` | QUEUED → RUNNING → (COMPLETED\|FAILED), CANCELLED는 QUEUED/RUNNING에서만 | 유일한 기준 |
| `stage` | network_check → device_discovery → service_port_scan (rpi_scanner 보고) → security_analysis → risk_calculation (backend_api 보고) | 사용하지 않음 |

`stage`가 `risk_calculation`에 도달해도 `status`는 자동으로 `COMPLETED`가 되지 않는다.
analysis 결과가 data에 성공적으로 저장된 뒤에만 backend_api가 `COMPLETED`로 전이한다.
RPi 요청/결과 처리/analysis 실패 시 `FAILED`로 전이하고 안전한 형태로 원인을 기록한다.
임의 타이머로 stage나 progress를 채우지 않는다(rpi_scanner/backend_api 모두 동일 원칙).

RPi가 최종 결과 전송(`POST /api/rpi/scan`) 자체에 반복 실패하면 `scan_jobs`가 `RUNNING`에
멈춘 채로 남을 수 있다 — 이 타임아웃/재조회 정책은 backend_api가 구현하며(예: 일정 시간
이상 `RUNNING`이면 `FAILED`로 강제 전이), 이 처리 방식과 임계값은 8-2번 UNRESOLVED에 남긴다.

### 5-2. Risk

```text
DeviceInfo → RiskItemResult(8개, 점수 엔진) → SecurityIssue(N개, 사용자용) → risk_score/risk_level/confidence
```

- `risk_score` 원본 범위: `0 ~ 9.60`(analysis 확정). `display_score = risk_score × (100/9.60)`,
  `display_level`(LOW→safe, MEDIUM→warning, HIGH/CRITICAL→danger)은 backend_api가 표시용으로만
  파생하며 원본 값을 변경하지 않는다.
- Confidence: `CONFIRMED` / `LIKELY` / `UNKNOWN`. `UNKNOWN`을 안전으로 처리하지 않고,
  `LIKELY`를 `CONFIRMED`로 임의 승격하지 않는다.
- Risk List(제목/대상기기/유형/등급/해결상태/근거) → Risk Detail(근거/기술정보/예상 개선효과)
  순으로 화면이 구성된다(uiux `Vulnerabilities`/`VulnerabilityDetail`과 대응).

8개 Risk Category(고정, 순서 유지):

| # | 항목 | 근본원인 공유 그룹(중복 안내 방지 대상) |
|---|---|---|
| 1 | 안전한 통신 프로토콜 | HTTPS 미사용 그룹 |
| 2 | 불필요한 서비스 포트 | - |
| 3 | 취약한 인증정보 | - |
| 4 | TLS 버전 | HTTPS 미사용 그룹 |
| 5 | 인증서 유효성/신뢰성 | HTTPS 미사용 그룹 |
| 6 | CVE/CVSS(4.0 기준) | - |
| 7 | 소프트웨어 업데이트 | - |
| 8 | EOL | - |

세부 가중치, cutoff, 채점 알고리즘은 `analysis` Agent(`scoring_rules.py`)가 확정한다 —
단, 현재 어떤 문서에도 구체적 수치가 없어 이는 8-3번 UNRESOLVED로 남긴다.

### 5-3. Guide / Resolution

```text
SecurityIssue → guide(ActionStep[] 생성) → 사용자 완료표시 → StepProgress(data 저장, 게이트 없음)
→ Re-scan → analysis 재판정(동일성 키: device_id+item_number+affected_port+affected_service)
→ 재탐지 안 되면 IssueResolution.resolved=true
```

StepProgress 완료만으로는 IssueResolution이 생성되지 않는다. IssueResolution은 오직
analysis의 재검사 판정으로만 생성/갱신된다(`data`/`backend_api`/`guide` 모두 직접 생성 금지).

정확히 일치하는 Guide Rule이 없으면 임의로 기기별 절차를 지어내지 않고 Generic Guide로
표시한다(원본 명세 `GUIDE-03` 요구사항, `spec_mapping.md` 참고). 1/4/5번 항목이 모두 HTTPS
미사용을 근본 원인으로 공유하면 Action Plan에서 하나로 묶어 안내하되, SecurityIssue 자체는
삭제·병합하지 않는다.

### 5-4. Chatbot

```text
Frontend → Backend(ownership 검증) → chatbot → LLM → SSE → Frontend
```

- Context: General(device_id 없음) vs Device Context(device_id 단위 격리, 내부에
  issue_id/step_id 세부 Context). 다른 Device/Issue/Step 문맥을 혼입하지 않는다.
- "이 단계가 이해되지 않나요?"(`GUIDE-08`)는 `step_id`를 Context로 전달.
- 대화 히스토리는 MVP 범위에서 DB 영구 저장하지 않고 세션 메모리로만 유지(`CHAT-10` 삭제 지원).
- risk_score/risk_level 재계산, SecurityIssue 재판정, CVE 임의 생성, Scanner 실행, Action
  완료 처리는 chatbot이 하지 않는다.

---

## 6. Acceptance Criteria

`generated/acceptance_criteria.md`에 정리한다(별도 파일, 이 문서에서 반복하지 않음).

---

## 7. 원본 명세 대조

`generated/spec_mapping.md` 참고. 원본 문서 부재 사실과 대체 근거를 그 문서 최상단에 명시했다.

---

## 8. 미결 정책 (UNRESOLVED 포함)

### 8-1. (결정) Scan target_scope 자동 결정

uiux `ScanPage`에 스캔 대상 입력 UI가 없다는 사실로부터, `target_scope`는 사용자가 매번
입력하지 않고 Backend가 Home에 연결된 RPi의 등록된 IoT 서브넷을 기준으로 자동 결정하는
것으로 확정한다. RPi 쪽 3중 검증(`rpi_scanner.md` 3번 섹션)은 최종 방어선으로 그대로 유지한다.
이 서브넷 값을 최초에 어디서 등록/수집하는지(Home 생성 시 입력 vs RPi가 `/health`에
보고하는 값을 최초 1회 채택)는 8-2와 함께 UNRESOLVED로 남긴다.

### 8-2. (해결됨 — 2026-09-10) Home 최초 네트워크(RPi) 등록 흐름 — reviewer NEEDS_FIXES 대응

reviewer가 `generated/review_report.md`에서 지적: `rpi_agent_status.ip_address`를 채우는
운영 코드 경로가 어디에도 없다(테스트 픽스처만 직접 seed). RPi(`10.207.19.141:8088/health`)
자체는 정상 응답하지만 Backend가 이를 인지할 방법이 없어, 실제 환경에서 스캔이 항상 409로
막힌다(Final Gate "실제 스캔 정상 동작" 미충족). `homes` 테이블에 애초에 RPi IP를 저장할
컬럼 자체가 없었던 것이 근본 원인.

Orchestrator가 사용자 확인을 거쳐 (a)/(b) 중 **하이브리드**로 확정한다:

- Home에 `rpi_ip_address`(nullable) 컬럼을 추가하고, **사용자가 Settings에서 RPi IP를
  직접 입력/수정**한다(uiux 기존 "RPi 연결 상태" 카드 안에 입력 필드를 추가 — 8-8과 같은
  방식으로 ADD, 화면 재설계 아님). 이것이 8-2의 (a)에 해당.
- Backend가 그 IP를 대상으로 **주기적으로 `/health`를 polling**하는 백그라운드 태스크를
  돌며 `rpi_agent_status`(ip_address/last_heartbeat_at/agent_version)를 갱신한다. RPi
  자신은 등록/heartbeat를 보내는 코드를 새로 만들지 않는다(원래 (b)였던 "RPi 자발적 보고"
  방식은 채택하지 않음 — RPi 쪽 계약 변경/신규 엔드포인트가 필요 없어 범위가 더 작음).

계약 변경 범위(CLAUDE.md 5번 섹션 절차 대상):
1. `generated/shared/schema.sql`: `homes.rpi_ip_address TEXT` 컬럼 추가(data)
2. `generated/api/schemas.py`: `HomeUpdate`/`HomeResponse`에 `rpi_ip_address` 필드 추가(backend_api)
3. `generated/api/main.py`: 앱 시작 시 백그라운드 polling 태스크 기동, 신규 env var
   `RPI_HEALTH_POLL_INTERVAL_SECONDS`(기본 30) 등록(backend_api)
4. `generated/frontend/components/pages/SettingsPage.tsx`: RPi IP 입력/수정 필드 추가(frontend)

영향 Agent: data, backend_api, frontend. rpi_scanner/analysis/guide/chatbot은 영향 없음
(RPi 쪽 코드/계약 변경 없음). 아래 9번 섹션에 `RPI_HEALTH_POLL_INTERVAL_SECONDS` 등록.

타임아웃 임계값(8-2의 나머지 절반)은 9-1에서 이미 `SCAN_RUNNING_TIMEOUT_MINUTES`로 해결됨.

### 8-3. (해결됨 — draft-v1 승인) 8개 Risk Category 가중치·Threshold 수치

analysis 단계에서 `scoring_rules.py`에 초안(`scoring_rule_version="draft-v1"`)을 만들고
실제 라즈베리파이 스캔 데이터로 검증한 뒤 다음 표로 Orchestrator에 보고했고, 이하 내용대로
**승인**한다(가중치 합계 9.60 확인, 근거 타당함).

| # | 항목 | 가중치 | 근거 |
|---|---|---|---|
| 1 | 안전한 통신 프로토콜 | 1.20 | 평문 통신은 자격증명 포함 전체 트래픽 노출 |
| 2 | 불필요한 서비스 포트 | 1.00 | 공격 표면 확대(간접적) |
| 3 | 취약한 인증정보 | 1.60 | 실제 IoT 침해의 가장 흔한 경로 |
| 4 | TLS 버전 | 0.80 | 1/5번과 "HTTPS 미사용" 근본원인 공유(plan.md 5-2) — 중복 반영 방지로 낮춤 |
| 5 | 인증서 유효성/신뢰성 | 0.80 | 위와 동일 |
| 6 | CVE/CVSS | 2.00 | 실증된 취약점, 가장 높은 가중치 |
| 7 | 소프트웨어 업데이트 | 1.20 | 미공개 취약점의 선행 지표 |
| 8 | EOL | 1.00 | 7번과 상관관계, 약간 낮춤 |

`risk_level` cutoff: LOW <2.40, MEDIUM <4.80, HIGH <7.20, CRITICAL ≥7.20 (9.60의
25/50/75%). 추가 안전장치: item6 raw=1이면 CRITICAL로 최저 고정, item3 raw=1 +
CONFIRMED면 HIGH로 최저 고정 — 가중평균만으로는 단일 심각 발견이 희석될 수 있어서다.

이 값들은 "draft-v1"로 향후 재조정 가능하며, 재계산 시 `scoring_rule_version`을 올리고
과거 값은 보존한다(`data.md` 스키마가 이미 이를 지원). 실사용 데이터가 쌓이면 재검토한다.

### 8-4. UNRESOLVED — 능동 인증 Probe(Active Auth Probe) allowlist의 실제 목록

`rpi_scanner.md`는 "제조사 기본 계정 후보 목록에서 정해진 몇 개만, 계정당 시도 횟수 상한"
같은 고정 allowlist를 요구하지만, 그 실제 계정/프로토콜/횟수 목록은 어떤 문서에도 없다.
이는 법적·윤리적으로 민감한 영역(무단 접근으로 오인될 수 있음)이라 Planner가 임의로
목록을 만들지 않는다. 사용자/Orchestrator가 명시적으로 승인한 목록이 확정되기 전까지
rpi_scanner는 `active_probing_consent=true`여도 실제 로그인 시도 없이 passive 수준으로만
동작하는 것을 잠정 기본값으로 권고한다.

### 8-5. (해결됨) Chatbot LLM Provider/Model

Orchestrator가 사용자 확인을 거쳐 확정: Provider = OpenAI, Model = `gpt-4o-mini`,
API Key 환경변수 = `OPENAI_API_KEY`(9번 섹션 레지스트리에 등록). SSE 스트리밍은
OpenAI Chat Completions streaming을 사용하고, chatbot.py가 이를 받아
`.claude/agents/chatbot.md` 9번 섹션의 SSE Event 형식으로 재변환한다.

### 8-6. UNRESOLVED — 비밀번호 재설정 이메일 실제 발송 여부

`password_reset_tokens` 테이블은 존재하지만 SMTP/이메일 발송 서비스 연동 여부가 어떤
문서에도 없다. MVP 범위가 (a) 실제 이메일 발송, (b) 개발 단계에서는 발송 없이 API 응답/로그로만
확인하는 방식 중 무엇인지 결정이 필요하다.

### 8-7. (결정) NSE Script Allowlist 초기값

`rpi_scanner.md`가 예시로 든 `ssl-cert` 등 정보 수집형 스크립트만 초기 allowlist로 확정한다.
취약점 탐지형(`--script vuln` 계열) 스크립트 추가는 이 문서에 명시적으로 등록되기 전까지 금지한다
(현재는 추가 등록 없음).

### 8-8. (결정) 수동 기기 등록과 능동 Probe 동의 UI 반영 필요

uiux `Devices`/`Dashboard`에 "+ 기기 등록" 버튼이 이미 있어 스캔 자동 발견 외에 수동 등록
경로가 필요함을 확정한다(`backend_api`가 `POST /api/homes/{home_id}/devices` 제공).
반면 `homes.active_probing_consent`를 사용자가 켜고 끄는 화면은 uiux Settings에 아직 없다 —
frontend는 uiux를 재설계하지 않는 원칙 안에서, 기존 Settings 카드 스타일을 유지한 채 이
토글을 **추가(ADD)**해야 한다. 완전히 새로운 화면을 만들지 않는다.

### 8-9. 참고 — 최상위 `agents/` 빈 디렉터리

리포지토리 레이아웃(CLAUDE.md 0번 섹션)에 정의되지 않은 빈 디렉터리가 최상위에 존재한다.
`.claude/agents/`와 혼동 소지가 있어 Orchestrator에 정리 필요 여부만 보고한다(Planner가
임의 삭제하지 않음).

---

## 9. 환경변수 레지스트리 (Orchestrator가 각 Phase 진행에 따라 갱신)

planner 산출물에는 없었으나(data Agent가 8-6 관련으로 지적), 여러 Agent가 겹치지 않게
Secret 이름을 쓰도록 Orchestrator가 진행하면서 등록한다. 실제 값은 여기 적지 않는다.

| 변수 | 용도 | 소유/사용 Agent |
|---|---|---|
| `BACKUP_ENCRYPTION_KEY` | 암호화 백업(Fernet) 키 | data |
| `RPI_INTERNAL_TOKEN` | RPi→Backend 내부 API 인증 | backend_api, rpi_scanner |
| `JWT_SECRET` | 세션 토큰 서명 | backend_api |
| `JWT_EXPIRE_MINUTES` / `JWT_REMEMBER_EXPIRE_MINUTES` | 토큰 만료(일반/remember_me) | backend_api |
| `FASTAPI_BASE_URL` | RPi가 결과를 보낼 Backend 주소(하드코딩 금지) | rpi_scanner |
| `RPI_AGENT_SCHEME` | Backend→RPi 호출 시 URL 스킴(기본 `http`, 내부망 전용) | backend_api |
| `RPI_AGENT_PORT` | Backend→RPi 호출 포트(`rpi_agent_status.ip_address`와 조합해 RPi Base URL 구성, 기본 `8088`) | backend_api |
| `RPI_HTTP_TIMEOUT_SECONDS` | Backend→RPi 트리거 호출 타임아웃(초, 기본 `5`) — 스캔 자체가 아니라 트리거 요청/ack만의 타임아웃 | backend_api |
| `SCAN_RUNNING_TIMEOUT_MINUTES` | `RUNNING` 상태가 이 시간(분, 기본 `15`)을 넘기면 조회 시점에 지연 평가로 `FAILED` 전이(Orchestrator 결정, plan.md 8-2) | backend_api |
| `CORS_ALLOWED_ORIGINS` | Frontend Origin 허용 목록(쉼표 구분, 기본 `*`) | backend_api |
| `OPENAI_API_KEY` | Chatbot LLM(OpenAI `gpt-4o-mini`) 호출 인증 | chatbot |
| `RPI_HEALTH_POLL_INTERVAL_SECONDS` | Backend가 등록된 RPi IP로 `/health`를 polling하는 주기(초, 기본 `30`) — 8-2 해결안 | backend_api |

이후 Phase에서 추가되는 변수도 이 표에 계속 등록한다.

### 9-1. (backend_api 추가) 8-2 UNRESOLVED 중 "RUNNING 타임아웃" 부분 처리 방침

Orchestrator 결정: `SCAN_RUNNING_TIMEOUT_MINUTES`(기본 15분)를 넘겨 `RUNNING`에
머무른 `scan_jobs`는 별도 백그라운드 스케줄러 없이, `GET /api/scans/{scan_id}`
및 `GET /api/homes/{home_id}/scans` 조회 시점에 지연 평가(lazy check)로
`FAILED` 전이한다(`generated/api/routers/scan.py::_apply_running_timeout_if_needed`).
프론트가 스캔 상태를 폴링하는 경로가 곧 이 관찰 경로이므로 "무기한 RUNNING
방치 방지"라는 8-2의 목적을 별도 프로세스 없이 달성한다. 8-2의 나머지
절반(Home 최초 네트워크 등록 흐름 (a)/(b))은 여전히 UNRESOLVED로 남아있으며,
이번 구현은 Orchestrator 결정에 따라 `rpi_agent_status.ip_address`를 최초
연결 시 채택하는 (b) 방식을 전제로 `target_scope`를 자동 유도했다(8-1 결정과
동일선상, backend_api.md 11번 섹션 구현).
