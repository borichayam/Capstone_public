# SafeHome — spec_mapping.md (Planner 산출물)

## 원본 명세 부재 (Gap 선언)

`SafeHome_기능명세표_원본.md`는 저장소 전체(`C:\Users\DS\Hommungchi` 하위, `uiux/` 포함)를
검색해도 존재하지 않는다(`find . -iname "*기능명세*"` 결과 없음). 따라서 이 문서는
planner_spec 7번 섹션이 요구하는 "원본 Spec ID ↔ plan.md 반영" 표를 원본 그대로는 만들 수
없다. 대신 다음을 근거 문서로 사용해 기능을 재구성했다.

1. `CLAUDE.md` — Orchestrator 전체 계약(흐름, Agent 경계, Gate)
2. `AGENTS.md` — 공통 원칙
3. `.claude/agents/*.md` 12개 — 각 Agent 상세 산출물/금지사항(가장 구체적인 근거)
4. `uiux/app/page.tsx`, `uiux/app/globals.css`, `uiux/app/refinements.css` — 실제 화면
   구성(로그인, Dashboard, Scan, Devices, DeviceDetail, Vulnerabilities, VulnerabilityDetail,
   Guides, DeviceGuide, ActionPlan, Settings, Chat, Notifications)

### 원본 문서가 있었음을 시사하는 단서

`.claude/agents/*.md`가 다음 원본 Spec ID들을 직접 인용하고 있어, 과거 어느 시점에는
`SafeHome_기능명세표_원본.md`(또는 동등 문서)가 실제로 존재했을 가능성이 높다. 다만 그
문서 자체가 없어 인용된 조각 이상의 전체 요구사항(번호 체계, 다른 미인용 항목 존재 여부)은
확인할 수 없다.

| 인용 Spec ID | 인용한 곳 | 인용된 요구사항 내용(문서에 남은 조각) | 상태 |
|---|---|---|---|
| `GUIDE-03` | `CLAUDE.md` 4번, `.claude/agents/guide.md` 6번 | 정확히 일치하는 가이드가 없으면 Generic Guide로 표시 | REFERENCED-ONLY — 조각만 확인, 원본 전체 미확인 |
| `SCAN-02` | `.claude/agents/data.md` 5-2번 | 임의 타이머 금지, 실제 이벤트만으로 stage 갱신 | REFERENCED-ONLY |
| `DEV-02` / `DEV-03` | `.claude/agents/data.md` 6번 | `get_devices()`가 검색어/상태 필터를 선택적으로 지원해야 함 | REFERENCED-ONLY |
| `GUIDE-08` | `.claude/agents/chatbot.md` 4번 | "이 단계가 이해되지 않나요?" → `step_id`를 Context로 전달 | REFERENCED-ONLY |
| `CHAT-10` | `.claude/agents/chatbot.md` 7번 | 대화 삭제 기능 지원(세션 메모리만 삭제, DB 없음) | REFERENCED-ONLY |

이 5개는 이미 해당 Agent 파일과 `plan.md`(5-3, 5-4번)에 요구사항이 반영되어 있으므로
추가 조치는 필요 없다. 원본 문서가 나중에 발견되면 이 표와 아래 재구성 표를 함께 재검증한다.

---

## 재구성 기능 매핑 (Planner가 임의 부여한 ID — 원본 명세 ID 아님)

아래 ID는 원본 명세 번호 체계를 복원한 것이 아니라, Tester가 추적하기 쉽도록 Planner가
영역별로 새로 붙인 식별자다(`SH-<영역>-NN` 형식). 원본이 발견되면 재매핑이 필요할 수 있다.

| Spec ID(재구성) | 기능 | plan.md 반영 위치 | 상태 | 비고 |
|---|---|---|---|---|
| SH-AUTH-01 | 회원가입/로그인, remember_me 분기 | plan.md 4번(API), 5번 없음(인증은 backend_api.md 5번) | ADD | |
| SH-AUTH-02 | 비밀번호 재설정(토큰) | plan.md 4번 | ADD | 실제 이메일 발송 여부 UNRESOLVED(plan.md 8-6) |
| SH-AUTH-03 | 회원 탈퇴(soft delete) | plan.md 3번(users.deleted_at) | ADD | |
| SH-HOME-01 | Home 등록/소유권 | plan.md 3번, 4번 | ADD | 최초 서브넷 등록 흐름 UNRESOLVED(plan.md 8-2) |
| SH-HOME-02 | 능동 Probe 동의(`active_probing_consent`) | plan.md 3번, 5-1번, 8-8번 | ADD | uiux에 동의 토글 UI 없음 → frontend가 기존 Settings 스타일 안에서 추가 필요 |
| SH-DEV-01 | 스캔 기반 기기 자동 등록/갱신 | plan.md 5-1번 | ADD | |
| SH-DEV-02 | 수동 기기 등록("+ 기기 등록") | plan.md 4번, 8-8번 | ADD | uiux 버튼은 있으나 원본 명세 근거 문서 부재 — uiux 존재 자체를 근거로 반영 |
| SH-DEV-03 | 기기 검색/상태 필터 | plan.md 3번 | ADD | `DEV-02/03` 인용과 일치(위 표) |
| SH-SCAN-01 | 스캔 시작/트리거 | plan.md 4번, 5-1번 | ADD | |
| SH-SCAN-02 | status/stage 분리, 5단계 진행 표시 | plan.md 5-1번 | ADD | `SCAN-02` 인용과 일치 |
| SH-SCAN-03 | 스캔 이력 조회 | plan.md 4번 | ADD | uiux `ScanPage`의 "스캔 이력" 카드 근거 |
| SH-RISK-01 | 8개 Risk Category 채점(RiskItemResult) | plan.md 5-2번 | ADD | 가중치/threshold 수치 UNRESOLVED(plan.md 8-3) |
| SH-RISK-02 | SecurityIssue 생성/Risk List/Detail | plan.md 3번, 4번, 5-2번 | ADD | |
| SH-RISK-03 | risk_score/level → display_score/level 변환 | plan.md 5-2번 | ADD | 원본 값 유지 확인 필요(Acceptance 5번) |
| SH-RISK-04 | Confidence(CONFIRMED/LIKELY/UNKNOWN) 유지 | plan.md 5-2번 | ADD | |
| SH-GUIDE-01 | SecurityIssue→ActionStep(Action Plan) | plan.md 5-3번 | ADD | |
| SH-GUIDE-02 | Generic Guide(정확 일치 규칙 없을 때) | plan.md 5-3번 | ADD | 원본 `GUIDE-03` 그대로 반영 |
| SH-GUIDE-03 | 근본원인 공유 Issue 중복 안내 방지(1/4/5번) | plan.md 5-2번, 5-3번 | ADD | |
| SH-GUIDE-04 | 위험 작업 경고(Factory Reset 등) | plan.md 5-3번 | ADD | |
| SH-STEP-01 | StepProgress 자가보고(게이트 없음) | plan.md 3번, 5-3번 | ADD | |
| SH-RESOLVE-01 | Re-scan 동일성 판정 → IssueResolution | plan.md 5-3번 | ADD | 동일성 키 = device_id+item_number+affected_port+affected_service |
| SH-CHAT-01 | Device/Issue/Step Context 격리 | plan.md 5-4번 | ADD | |
| SH-CHAT-02 | "이 단계가 이해되지 않나요?"(step_id 문맥) | plan.md 5-4번 | ADD | 원본 `GUIDE-08` 그대로 반영 |
| SH-CHAT-03 | 대화 삭제(세션 메모리만) | plan.md 5-4번 | ADD | 원본 `CHAT-10` 그대로 반영 |
| SH-CHAT-04 | SSE 스트리밍(완성 이벤트 단위, [DONE] 종료) | plan.md 5-4번 | ADD | |
| SH-CHAT-05 | Chatbot LLM Provider/Model | plan.md 8-5번 | UNRESOLVED | 그린필드라 기존 선택지 없음 |
| SH-NOTI-01 | 알림(고위험 발견/신규기기/스캔완료/Agent상태) | plan.md 3번(notifications), 4번 | ADD | uiux `Notifications`/`SettingsPage` 근거 |
| SH-AGENT-01 | RPi Agent Status(연결/heartbeat/버전) 표시 | plan.md 3번, 4번 | ADD | |
| SH-SEC-01 | 능동 Probe allowlist(credential/protocol) | plan.md 8-4번 | UNRESOLVED | 법적/윤리적 민감 — Planner가 임의 결정하지 않음 |
| SH-SEC-02 | NSE Script allowlist 범위 | plan.md 8-7번 | ADD(잠정) | 정보수집형만 허용, 확장 시 별도 승인 |
| SH-BACKUP-01 | 운영 DB 암호화 백업/복구 | plan.md 3번 | ADD | `data.md` 7번 기준 |
| SH-AUDIT-01 | 감사 로그(계정탈퇴/토큰회전/스코어규칙변경) | plan.md 3번(audit_log) | ADD | |

## 미반영/의도적 제외 여부

위 표에서 UNRESOLVED로 표시된 4개 항목(SH-RISK-01 세부수치, SH-CHAT-05, SH-SEC-01,
Home 최초 서브넷 등록 흐름)은 **단순 누락이 아니라, 근거 문서 부재 또는 정책적 민감성
때문에 Planner가 의도적으로 확정을 보류한 것**이다(`plan.md` 8번 섹션과 동일). 그 외
모든 항목은 `CLAUDE.md`/`AGENTS.md`/`.claude/agents/*.md`/`uiux`에 근거가 있어 ADD로
확정 반영했다. REMOVE로 분류된 항목은 없다(그린필드이므로 제거할 기존 기능이 없음).
