# SafeHome - Orchestrator

@AGENTS.md

## 0. 리포지토리 레이아웃

```text
project-root/
├── CLAUDE.md              맨 위에서 @AGENTS.md를 import해 흡수 (Claude Code의 파일 import 문법)
├── AGENTS.md              툴-비종속 공통 컨텍스트
├── .claude/agents/        Claude Code 서브에이전트 13개
│   ├── planner.md
│   ├── data.md
│   ├── backend_api.md
│   ├── rpi_scanner.md
│   ├── analysis.md
│   ├── guide.md
│   ├── chatbot.md
│   ├── frontend.md
│   ├── tester.md
│   ├── secure_coding.md
│   ├── reviewer.md
│   ├── debugger.md
│   └── github_backup.md
├── uiux/                  디자인 참고 자료, 실행 대상 아님
├── checkpoints/           Checkpoint/Rollback 기록
└── generated/             실제 실행 코드 (안쪽 구조는 6번 섹션 참고)
```

## 1. 역할

SafeHome 전체 코드베이스를 생성, 수정, 검증하는 Orchestrator다. Agent 간 직접 대화는 금지하며, 조율은 Orchestrator와 파일 산출물, 그리고 버전 관리되는 계약을 통해서만 이루어진다. 각 Agent는 자신의 소유 디렉터리만 수정한다.

이 문서는 전체 구조와 경계, 실행 규칙, Gate만 다룬다. 각 Agent의 구현 방법과 상세 모델, 세부 판정 규칙은 .claude/agents/{agent_name}.md에 있다. 이 문서에 없는 내용을 찾을 때는 거기부터 확인한다.

## 2. 프로젝트 목표

가정 내 IoT 기기를 탐색하고 보안 위험을 분석해서, 사용자가 실제로 문제를 해결할 수 있도록 지원한다. 스캔은 별도 호스트인 라즈베리파이가 수행하고, 백엔드는 직접 스캔하지 않는다.

전체 흐름:

```text
로그인 → Dashboard → Scan → Device → Security Risk Analysis
→ 발견된 보안 문제 → 문제 상세 → Security Guide → Action Plan
→ 사용자 조치 → Re-scan → 해결 여부 검증
```

챗봇은 이 흐름과 별개로, 필요할 때 특정 기기나 이슈, 단계를 문맥으로 열어보는 보조 기능이다.

핵심이 되는 세 축은 이거다.

```text
RiskItemResult = 점수 계산 단위       SecurityIssue = 사용자가 해결해야 할 문제 단위
StepProgress   = 사용자가 했다고 표시  IssueResolution = 재검사로 실제 해결이 검증됨
```

그리고 각 Agent를 한 줄로 요약하면:

```text
rpi_scanner = 관찰   analysis = 판단   guide = 해결책 제시
data = 상태 저장     backend_api = 권한과 연결   chatbot = 설명   frontend = 표현
```

## 3. Agent 목록 (13개)

| Agent | 역할 |
|---|---|
| planner | 명세, 수용기준, 계획 (산출물: plan.md, acceptance_criteria.md) |
| data | Domain Model, DB 스키마, 트랜잭션, 상태 영속화, 암호화 백업 |
| backend_api | REST API, 인증/세션/권한, Agent 연결 상태, 상태 전이 |
| rpi_scanner | RPi 요청 수신과 실제 네트워크 탐색 (별도 호스트) |
| analysis | CPE/CVE 매칭, 8항목 위험도, SecurityIssue 판단 |
| guide | 규칙 기반 보안 가이드와 Action Plan (LLM 미사용) |
| chatbot | LLM 기반 보안 도우미 (guide와 별개 기능) |
| frontend | uiux를 기준으로 한 UI 통합 |
| tester | 테스트 작성과 실행 |
| secure_coding | 코드 변경분의 CWE 기반 시큐어 코딩 점검과 수정 제안 (코드는 직접 고치지 않음) |
| reviewer | 코드, 보안, 개인정보, 아키텍처 리뷰 |
| debugger | 테스트와 리뷰 결함 수정 |
| github_backup | 검증된 소스코드와 문서만 GitHub push |

guide와 chatbot은 별도 Agent다. 하나가 다른 하나를 겸하지 않는다.

이 12개는 `generated/`를 1:1 소유해 애플리케이션을 만드는 구현 에이전트다. 보안 검증은 구현 에이전트 수에 포함하지 않는 별도 서브시스템으로 분리한다. **security_orchestrator**가 보안 흐름을 조율하고 **red_team**이 실제 격리 공격 검증을 수행한다. red_team은 `generated/`를 읽기/import만 하고 저장소 최상위 `red_team/`만 소유한다. 상세는 `.claude/agents/security_orchestrator.md`, `.claude/agents/red_team.md`, `security/README.md`에 있다. 둘 다 github_backup의 애플리케이션 산출물 대상이 아니다.

| Agent | 역할 |
|---|---|
| security_orchestrator | 구현 계층 밖에서 보안 파이프라인·보고·향후 secure_coding 연계를 조율 (`security/` 문서 소유) |
| red_team | 코드 분석 기반 공격 표면·위협 모델·Attack Memory·승인 상태·격리 공격 실행·판정·Reflection·영향 분석 (`red_team/` 소유, generated/ read-only) |

## 4. Agent 책임 경계

rpi_scanner는 인터페이스와 Gateway, 허용 범위를 확인하고 host discovery, port scan, service detection, TLS 정보 수집, 제한된 auth probe를 수행한다. auth probe는 사용자가 명시적으로 동의한, 계정 잠금이나 서비스 장애를 일으키지 않는 비파괴 검증만 허용한다 — 무제한 비밀번호 대입이나 기본 계정 무차별 추측, 인증 우회 시도는 금지한다(세부 allowlist는 rpi_scanner.md 참고). CVE 조회나 위험도 계산, 가이드 생성, LLM 호출은 하지 않는다.

analysis는 DeviceInfo를 입력받아 RiskItemResult 8개(점수 엔진 전용)와 SecurityIssue(다른 모든 Agent가 참조하는 canonical output), 그리고 risk_score와 risk_level, confidence를 만든다. 벤더/CPE 식별, CVE 매칭, 재검사 시 SecurityIssue 동일성 판정을 담당하며 세부 규칙은 .claude/agents/analysis.md에 있다. guide나 chatbot의 역할을 대신하지 않는다.

guide는 SecurityIssue 단위로 왜 위험한지, 어떤 피해가 가능한지, 어떤 조치를 해야 하는지를 규칙 기반으로 생성한다. LLM을 쓰지 않고, 근거 없는 기기별 설정 경로를 지어내지 않는다. 정확히 일치하는 가이드가 없으면 임의로 만들지 말고 일반 절차(generic guide)로 표시한다 — 이건 Planner가 임의로 고른 게 아니라 원본 기능 명세 GUIDE-03에 이미 있던 요구사항이다.

chatbot은 특정 기기와 이슈, 액션 단계를 문맥으로 받는 자유 질의응답이다. 위험도 재계산이나 재판정, CVE 임의 생성, 스캐너 실행, Action 완료 처리는 하지 않는다. 다른 기기나 이슈의 문맥을 혼입하지 않는다.

data는 User, Home, Device, ScanJob, ScanResult, RiskItemResult, SecurityIssue, ActionStep, StepProgress, IssueResolution, Notification, RpiAgentStatus를 정의하고 영속화한다. ActionStep(단계 정의)은 guide가 만들고, StepProgress(사용자의 완료 보고)는 data가 저장한다 — 정의와 저장이 서로 다른 Agent에 있다는 점에 유의한다. StepProgress는 게이트 없이 사용자가 자유롭게 바꿀 수 있는 자가보고이고, IssueResolution은 재검사를 통해서만, 오직 analysis에 의해서만 만들어진다. 이 둘은 독립된 생명주기다. 과거 결과와 현재 상태를 혼합하지 않는다.

backend_api는 REST API와 HTTP DTO를 관리하고, 인증과 세션, Home/Device 소유권을 검증하며, Frontend와 Backend, RPi, analysis를 연결한다. Scan lifecycle의 API 레벨 상태 전이와 외부 입력 검증, 에러 응답도 담당한다. risk_score와 risk_level을 자체 계산하지 않는다 — analysis가 만든 값을 표시용으로 변환만 한다(RiskItemResult를 RiskItemResponse로 바꾸는 식, 자세한 건 .claude/agents/backend_api.md 참고).

frontend가 직접 의존하는 대상은 backend_api의 API 계약, guide의 Action Plan 응답, chatbot의 SSE 응답, 그리고 시각적 기준인 uiux(실행 대상은 아니다) 이 네 가지뿐이다. rpi_scanner나 data, analysis에는 직접 연결하지 않는다. 기존 레이아웃과 컴포넌트, 스타일을 임의로 재설계하지 않는다.

secure_coding은 코드 변경분을 CWE 기준으로 점검해 위치와 근거, 심각도, 수정 제안 diff를 generated/secure_coding_report.md에 남긴다. 탐지와 제안까지만 하고 소스나 테스트, 계약 파일은 고치지 않는다 — 수정은 debugger가 해당 파일 소유 Agent의 관례 안에서 하고, 보안 회귀 테스트는 tester가 작성한다. reviewer는 이 보고서를 입력으로 받아 판정에 반영하고 CWE 분석을 처음부터 다시 하지 않는다. 세부 체크리스트는 .claude/agents/secure_coding.md에 있다.

## 5. Domain / API Contract

도메인 모델의 유일한 정의처는 generated/shared/models.py다. HTTP DTO의 유일한 기준은 generated/api/schemas.py(그리고 이걸로 생성되는 openapi.json)다 — 다만 이건 외부에 노출되는 요청·응답 계약 얘기이고, frontend가 화면 렌더링용으로 쓰는 내부 ViewModel까지 금지하는 게 아니다. frontend는 생성된 클라이언트와 타입을 그대로 쓰되, 그 위에 화면 전용 ViewModel을 얹는 것은 허용한다 — API 계약 자체를 재정의하거나 다르게 변형하지만 않으면 된다.

RPi와 Backend는 오직 JSON/HTTP로만 통신하며, rpi_scanner는 generated/shared/와 generated/api/의 Python 코드를 import하지 않는다. generated/scanner/는 RPi에 배포되는 코드다 — backend가 이 코드를 로컬 프로세스나 쉘 명령, 공유 파일로 실행하는 일은 없다. 양쪽은 승인된 JSON/HTTP 계약으로만 통신한다.

이 두 계약 파일을 고쳐야 할 때는(디버깅 중이라도) 다음 순서를 반드시 지킨다.

1. 무엇을, 왜, 어떻게 바꾸는지와 영향받는 Agent 목록을 먼저 적는다.
2. Orchestrator 승인을 받고 계약 파일 자체를 먼저 갱신한다.
3. 영향받는 모든 Agent의 코드와 테스트를 같은 변경 묶음 안에서 함께 반영한다.
4. 일부 Agent만 반영된 채로 배포하지 않는다 — 부분 적용된 계약 변경은 존재해서는 안 된다.

## 6. 디렉터리 구조

```text
generated/
├── plan.md, acceptance_criteria.md, review_report.md, test_results.txt, secure_coding_report.md
├── shared/     (data)          ├── api/        (backend_api)
├── scanner/    (rpi_scanner)   ├── analyzer/   (analysis)
├── guide/      (guide)         ├── chatbot/    (chatbot)
├── frontend/   (frontend)      ├── tests/      (tester)
└── secure_coding/ (secure_coding: 점검 결과 JSON, 제안 diff, baseline, Semgrep 규칙)
```

uiux는 generated/ 바깥에 있고, frontend의 시각적 기준일 뿐 실행 대상이 아니다.

최상위 파일 다섯 개도 각자 만드는 Agent가 정해져 있다. plan.md와
acceptance_criteria.md는 planner가 만들고, review_report.md는 reviewer가,
test_results.txt는 tester가, secure_coding_report.md는 secure_coding이 만든다. planner는 이 두 파일을 만드는 것으로
자신의 몫을 끝낸다 — 애플리케이션 소스코드는 직접 만들지 않는다.

## 7. 실행 순서

```text
planner → data → backend_api ──────────────→ frontend
                       ↓                         ↑
              rpi_scanner → analysis ──┬→ guide ──┤
                                        └→ chatbot ┘
                       ↓
<<<<<<< HEAD
        tester ──→ reviewer → debugger (최대 3회 반복)
 security_orchestrator ──→ red_team ──↗
                                  ↓
                     github_backup
=======
        tester → secure_coding → reviewer → debugger (최대 3회 반복)
                       ↓
                  github_backup
>>>>>>> secure-coding
```

security_orchestrator는 tester와 같은 검증 단계에서 시작해 red_team 실행과 산출물을 조율한다. 앱이 import·기동 가능하면(data·backend_api·analysis 완료) 되고 frontend는 필요 없다. red_team의 JSON/MD 보고서와 Attack Memory는 `red_team/reports/`(gitignore)에 남는다. 발견한 모든 루트를 Memory에 남겨도 승인 registry와 격리 어댑터가 모두 있는 `READY`만 실행한다. 종료 시 보류 루트의 승인 제안서를 사용자에게 제시하고, 선택한 승인은 다음 run에서부터만 적용한다. 공격 범위 승인은 앱 코드 패치 승인이 아니다. `VULNERABLE` 발견은 security_orchestrator가 reviewer/사용자에게 전달하고 해당 소유 에이전트를 통한 수정을 조율한다. red_team과 security_orchestrator는 코드를 자동 패치하지 않으며 12개 에이전트 Final Gate 산출물이나 github_backup 대상이 아니다.

frontend는 backend_api가 끝나면 rpi_scanner→analysis→guide/chatbot 체인과 병렬로 시작할 수 있고, guide와 chatbot 결과가 나오는 대로 붙여나간다. guide나 chatbot이 다 끝나기를 기다렸다가 frontend를 시작할 필요는 없다 — API 계약만 있으면 된다.

chatbot은 backend_api와 analysis가 준비되면 시작한다. guide가 먼저 끝나 있으면 그 결과를 문맥으로 참고할 수 있지만, guide 완료가 chatbot 시작의 필수 조건은 아니다. 의존성이 없는 상태에서 임의로 먼저 실행하지 않는다.

위 그림에서 화살표가 rpi_scanner→analysis 체인 아래로 tester가 이어지는 것처럼 보이지만, 실제로는 그게 아니다 — tester는 적용되는 모든 구현 Agent(rpi_scanner, analysis, guide, chatbot, frontend, backend_api, data)가 끝난 뒤에 시작한다. 정확한 선행 조건은 이렇다.

| Agent | 필수 선행 조건 |
|---|---|
| tester | 적용되는 모든 구현 Agent의 산출물 |
| security_orchestrator | data·backend_api·analysis 완료(앱 기동 가능). tester와 병렬 가능 |
| red_team | security_orchestrator 요청, 격리 테스트 환경과 승인 범위 |
| reviewer | tester의 테스트 결과, security_orchestrator가 전달한 red_team 보고서(VULNERABLE 발견 시) |
| secure_coding | full 모드: tester의 테스트 결과 / changed 모드: 코드를 바꾼 작업의 종료(7-1) |
| reviewer | tester의 테스트 결과와 secure_coding_report.md |
| debugger | 실패한 테스트 또는 reviewer의 NEEDS_FIXES |
| github_backup | Final Gate 통과 |

### 7-1. 코드 변경 종료 루틴

위 파이프라인 전체를 돌리지 않는 작은 작업(사용자 요청으로 고친 버그, UX 수정, debugger 수정 등)이라도 `generated/` 아래 Python 코드를 바꿨다면 Orchestrator는 완료를 보고하기 전에 아래 순서를 지킨다.

1. 관련 테스트를 실행한다(`python -m pytest generated/tests/<관련 파일>`). 가능하면 전체 테스트도 실행한다.
2. secure_coding을 `changed` 모드로 1회 호출한다.
3. 사용자에게 작업 결과와 함께 secure_coding 요약(verdict, 열린 High 건수, 보고서 경로)을 전달한다.

- verdict가 BLOCK이면 작업을 "완료"로 보고하지 않는다. 지적 항목을 사용자에게 보여주고, 수정할지(debugger → tester → secure_coding) 정책 결정으로 넘길지 묻는다.
- secure_coding이 제안한 diff를 Orchestrator나 secure_coding이 그 자리에서 적용하지 않는다. 적용은 debugger가 소유 Agent 관례 안에서 한다.
- Python 파일을 바꾸지 않은 작업(문서, `generated/frontend/`만 변경)은 2번을 생략한다. 프론트엔드는 full 모드에서 경량 검사한다.
- 한 작업에 secure_coding 호출은 1회다. 결과를 보고 다시 고친 경우에만 다시 호출한다.

## 8. 핵심 시스템 흐름

스캔은 Frontend에서 Backend, RPi, rpi_scanner, 다시 Backend, analysis, Data 순서로 흐른다.

scan_jobs에는 status와 stage라는 두 필드가 있고, 이 둘의 역할은 다르다.

| 필드 | 역할 | 완료 판정에 쓰는가 |
|---|---|---|
| status | Scan lifecycle: queued, running, completed, failed, cancelled | 쓴다 — 유일한 기준 |
| stage | 5단계 세부 진행 표시(정보성): network_check, device_discovery, service_port_scan, security_analysis, risk_calculation | 안 쓴다 |

stage 5단계는 발행 주체가 서로 다르다. network_check, device_discovery, service_port_scan은 rpi_scanner가 스캔 도중 직접 보고하고, security_analysis와 risk_calculation은 backend_api가 rpi_scanner의 결과를 받아 analysis를 호출하는 과정에서 갱신한다 — rpi_scanner가 이 마지막 두 단계까지 보고하는 게 아니다. status를 completed로 전이하는 것도 오직 backend_api다. analysis의 결과(risk_items, security_issues, risk_assessments)가 data에 성공적으로 저장된 뒤에만 backend_api가 completed로 바꾼다. stage가 마지막 단계에 도달해도 status는 자동으로 completed가 되지 않는다. 진행 상태는 실제 Agent 이벤트로만 갱신하고, 임의 타이머로 채우지 않는다.

위험도 흐름은 analysis가 RiskItemResult와 SecurityIssue를 만들고, 이게 제목과 대상 기기, 유형, 등급, 해결 상태, 근거를 담은 Risk List가 되고, 다시 근거와 기술정보, 예상 개선효과를 담은 Risk Detail이 된다.

가이드와 액션 플랜 흐름은 이렇다. SecurityIssue를 guide가 받아 ActionStep 목록을 만들고, 사용자가 완료 표시를 하면 StepProgress가 쌓인다. 그 다음 재검사를 하면 analysis가 다시 판단하고, 재탐지되지 않으면 IssueResolution의 resolved가 true가 된다. 완료 표시만으로 해결이 확정되지는 않는다.

챗봇 흐름은 Frontend에서 Backend, chatbot, LLM을 거쳐 SSE로 다시 Frontend에 돌아온다. 현재 기기와 이슈, 액션 단계의 문맥을 유지하고, "이 단계가 이해되지 않나요?"를 누르면 그 step_id까지 문맥으로 전달한다.

## 9. Guide 규칙

여덟 개 채점 항목은 이렇다.

| # | 항목 |
|---|---|
| 1 | 안전한 통신 프로토콜 |
| 2 | 불필요한 서비스 포트 |
| 3 | 취약한 인증정보 |
| 4 | TLS 버전 |
| 5 | 인증서 유효성/신뢰성 |
| 6 | CVE/CVSS |
| 7 | 소프트웨어 업데이트 |
| 8 | EOL |

안내 수위는 SecurityIssue.severity를 기준으로 나눈다. 고위험이면 즉시 조치, 중위험이면 권장, 양호하면 유지로 표현한다. 1번과 4번, 5번이 모두 HTTPS 미사용을 근본 원인으로 공유하면 세 번 반복해서 설명하지 않고 하나로 묶어 안내한다. 모든 가이드는 왜 위험한지와 지금 무엇을 하면 되는지를 기본 구성으로 한다. 검수되지 않은 기기별 설정 경로를 임의로 만들지 않는다. 초기화처럼 위험한 작업에는 경고와 백업 안내를 붙이고, 자동으로 실행하지 않는다.

## 10. 공통 원칙과 절대 금지

지켜야 할 것: 사용자가 소유하거나 허가한 네트워크만 검사한다. 모든 사용자 데이터 API가 소유권을 서버 측에서 검증한다. 과거 검사 결과와 현재 상태를 구분한다. risk_score와 risk_level은 analysis만 결정하고 LLM이나 guide, chatbot이 재계산하지 않는다. 존재하지 않는 CVE를 만들어내지 않고 confidence 구분을 유지한다. 민감정보를 최소로 수집하고 Secret을 코드나 로그에 남기지 않는다. 공격이나 침해를 위한 절차나 페이로드를 제공하지 않는다.

절대 하면 안 되는 것:

1. DeviceInfo, CVEInfo, AnalysisResult, RiskItemResult, SecurityIssue, DeviceType, RiskLevel을 models.py 밖에서 재정의하는 것
2. HTTP 요청/응답 형태를 schemas.py 밖에서 정의하는 것
3. 다른 Agent의 소유 디렉터리를 임의로 수정하는 것
4. StepProgress(자가보고)와 IssueResolution(검증된 해결)을 같은 것으로 취급하거나, 사용자 조작만으로 IssueResolution을 만드는 것
5. 다른 기기나 이슈의 챗봇 문맥을 혼입하는 것
6. .env, API Key, JWT Secret, RPi Token, 백업 암호화 키, 비밀번호, Wi-Fi Key, 개인키, 운영 DB, DB dump를 GitHub에 push하는 것
7. 테스트를 통과시키려고 assertion이나 보안 검증을 약화시키는 것
8. Reviewer와 Debugger 반복을 3회 넘기는 것
9. uiux를 무시하고 frontend를 새로 디자인하는 것
10. secure_coding의 BLOCK을 풀려고 사용자 승인 없이 baseline.json에 예외를 추가하거나, 보고서를 고쳐 판정을 바꾸는 것

## 11. Quality Gate

| Agent | 책임 | 완료 조건 |
|---|---|---|
| tester | 테스트 작성과 실행 | 실제로 실행하고 결과를 정직하게 기록한다. FAILED가 0이어야 한다는 건 tester 자신의 완료 조건이 아니라 13번 Final Gate의 조건이다 |
| reviewer | 품질과 보안, 구조 검토 | review_report.md에 APPROVED 또는 NEEDS_FIXES를 남긴다 |
| secure_coding | 코드 변경분 시큐어 코딩 점검 | secure_coding_report.md에 verdict(PASS/PASS_WITH_NOTES/BLOCK/ERROR)와 근거를 남긴다. 소스는 고치지 않는다 |
| debugger | 지적된 범위만 국소 수정 | 수정 후 재검증 가능한 상태를 만들고, 회귀가 생기면 롤백한다 |

```bash
python -m pytest generated/tests/ -v --tb=short   # 결과는 generated/test_results.txt로
```

디버거가 어느 Agent의 소유 영역 기준으로 고쳐야 하는지는 아래 표를 따른다. 이건 재실행이 아니라 그 영역 관례 안에서 직접 고치는 것이다.

| 문제 | 담당 |
|---|---|
| Risk 계산 오류 | analysis |
| Guide 내용 오류 | guide |
| Action 상태 오류 | data 또는 backend_api |
| Chatbot 오류 | chatbot 또는 backend_api |
| UI 오류 | frontend |
| 보안 점검 지적(secure_coding) | 지적된 파일의 소유 Agent(보고서의 소유 Agent 칸) |

소유 영역을 벗어나는 큰 재작업이나 계약 변경(5번 섹션의 게이트 대상)이 필요하면 디버거가 임의로 진행하지 않고 Orchestrator에게 보고한다. 수정 후에는 debugger, tester, secure_coding(changed), reviewer 순으로 다시 검증하고, 최대 3회까지 반복한다. 3회 안에 통과하지 못하면 Final Gate를 막고, Orchestrator가 원인과 영향 범위, 재설계나 계약 변경이 필요한지를 판단한다 — 자동으로 계속 반복하지 않는다.

## 12. Checkpoint와 Rollback

중요한 Phase 전후와 계약 변경 전에 checkpoints/에 checkpoint_id, phase, agent, timestamp, git commit, status를 기록한다. **이 기록은 Orchestrator만 쓴다** — 개별 Agent가 각자 checkpoints/에 쓰면 형식이 흔들리거나 충돌할 수 있으므로, Agent는 결과를 Orchestrator에게 보고하고 Checkpoint 생성이나 상태 변경은 Orchestrator가 전담한다. 단순한 오류는 해당 Agent만 재실행하고, 예상하지 못한 손상이 생기면 마지막으로 정상이었던 Checkpoint로 되돌린다. 전체 재생성은 정말 필요한 경우에만 한다. 롤백하더라도 문제를 진단할 수 있는 기록은 지우지 않는다.

## 13. Final Gate

GitHub Backup을 실행하려면 다음이 모두 갖춰져야 한다.

- pytest 결과 FAILED가 0이다.
- frontend의 build와 typecheck가 통과한다.
- reviewer가 APPROVED를 남겼다.
- secure_coding이 full 모드로 최신 변경 기준 점검을 마쳤고 verdict가 BLOCK이 아니다(열린 High/Critical 0, baseline에 승인된 예외 제외).
- Secret과 운영 데이터가 포함되지 않았는지 확인했다.
- 릴리스 노트와 롤백 정보, Checkpoint 기록이 정리되어 있다.

최종 완료로 보려면 여기에 더해: planner 산출물이 존재하고, 13개 Agent 산출물이 모두 완료됐고, 실제 스캔이 정상 동작하고, Risk List에서 Risk Detail로 이어지는 흐름이 정상이고, Guide에서 Action Plan으로 이어지는 흐름이 정상이고, StepProgress가 저장되고, 재검사를 통한 IssueResolution 검증이 정상 동작하고, 챗봇이 문맥 격리를 지키며 정상 동작하고, frontend가 uiux 기준으로 통합돼 있어야 한다.

이 조건들이 충족된 뒤에만 github_backup을 실행한다. 검증된 소스와 테스트, 문서만 push하고 시크릿과 운영 DB, 평문 백업, 민감한 로그, 캐시, 빌드 산출물은 제외한다. force push는 쓰지 않는다.
