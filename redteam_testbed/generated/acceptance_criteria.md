# SafeHome — acceptance_criteria.md (Planner 산출물)

Tester가 실제로 실행/검증할 수 있는 조건만 기록한다. 정상 흐름과 실패 조건을 함께 명시한다.
각 조건은 `generated/plan.md`와 `.claude/agents/*.md`의 확정 규칙을 기준으로 한다.

표기: **[정상]** 정상 흐름 검증, **[실패]** 실패/거부 흐름 검증.

---

## 1. Authentication / Authorization

- **[정상]** 유효한 email/password로 회원가입 후 로그인하면 세션(토큰)이 발급된다.
- **[정상]** `remember_me=true`로 로그인하면 `JWT_REMEMBER_EXPIRE_MINUTES` 기준 만료시간이,
  `false`면 `JWT_EXPIRE_MINUTES` 기준 만료시간이 적용된다(둘이 달라야 한다).
- **[실패]** 잘못된 비밀번호/존재하지 않는 email로 로그인하면 401이고, 어떤 필드가
  틀렸는지(email 존재 여부 등) 노출하지 않는다.
- **[실패]** 인증 토큰 없이 `/api/users/me`, `/api/homes` 등 보호된 엔드포인트를 호출하면 401.
- **[실패]** 만료되거나 위조된 토큰으로 호출하면 401이고 스택트레이스/내부 정보가 응답에 없다.
- **[정상]** 비밀번호 재설정 요청 시 계정 존재 여부와 무관하게 동일한 202 응답을 반환한다
  (email 존재 여부로 응답을 다르게 하지 않는다).
- **[실패]** 만료되었거나 이미 사용된(`used=true`) 재설정 토큰으로 재설정을 시도하면 거부된다.
- **[정상]** 회원 탈퇴 시 `users.deleted_at`이 설정되고(soft delete), 이후 해당 계정으로
  로그인이 거부된다.

## 2. Ownership / IDOR

- **[실패]** 사용자 A가 사용자 B 소유 Home의 `home_id`로 기기 목록을 요청하면 403 또는 404
  (다른 사용자에게 리소스 존재 여부 자체를 알려주지 않는 방향을 권장하되, 최소 접근은 반드시 거부).
- **[실패]** 사용자 A가 사용자 B 소유 Device/SecurityIssue/ActionStep/ScanResult의 id를
  URL에 직접 넣어 요청해도 접근이 거부된다(User→Home→Device→SecurityIssue/ActionStep/
  ScanResult 체인 전체를 서버가 검증).
- **[실패]** 클라이언트가 요청 본문에 다른 사용자의 `home_id`/`device_id`를 넣어도 서버가
  실제 소유권을 재검증하여 우회를 허용하지 않는다.
- **[정상]** 정상 소유자는 자신의 Home/Device/Issue/ActionStep에 정상 접근 가능하다.

## 3. Scan 정상 / 실패 흐름

- **[정상]** 스캔 시작 요청 시 `status=QUEUED`로 생성되고 이후 `RUNNING`으로 전이된다.
- **[정상]** RPi가 `network_check`/`device_discovery`/`service_port_scan` 단계를 순서대로
  보고하면 `scan_jobs.stage`가 그 순서로 갱신된다.
- **[정상]** RPi 결과 수신 후 backend_api가 analysis를 호출하고, `risk_items` +
  `risk_assessments` + `security_issues`가 하나의 트랜잭션으로 저장된 뒤에만
  `stage=risk_calculation` → `status=COMPLETED`로 전이한다.
- **[실패]** `stage`가 `risk_calculation`까지 도달했더라도 analysis/data 저장이 실패하면
  `status`는 `COMPLETED`로 전이하지 않고 `FAILED`로 전이한다.
- **[실패]** RPi가 `POST /api/rpi/scan`으로 결과 전송에 반복 실패하면 스캔은 `RUNNING`에
  머무르거나(타임아웃 정책 미정 — plan.md 8-2) 정책이 확정되면 `FAILED`로 전이해야 하며,
  임의 타이머만으로 `COMPLETED`가 되는 일은 절대 없어야 한다.
- **[실패]** 유효하지 않은 CIDR, 또는 RPi가 실제로 연결된 서브넷보다 넓은 `target_scope`
  (예: `/8`, `/16`, `0.0.0.0/0`)로 스캔을 시도하면 RPi가 400으로 거부하고 스캔을 시작하지
  않는다(정규식만으로 검증하지 않고 `ipaddress.ip_network()` + 실제 인터페이스 서브넷 대조).
- **[실패]** 동일 `scan_id`로 이미 실행 중인 스캔에 재요청이 오면 새 스캔을 시작하지 않고
  409류 응답을 반환한다(중복 결과 전송 방지).
- **[실패]** `X-RPi-Internal-Token` 없이 또는 잘못된 값으로 `POST /scan`을 호출하면 거부된다.
- **[정상]** 스캔 취소는 `QUEUED`/`RUNNING` 상태에서만 가능하고, `COMPLETED`/`FAILED`에서
  `CANCELLED`로의 역행 전이는 거부된다.

## 4. Device

- **[정상]** 스캔 결과로 발견된 기기가 `devices`에 생성/갱신되고(`first_seen_at`/`last_seen_at`),
  `display_name` 변경이 가능하다.
- **[정상]** 수동 기기 등록(`POST /api/homes/{home_id}/devices`)이 동작하고 소유 Home에만 연결된다.
- **[정상]** `vendor`/`model`/`firmware_version`이 확인되지 않으면 NULL로 저장되고 프론트가
  "확인되지 않음"으로 표시한다(임의 추정값을 확정값처럼 표시하지 않는다).
- **[실패]** `mac`이 관측되지 않은 기기(라우팅된 서브넷 등)도 오류 없이 `mac=NULL`로 저장된다.

## 5. Risk / SecurityIssue

- **[정상]** 분석 완료 시 기기당 정확히 8개의 `RiskItemResult`가 생성된다.
- **[정상]** 하나의 `item_number`에서 여러 `SecurityIssue`가 생성될 수 있다(예: Telnet +
  FTP 노출이 모두 "불필요한 서비스 포트" 항목에서 별개 Issue로 존재).
- **[정상]** `risk_score`(0~9.60 원본)와 `risk_level`은 analysis에서만 계산되고, backend_api
  응답에는 원본 값과 `display_score`(×100/9.60)·`display_level`(LOW→safe, MEDIUM→warning,
  HIGH/CRITICAL→danger)이 함께 포함되며 원본 값이 변형되지 않는다.
- **[실패]** `confidence=UNKNOWN`인 항목이 화면/API 응답에서 안전(문제 없음)으로 표시되지 않는다.
- **[실패]** `LIKELY` confidence가 `CONFIRMED`로 격상되어 표시되지 않는다.
- **[정상]** Risk List(목록: 제목/대상기기/유형/등급/해결상태/근거) → Risk Detail(근거/기술정보/
  예상 개선효과) 조회 흐름이 동작한다.
- **[실패]** 존재하지 않는 CVE가 응답에 나타나지 않는다(analysis가 실제 매칭한 CVE만 노출).
- **[정상]** Re-scan 시 동일성 키(`device_id`+`item_number`+`affected_port`+`affected_service`)
  기준으로 이전 Issue가 재탐지되면 `unresolved` 유지, 재탐지되지 않으면 `IssueResolution.resolved=true`.

## 6. Guide / Action Plan

- **[정상]** `SecurityIssue` 조회 시 대응하는 `ActionStep[]`이 생성/반환된다.
- **[정상]** 정확히 일치하는 Guide Rule이 없는 Issue는 Generic Guide(확인 항목/일반적 확인
  방법/제조사 공식 문서 안내/Re-scan 안내 포함)로 표시된다(임의 기기별 메뉴 경로를 지어내지 않음).
- **[정상]** 1/4/5번(안전한 프로토콜/TLS버전/인증서) Issue가 모두 HTTPS 미사용을 근본 원인으로
  공유하면 Action Plan 안내가 하나로 묶여 세 번 반복되지 않되, 각 `SecurityIssue` 레코드
  자체는 그대로 3개 유지된다(삭제/병합되지 않음).
- **[정상]** Severity에 따라 안내 수위가 다르다(HIGH/CRITICAL→즉시 조치, MEDIUM→권장,
  LOW→확인 및 유지).
- **[정상]** Factory Reset 등 위험 작업이 포함된 ActionStep에는 경고와 백업 안내가 붙고,
  자동 실행되지 않는다.
- **[실패]** Guide가 `SecurityIssue.severity`나 `confidence`를 임의로 재계산/변경하지 않는다.

## 7. StepProgress

- **[정상]** 사용자가 ActionStep을 완료 표시하면 `step_progress`가 upsert되고(같은 `(step_id,
  user_id)` 재체크 시 갱신), 게이트 없이 자유롭게 토글 가능하다.
- **[실패]** StepProgress를 완료로 표시하는 것만으로는 `issue_resolutions.resolved`가
  true로 바뀌지 않는다(둘의 독립적 생명주기 검증).
- **[실패]** 다른 사용자의 `step_id`에 대해 자신의 완료 표시를 남길 수 없다(ownership 검증).

## 8. Re-scan / IssueResolution

- **[정상]** StepProgress만 완료하고 Re-scan을 하지 않으면 해당 Issue는 여전히 `open`이다.
- **[정상]** Re-scan 후 문제가 실제로 사라지면(동일성 키 기준 미탐지) `IssueResolution.resolved=true`가
  기록되고 `security_issues.status`가 `resolved`로 갱신된다.
- **[실패]** Re-scan 후에도 동일 조건으로 재탐지되면 `resolved=false`(또는 미생성) 상태를 유지하고,
  StepProgress가 완료여도 이를 뒤집지 않는다.
- **[실패]** `IssueResolution`이 사용자 조작(API 직접 호출 등)만으로 생성/변경될 수 없다
  (오직 analysis의 재검사 판정 경로로만 생성).

## 9. Chatbot

- **[정상]** `device_id` 없이 보낸 질문은 General Context로 처리된다.
- **[정상]** 동일 `device_id`로 보낸 연속 질문은 같은 Device Context를 유지하고, 페이지 이동
  후에도(같은 세션 내) Context가 유지된다.
- **[실패]** 서로 다른 `device_id`의 대화 내용이 응답에 섞이지 않는다(Context 격리 검증 —
  기기 A에 대한 이전 대화 내용이 기기 B 질문 응답에 나타나지 않아야 한다).
- **[정상]** `step_id`를 전달하면("이 단계가 이해되지 않나요?") 해당 ActionStep이 문맥으로
  사용된 응답이 온다.
- **[실패]** ownership이 없는 `device_id`/`issue_id`/`step_id`를 챗봇 요청에 넣으면
  backend_api 단계에서 거부되고 chatbot까지 전달되지 않는다.
- **[정상]** SSE 스트림이 완성된 이벤트 단위로만 전달되고, 종료 시 명시적 종료 이벤트
  (`data: [DONE]`)가 온다.
- **[실패]** 응답에 `risk_score`/`risk_level` 재계산 결과나 analysis가 생성하지 않은 CVE가
  나타나지 않는다.
- **[정상]** 대화 삭제 요청(CHAT-10) 시 해당 Context의 세션 메모리가 삭제되고, 이후 같은
  Context로 질문하면 이전 히스토리가 이어지지 않는다.
- **[실패]** 대화 히스토리가 DB에 영구 저장되지 않는다(서버 재시작 후 세션 히스토리 소실 허용).

## 10. Security / Privacy

- **[실패]** 어떤 API 에러 응답에도 스택트레이스/내부 파일경로/SQL 쿼리/Secret/내부 토큰이
  포함되지 않는다.
- **[실패]** 로그 어디에도 password, Wi-Fi Key, API Key, JWT Secret, RPi Token, 개인키가
  평문으로 남지 않는다.
- **[실패]** `RPI_INTERNAL_TOKEN`이 API 응답 바디/헤더에 노출되지 않는다.
- **[실패]** `active_probing_consent=false`인 Home에 대해 실제 로그인 시도(active auth
  probe)가 수행되지 않는다(passive 추론만 수행됐는지 `auth_probe.method="passive"`로 확인).
- **[실패]** nse_findings/raw_banner/auth_probe.raw_result에 인증정보로 보이는 문자열이
  마스킹 없이 그대로 저장되지 않는다.
- **[정상]** 백업 파일이 암호화되어 있고 `generated/shared/` 바깥 경로에 저장되며 `.gitignore`에
  등록되어 있다.

## 11. Frontend / API Integration

- **[정상]** `npm run dev`(또는 동등 빌드)로 frontend가 기동되고 backend API와 연결된다.
- **[정상]** Login → Dashboard → Scan → Scan Status → Device → Risk → AI Guide → Chatbot
  전체 흐름이 uiux 레이아웃을 유지한 채 실제 데이터로 동작한다.
- **[정상]** Loading / Success / Empty / Error 네 가지 상태가 각 주요 화면(Scan, Devices,
  Vulnerabilities, Guide, Chatbot)에서 처리된다.
- **[실패]** API 오류 발생 시 화면에 Stack trace, 내부 경로, Secret, RPi Internal Token이
  노출되지 않는다.
- **[정상]** Risk Item 8개와 confidence(`CONFIRMED`/`LIKELY`/`UNKNOWN`)가 Backend 원본 값
  그대로 표시되고 Frontend가 재계산하지 않는다.
- **[정상]** frontend build/typecheck가 통과한다(Final Gate 조건).

## 12. 교차 원칙 재확인 (여러 영역에 걸친 필수 조건)

- **[실패]** `status`와 `stage`가 서로 독립적으로 갱신된다는 것을 스캔 1회 전체 로그로
  추적 검증할 수 있다(마지막 stage 도달 ≠ COMPLETED 전이 시점).
- **[실패]** 어떤 실패 경로든 최종적으로 `scan_jobs.status`가 `FAILED`로 남고 무기한
  `RUNNING`으로 방치되지 않는다(8-2 정책 확정 후 구체 임계값 포함해 재검증).
- **[실패]** `StepProgress` 조작만으로 `IssueResolution`이 생성되는 코드 경로가 존재하지 않는다.
- **[실패]** 다른 Home의 데이터(Device/Issue/ActionStep/알림)에 접근이 어떤 API로도 거부된다.
- **[실패]** Chatbot 응답에 다른 Device/Issue/Step의 문맥이 섞이지 않는다.
