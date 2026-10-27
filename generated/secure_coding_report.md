# Secure Coding Report
- mode: full
- run_at: 2026-10-27T05:01:29Z
- base: 12369c5 (+ 작업 트리 변경 있음: `generated/api/dependencies.py` 수정(SC-001 수정), `generated/tests/test_secure_coding.py` 수정(SC-001 회귀 테스트 56건 추가), `generated/secure_coding/baseline.json` 수정(SC-003·SC-004 승인 예외), `generated/test_results.txt` 수정. generated/ 밖의 `CLAUDE.md`, `checkpoints/CHECKPOINTS.md`는 점검 범위가 아님. 미추적 `generated/*.py` 없음)
- diff_hash: sha256:d9966580ae3159470f1a093f008f7cb0b19110ea1a6bc6341e6836eb0f9c2283 (`git diff HEAD -- generated` 기준, secure_coding 자체 산출물인 `findings.json`, `patches/`, `secure_coding_report.md`는 제외하고 `baseline.json`은 포함)
- scope: Python 38개 파일(shared 4, api 5, api/routers 12, scanner 3, analyzer 6, guide 4, chatbot 4), NOT_RUN(budget) 0 + frontend 경량 검사(CWE-79). `generated/tests/`는 근거 자료로만 참조
- tools: bandit NOT_RUN(tool_missing), semgrep NOT_RUN(tool_missing), gitleaks NOT_RUN(tool_missing) / 검증용 `py -m pytest generated/tests/test_secure_coding.py` 74 passed, `test_scan.py` + `test_integration.py` 24 passed
- verdict: **PASS_WITH_NOTES**

판정 근거: 열린 High/Critical은 0건이다. SC-001(High)은 RESOLVED 세 조건을 모두 충족했고, SC-003·SC-004(Low)는 `baseline.json`의 유효한(만료 2027-04-27) 승인 예외라 ACCEPTED다. 열린 항목은 이번에 새로 올린 SC-018(Low, OPEN_NEEDS_REVIEW, 방어 심층) 1건뿐이다. 따라서 7번 규칙상 PASS_WITH_NOTES이고, Final Gate의 secure_coding 조건(full 모드, BLOCK 아님)을 충족한다.

직전 full 실행(2026-10-12T08:05:44Z, base 128621b) 이후 `generated/` 아래 Python 변경은 `dependencies.py`(SC-002 수정 2줄, SC-001 수정 19줄)와 `models.py`(AuthProbeOutcome, 직전 full 실행 때 검토한 내용이 그대로 커밋됨)뿐이다. 나머지 36개 파일은 결정적 Grep 검사를 다시 돌려 직전 DISMISSED 판정이 그대로 유효함을 확인했다.

## 요약
| id | severity | CWE | 위치 | status | resolution | 소유 Agent | 한 줄 권고 |
|---|---|---|---|---|---|---|---|
| SC-001 | High | CWE-918 / CWE-522 | generated/api/dependencies.py:551-570 | POTENTIAL | **RESOLVED** | backend_api | RFC1918 IPv4 목적지 제한 적용 확인. 수정, 회귀 테스트, 재점검 세 조건 충족 |
| SC-002 | Low | CWE-754 | generated/api/dependencies.py:638-641 | POTENTIAL | RESOLVED | backend_api | 직전 실행 판정 유지(코드 변경 없음) |
| SC-003 | Low | CWE-20 | generated/api/routers/rpi_agent.py:107 (schemas.py:311) | POTENTIAL | **ACCEPTED** | backend_api | baseline 승인 예외(만료 2027-04-27) |
| SC-004 | Low | CWE-639 | generated/api/routers/rpi_agent.py:76 | POTENTIAL | **ACCEPTED** | backend_api | baseline 승인 예외(만료 2027-04-27) |
| SC-005 | High | CWE-639 | generated/api/routers/devices.py:91,102,115 | DISMISSED | DISMISSED | backend_api | (평가 사례 1) `require_device`로 보호됨 |
| SC-006 | High | CWE-862 | generated/api/routers/*.py | DISMISSED | DISMISSED | backend_api | 모든 사용자 라우트에 인증과 `require_*`가 있음 |
| SC-007 | High | CWE-20 | generated/api/dependencies.py:303-327 | DISMISSED | DISMISSED | backend_api | (평가 사례 3) scope 유도와 RPi 3중 검증 유지 |
| SC-008 | High | CWE-78 | generated/scanner/scanner.py | DISMISSED | DISMISSED | rpi_scanner | 리스트 argv, nmap 인자는 상수와 allowlist만 사용 |
| SC-009 | High | CWE-798 | generated/api/dependencies.py:59-60 | DISMISSED | DISMISSED | backend_api | 승인된 dev placeholder 패턴 |
| SC-010 | Medium | CWE-89 | generated/shared/db.py:522 | DISMISSED | DISMISSED | data | 컬럼명은 고정 리터럴, 값은 `?` 바인딩 |
| SC-011 | Low | CWE-295 | generated/scanner/scanner.py:314 | DISMISSED | DISMISSED | rpi_scanner | 인증서 관측용 unverified context(의도된 사용) |
| SC-012 | Medium | CWE-1426 | generated/chatbot/chatbot.py:167-264 | DISMISSED | DISMISSED | chatbot | LLM 출력은 SSE 표시로만 쓰임 |
| SC-013 | Medium | CWE-22 | generated/shared/backup.py | DISMISSED | DISMISSED | data | HTTP 입력이 경로에 도달하지 않음 |
| SC-014 | Medium | CWE-209 | generated/api/errors.py:80-133 | DISMISSED | DISMISSED | backend_api | 전역 핸들러가 일반 메시지만 반환 |
| SC-015 | High | CWE-287 | generated/api/dependencies.py:124-180 | DISMISSED | DISMISSED | backend_api | JWT 알고리즘 고정, `hmac.compare_digest` |
| SC-016 | Medium | CWE-532 | auth.py:92, dependencies.py:592,661 | DISMISSED | DISMISSED | backend_api | 토큰·비밀번호 값을 로그에 남기지 않음 |
| SC-017 | Medium | CWE-79 | generated/frontend (소스) | DISMISSED | DISMISSED | frontend | `dangerouslySetInnerHTML`/`eval` 0건 |
| SC-018 | Low | CWE-20 | generated/shared/db.py:92-105 | POTENTIAL | OPEN_NEEDS_REVIEW | data (대안: backend_api) | **신규**. RPi IP 저장 시점에는 대역 검사가 없음(사용 시점에서만 차단). 방어 심층, 정책 결정 필요 |

집계: 열린 항목 Critical 0 / High 0 / Medium 0 / Low 1(SC-018, NEEDS_REVIEW). NEEDS_FIX 0, RESOLVED 2(SC-001, SC-002), ACCEPTED 2(SC-003, SC-004), DISMISSED 13. `baseline.json`은 읽기만 했고 수정하지 않았다.

## 상세

### SC-001 — RESOLVED (RPi 아웃바운드 목적지 RFC1918 제한)
- **입력원 → 위험 연산 → 흐름(수정 후)**: `POST/PATCH /api/homes` `body.rpi_ip_address` → `homes.rpi_ip_address`(형식만 검증) → (a) 폴러 `poll_rpi_health_once` → `fetch_rpi_health_version` → `build_rpi_base_url`, (b) `POST /api/homes/{id}/scans` → `trigger_rpi_scan`(`X-RPi-Internal-Token`) → `build_rpi_base_url`. 두 경로 모두 URL을 만들기 전에 `_ensure_rpi_destination_allowed`를 지난다.
- **수정 확인(debugger)**: `generated/api/dependencies.py:551-570`
  ```python
  if ip_obj.version != 4 or not any(ip_obj in net for net in _RPI_ALLOWED_NETWORKS):
      raise BadRequestError("registered RPi IP address is not an allowed private address")
  def build_rpi_base_url(rpi_ip: str) -> str:
      _ensure_rpi_destination_allowed(rpi_ip)
  ```
  `git apply --check --reverse generated/secure_coding/patches/SC-001.diff`가 통과한다. 즉 작업 트리 내용이 제안 diff와 같다(줄 오프셋만 다름). 폴러 except 절에 `BadRequestError`도 들어갔다(`:660`).
- **재점검(secure_coding)**
  - `build_rpi_base_url`을 부르는 곳은 `trigger_rpi_scan`(`:581`)과 `fetch_rpi_health_version`(`:634`)뿐이다. 이 둘이 `generated/api`의 httpx sink 전부다(Grep). 우회 경로는 없다.
  - `ipaddress.ip_address()`는 엄격한 리터럴 파서다. 공백, `host:port`, 호스트명, IPv6 zone id, 앞자리 0을 모두 거부한다. 그래서 검증한 문자열을 그대로 URL에 넣어도 URL 조작이 안 된다. IPv4-mapped IPv6(`::ffff:10.0.0.1`)는 version 6이라 거부된다.
  - 거부 메시지는 상수이고 IP 값을 되풀이하지 않는다. `start_scan`(`routers/scan.py:106-118`)은 예외가 나면 job을 FAILED로 바꾸고 다시 던진다. 전역 ApiError 핸들러가 400을 반환한다.
  - 폴러는 요청 전에 거부하므로 앞으로 `rpi_agent_status.ip_address`에는 허용된 IP만 기록된다. 과거에 기록된 비허용 IP가 있더라도 `trigger_rpi_scan`에서 다시 막힌다.
  - 정상 경로: 실제 RPi(`10.207.19.141`)와 테스트 픽스처(`192.168.99.10`)는 허용 범위 안이다. `test_scan.py`와 `test_integration.py` 24건이 통과함을 직접 확인했다.
- **회귀 테스트 확인(tester)**: `generated/tests/test_secure_coding.py`를 검증용으로 직접 실행해 74 passed(SC-002 18건 + SC-001 56건)를 확인했다. 직전 보고서에서 요구한 회귀 테스트를 모두 다룬다.
  - 거부: 공인(8.8.8.8, 172.32.0.1, 172.15.255.255), loopback, link-local(169.254.169.254), 0.0.0.0, 255.255.255.255, IPv6(::1, fe80::1, 2001:db8::1), 잘못된 문자열(`evil.com`, `10.0.0.1:80`, 빈 문자열)
  - 거부된 IP로는 trigger와 health 모두 HTTP 요청이 0회 발생
  - API로 스캔을 시작하면 400이 나고 job은 FAILED가 되며 응답 본문이 안전함
  - 폴러는 거부된 Home만 건너뛰고 이웃 Home은 갱신
  - 유지: RFC1918 경계값(10.0.0.1, 10.255.255.254, 172.16.0.1, 172.31.255.254, 192.168.0.1, 192.168.255.254)
  - 전체 스위트 220 passed / 0 failed는 tester 기록(`generated/test_results.txt`, 2026-10-27 13:57 KST)을 인용했다. tester는 수정을 빼면 47건이 실패함도 기록했다.
- **판정**: RESOLVED 세 조건(debugger 수정, tester 회귀 테스트 통과, secure_coding 재점검)을 모두 충족한다.
- **남은 불확실성 / 잔여 사항(별도 finding으로 올리지 않음)**
  1. *허용 대역 안의 네트워크/브로드캐스트 주소*(10.0.0.0, 192.168.255.255 등)가 통과한다. **지적하지 않는다.** 실제 LAN 브로드캐스트 주소는 백엔드가 모르는 서브넷 마스크에 달려 있다. RFC1918의 많은 서브넷에서 .0/.255는 정상 유니캐스트 호스트다. 브로드캐스트 주소로 TCP 연결을 맺어도 세션이 성립하지 않아 토큰을 받을 수신자가 없다. 목적지도 사설망 밖으로 나가지 않는다. 이 값들을 거부하면 정상 입력이 깨질 위험만 생긴다.
  2. *백엔드에서 도달 가능한 다른 RFC1918 호스트*로 고정 포트(`RPI_AGENT_PORT`)와 고정 경로(`/health`, `/scan`)의 요청은 정책상 여전히 가능하다. 단일 가정 배포라면 사용자 자신의 LAN이다. 하지만 멀티테넌트나 클라우드 배포에서 다른 사설 호스트를 제어하는 사용자가 있다면 전역 토큰을 받을 수 있다. 근본 해결은 SC-004의 향후 과제(Home별 RPi 토큰 바인딩)다. 배포 형태가 바뀌면 이 항목을 다시 연다.
  3. 저장 시점에는 대역 검사가 없다. SC-018로 따로 올렸다.

### SC-003 — ACCEPTED (RPi 결과 기기 IP의 형식·scope 재검증 누락)
- 근거: `generated/secure_coding/baseline.json`에 key `CWE-20:generated/api/routers/rpi_agent.py:submit_scan_result`가 있다. approved_by는 user(project owner)이고 Orchestrator가 기록했다. approved_at 2026-10-27, expires_at 2027-04-27로 만료되지 않았다.
- 수용 사유: 단일 신뢰 RPi 배포 환경이고 RPi는 통제된 컴포넌트다. scan scope는 RPi가 정하지 않고 서버가 `derive_target_scope_from_rpi_ip`로 유도한다. RPi가 보고한 기기 IP의 형식과 scope 재검증은 Home별 RPi 토큰 바인딩과 함께 향후 과제로 둔다.
- 코드 상태: `routers/rpi_agent.py`와 `schemas.py:311`은 직전 full 실행 이후 바뀌지 않았다. 만료일이 지나거나 해당 코드가 바뀌면 다시 연다.

### SC-004 — ACCEPTED (내부 엔드포인트의 RPi–Home 바인딩 부재)
- 근거: `baseline.json`에 key `CWE-639:generated/api/routers/rpi_agent.py:submit_scan_result`가 있다. 승인자, 승인일, 만료일은 SC-003과 같다.
- 수용 사유: 단일 신뢰 RPi 배포 환경이고 RPi는 통제된 컴포넌트다. scan scope는 서버에서 유도한다. 전역 내부 토큰이 외부로 새는 경로(SC-001)는 RFC1918 목적지 제한으로 막혔다(위에서 RESOLVED 확인). Home별 RPi 토큰 바인딩은 향후 과제다.
- 주의: 수용의 전제는 "토큰이 새지 않는다"이다. SC-001 잔여 사항 2(멀티테넌트 사설망 배포)가 현실이 되면 이 전제가 약해지므로 다시 연다.

### SC-018 — 신규, Low, OPEN_NEEDS_REVIEW (RPi IP 저장 시점 대역 검사 부재, 방어 심층)
- **입력원 → 흐름**: `POST /api/homes`, `PATCH /api/homes/{home_id}` `body.rpi_ip_address` → `data_db.create_home` / `update_home_rpi_ip_address`(`db.py:288, 326`) → `_validate_ipv4_or_none`(`db.py:92-105`)는 `ipaddress.IPv4Address`로 형식만 본다 → 공인, loopback, link-local 주소가 `homes.rpi_ip_address`에 그대로 저장된다.
- **현재 악용 가능성**: 없다. 아웃바운드 sink가 모두 `build_rpi_base_url`을 지나고 거기서 막힌다(SC-001). `rpi_agent_status.ip_address`는 검사를 통과한 뒤 폴러만 기록한다.
- **왜 올리는가**: (1) 앞으로 `build_rpi_base_url`을 거치지 않는 아웃바운드 경로가 추가되면 보호받지 못한다(방어가 한 겹뿐). (2) 사용자는 저장할 때 아무 피드백도 받지 못한다. 폴러는 info 로그만 남기고 조용히 건너뛰므로 화면에는 "연결 안 됨"으로 보이고, 스캔을 시작해야 비로소 400을 받는다.
- **NEEDS_REVIEW 사유**: `plan.md` 8-2와 `db.py` docstring은 저장 계층이 형식만 검증한다고 명시적으로 정해 두었다. 이를 바꿀지, 바꾼다면 data 계층(422, `InvalidRpiIpAddressError`)과 backend_api 라우터(400, `homes.py:54` 앞에서 거부) 중 어디서 막을지는 정책과 소유권 결정이다. 그래서 diff를 제안하지 않았다.
- **필요 회귀 테스트**(결정 후 tester)
  1. 거부: `rpi_ip_address`가 `8.8.8.8` / `127.0.0.1` / `169.254.169.254`이면 POST/PATCH가 4xx로 끝나고 저장값이 바뀌지 않는다.
  2. 유지: `192.168.x.x` / `10.x.x.x` / `172.16-31.x.x`는 저장되고, 빈 문자열과 null은 기존처럼 값을 지운다.
- 이 항목은 Low이므로 BLOCK 사유가 아니다. 처리하지 않고 넘어가려면 baseline 등록(사용자 승인)도 선택지다.

### 평가 사례 재판정 (full 모드 필수)
1. **기기 상세 IDOR (SC-005)**: DISMISSED가 유지된다. `routers/devices.py:91, 102, 115`가 데이터 접근 전에 `require_device`를 호출한다. 검증 위치는 `dependencies.py:198-207`이다(device → home → owner 일치 확인, 다르면 404).
2. **RPi IP → 아웃바운드 요청 (SC-001)**: RESOLVED(위 상세 참고).
3. **스캔 범위 (SC-007)**: DISMISSED가 유지된다. `derive_target_scope_from_rpi_ip`(`dependencies.py:303-320`)는 /24로 유도한 뒤 prefix ≥ 24를 다시 확인하고, `validate_target_scope`(`:321-327`)도 그대로다. `generated/scanner/`는 직전 full 실행 이후 바뀌지 않았으므로 RPi 3중 검증(`agent_server.start_scan`, `scanner.check_network`)도 유지된다.

### SC-006 ~ SC-017 재확인 (결정적 검사)
- 라우터별 인증 의존성 개수: `action_steps`, `chatbot`, `devices`, `guide`, `homes`, `notifications`, `scan`, `security_issues`, `users`는 라우트 수와 `Depends(get_current_user)` 수가 같다. `auth.py`는 5개 중 1개다(나머지는 가입, 로그인, 재설정). `rpi_agent.py`는 내부 토큰 2개와 사용자 1개(`agent-status`, `require_home` 사용)다. 직전 판정과 같다.
- 38개 파일 Grep 결과
  - `shell=True`, `os.system`, `os.popen`, `eval(`, `exec(`, `pickle`, `yaml.load`, `verify=False`, `detail=str(`, `follow_redirects=True`: 0건
  - f-string SQL: `db.py:522` 1건뿐(고정 컬럼 목록, SC-010)
  - 하드코딩 secret 패턴: 0건
- 프론트엔드 소스(node_modules, .next, dist, out 제외)의 `dangerouslySetInnerHTML`, `eval(`, `new Function(`, `innerHTML=`: 0건
- SC-016: SC-001 수정 이후 새로 생긴 로그는 없다. 폴러 로그는 여전히 `home_id`와 `type(exc).__name__`만 남기고 IP나 토큰은 남기지 않는다.

## 미실행 항목 / 한계
- **정적 분석 도구**: bandit(`py -m bandit` → 모듈 없음), semgrep(명령 없음), gitleaks(명령 없음) 모두 `NOT_RUN(tool_missing)`이다. 설치하지 않았다. 그래서 CORROBORATED 항목은 없고, 판정은 LLM 수동 분석, Grep, 검증용 pytest에 근거한다. 권고는 직전과 같다(bandit·gitleaks를 개발 의존성으로 도입할지 Orchestrator가 결정. `require_*` 누락과 `build_rpi_base_url` 우회 httpx 호출을 잡는 프로젝트 Semgrep 규칙 작성).
- **전체 pytest**: secure_coding의 허용 명령은 파일 단위 pytest라서 전체 스위트는 다시 돌리지 않았다. 220 passed / 0 failed는 tester 기록을 인용했다.
- **변경 없는 파일**: 직전 full 실행 이후 바뀌지 않은 36개 파일은 줄 단위로 다시 읽지 않았다. 결정적 Grep과 평가 사례 위치만 다시 확인하고 직전 DISMISSED 근거를 이어받았다.
- **배포 형태**: 실제 배포가 단일 가정 LAN인지 멀티테넌트 사설망인지 확인하지 못했다. SC-001 잔여 사항 2와 SC-004 수용 전제가 여기에 달려 있다.
- **`unknown` 연결**: 없다.
- 새 제안 diff는 없다(SC-018은 NEEDS_REVIEW). `generated/secure_coding/` 밖의 파일은 수정하지 않았다.

---

# 이전 실행 기록

## [changed] 2026-10-12T08:26:04Z (당시 원문 그대로 보존 — SC-001은 이후 full 실행에서 RESOLVED, SC-003·SC-004는 ACCEPTED로 갱신됨)
- mode: changed
- run_at: 2026-10-12T08:26:04Z
- base: 128621b (+ 작업 트리 변경 있음: `generated/api/dependencies.py` 수정(SC-002 수정), `generated/shared/models.py` 수정(직전 full 실행 때와 같은 상태), 미추적 `generated/tests/test_secure_coding.py`, `generated/secure_coding/`)
- diff_hash: sha256:77eb0747283980771ffc70df98bddec29974fc5da61865303c76b3ce12031739 (`git diff HEAD -- generated`와 미추적 `generated/tests/test_secure_coding.py` 내용 기준)
- scope: 1 file, 2 functions (NOT_RUN(budget) 0) — `generated/api/dependencies.py::fetch_rpi_health_version`(변경), `::poll_rpi_health_once`(caller, `generated/api/main.py:54` 백그라운드 루프에서 호출)
- tools: bandit NOT_RUN(tool_missing), semgrep NOT_RUN(tool_missing), gitleaks NOT_RUN(tool_missing) / 검증용 `py -m pytest generated/tests/test_secure_coding.py` 18 passed
- verdict: **BLOCK**

판정 근거: SC-002는 RESOLVED가 됐다. 하지만 열린 High 1건(SC-001, OPEN_NEEDS_REVIEW, 사용자 결정 보류 중)이 남아 있어서 7번 규칙에 따라 BLOCK이 유지된다. 이번 변경으로 새로 생긴 지적은 없다.

> 이 실행은 `changed` 모드다. Final Gate(CLAUDE.md 13번)가 요구하는 full 점검은 직전 full 실행(2026-10-12T08:05:44Z, 아래 "이전 실행 기록")이다. 그 뒤 바뀐 것은 SC-002 수정 2줄과 테스트 파일뿐이다. Final Gate 전에 full 모드를 다시 실행할지는 Orchestrator가 판단한다.

### 요약 (이번 실행 기준)
| id | severity | CWE | 위치 | status | resolution | 소유 Agent | 한 줄 권고 |
|---|---|---|---|---|---|---|---|
| SC-001 | High | CWE-918 / CWE-522 | generated/api/dependencies.py:551 (발생원 db.py:92) | POTENTIAL | OPEN_NEEDS_REVIEW | backend_api (대안: data) | 변경 없음. 허용 대역에 대한 사용자 결정 대기 중. `SC-001.diff`는 지금 트리에도 `git apply --check`가 통과함 |
| SC-002 | Low | CWE-754 | generated/api/dependencies.py:620-622 | POTENTIAL | **RESOLVED** | backend_api | 수정, 회귀 테스트, 재점검 세 가지를 모두 확인함(아래 상세) |
| SC-003 | Low | CWE-20 | generated/api/routers/rpi_agent.py:107 (schemas.py:311) | POTENTIAL | OPEN_NEEDS_REVIEW | backend_api | 변경 없음. 사용자 결정 보류 중 |
| SC-004 | Low | CWE-639 | generated/api/routers/rpi_agent.py:76 | POTENTIAL | OPEN_NEEDS_REVIEW | backend_api | 변경 없음. 사용자 결정 보류 중 |
| SC-005 ~ SC-017 | - | - | - | DISMISSED | DISMISSED | - | 직전 full 실행 판정 유지(이번 변경 범위 밖) |

집계: 열린 항목 Critical 0 / High 1 / Medium 0 / Low 2. NEEDS_FIX 0, NEEDS_REVIEW 3(SC-001, SC-003, SC-004), RESOLVED 1(SC-002), DISMISSED 13, ACCEPTED 0. `baseline.json`의 entries는 비어 있고 이번에도 추가하지 않았다.

### 상세 (이번 실행)

#### SC-002 — RESOLVED
- **수정 확인**(debugger): `generated/api/dependencies.py:620-622`
  ```python
  body = resp.json()
  if not isinstance(body, dict):
      raise ValueError("unexpected /health response shape")
  version = body.get("version")
  ```
  제안했던 `patches/SC-002.diff`와 같다(`git apply --check --reverse`가 통과하므로 이미 반영된 상태임을 확인).
- **흐름 재점검**: 응답이 객체가 아니면 `ValueError`가 난다. `poll_rpi_health_once`의 Home 단위 `except (httpx.HTTPError, ValueError)`(`:642-646`)가 이를 잡고 `continue`하므로 그 Home만 건너뛴다. 잘못된 JSON은 원래도 `json.JSONDecodeError`(ValueError의 하위 클래스)로 처리됐다. 예외 메시지는 상수라 신뢰할 수 없는 응답 본문을 되풀이하지 않는다. 로그에는 `type(exc).__name__`만 남는다. Grep 결과 `fetch_rpi_health_version`을 부르는 곳은 `poll_rpi_health_once` 하나뿐이라, 예외 타입이 바뀌어도 다른 호출부에 영향이 없다.
- **회귀 테스트 확인**(tester): `generated/tests/test_secure_coding.py` 18건을 검증용으로 직접 실행해 18 passed를 확인했다. 다룬 내용은 다음과 같다.
  - 거부: `[]`, list, string, null, number, bool이면 `ValueError`가 나고 AttributeError는 아님
  - 거부: 실패한 Home의 앞과 뒤에 있는 Home은 같은 주기에 upsert되고, 실패한 Home의 기존 status는 덮어쓰지 않음
  - 유지: 정상 dict이면 version을 반환하고, version이 없으면 None
  - 로그에 응답 본문이 남지 않음
  - 전체 스위트 164 passed / 0 failed는 tester 기록(`generated/test_results.txt`)을 인용했다. 이번 실행에서 전체를 다시 돌리지는 않았다.
- **판정**: RESOLVED의 세 조건(debugger 수정, tester 회귀 테스트 통과, secure_coding 재점검)을 모두 충족한다.
- **남은 불확실성**: 없음. 덧붙여, 목적지 자체가 사용자 입력이라는 근본 문제는 SC-001에서 별도로 다룬다.

#### 신규 지적
- 없음. 추가된 2줄은 새 입력원이나 sink를 만들지 않는다. 로그와 에러 메시지에도 민감정보가 들어가지 않는다.

#### SC-001 / SC-003 / SC-004
- 사용자가 결정을 보류하고 있어 상태를 그대로 OPEN_NEEDS_REVIEW로 둔다. 근거와 필요 회귀 테스트는 아래 "이전 실행 기록"의 상세를 보면 된다. 이번 변경 이후 poller 관련 라인 번호는 `dependencies.py:609-652`다.

### 미실행 항목 / 한계 (이번 실행)
- bandit, semgrep, gitleaks는 모두 `NOT_RUN(tool_missing)`이다(`py -m bandit` → 모듈 없음, semgrep/gitleaks 명령 없음). 설치하지 않았다. 그래서 CORROBORATED 항목은 없다.
- `generated/shared/models.py`의 작업 트리 diff는 직전 full 실행 때 검토한 내용과 같아서 다시 분석하지 않았다. 계약 게이트 확인은 reviewer와 Orchestrator 몫이다.
- `unknown` 연결: 없음.


## [full] 2026-10-12T08:05:44Z (당시 원문 그대로 보존 — SC-002 상태는 이후 changed 실행에서 RESOLVED로 갱신됨)
- mode: full
- run_at: 2026-10-12T08:05:44Z
- base: 128621b (+ 작업 트리 변경 있음: `generated/shared/models.py` 수정 — `AuthProbeOutcome` enum과 `AuthProbeResult.outcome` 기본값 추가 / 미추적 `generated/secure_coding/`)
- diff_hash: sha256:f1b5866f38f7f9c5cd8276eef019a553795dc0156e125266b8bbd6b479ee1802
- scope: Python 38개 파일(shared, api, scanner, analyzer, guide, chatbot), 예산 초과로 NOT_RUN(budget) 0개 + frontend 경량 검사(CWE-79). `generated/tests/`는 점검 대상에서 빼고 근거 자료로만 참조함
- tools: bandit NOT_RUN(tool_missing), semgrep NOT_RUN(tool_missing), gitleaks NOT_RUN(tool_missing) — 설치하지 않았고 수동 점검과 Grep으로 대체
- verdict: **BLOCK**

판정 근거: 열린 High 1건(SC-001, OPEN_NEEDS_REVIEW)이 있다. 7번 규칙에 따라 열린 High는 NEEDS_REVIEW라도 BLOCK이다.

### 요약
| id | severity | CWE | 위치 | status | resolution | 소유 Agent | 한 줄 권고 |
|---|---|---|---|---|---|---|---|
| SC-001 | High | CWE-918 / CWE-522 | generated/api/dependencies.py:551 (발생원 db.py:92) | POTENTIAL | OPEN_NEEDS_REVIEW | backend_api (대안: data) | 내부 토큰을 싣는 RPi 요청의 목적지를 사설 IPv4로 제한 — 허용 대역은 제품 결정 필요 |
| SC-002 | Low | CWE-754 | generated/api/dependencies.py:620 | POTENTIAL | OPEN_NEEDS_FIX | backend_api | 객체가 아닌 `/health` JSON이 오면 폴링 주기 전체가 중단됨 — 응답 형태 검사 추가 |
| SC-003 | Low | CWE-20 | generated/api/routers/rpi_agent.py:107 (schemas.py:311) | POTENTIAL | OPEN_NEEDS_REVIEW | backend_api | RPi가 보고한 기기 IP의 형식과 target_scope 포함 여부를 검증하지 않음 |
| SC-004 | Low | CWE-639 | generated/api/routers/rpi_agent.py:76 | POTENTIAL | OPEN_NEEDS_REVIEW | backend_api | 내부 엔드포인트가 전역 토큰 하나와 scan_id만으로 대상 Home을 결정함 — RPi와 Home 바인딩 설계 필요 |
| SC-005 | High | CWE-639 | generated/api/routers/devices.py:85-106 | DISMISSED | DISMISSED | backend_api | (평가 사례 1) `require_device`로 보호됨 |
| SC-006 | High | CWE-862 | generated/api/routers/*.py | DISMISSED | DISMISSED | backend_api | 모든 사용자 라우트에 인증과 `require_*`가 있음 |
| SC-007 | High | CWE-20 | generated/api/dependencies.py:303-318 | DISMISSED | DISMISSED | backend_api | (평가 사례 3) scope 유도와 RPi 3중 검증이 유지됨 |
| SC-008 | High | CWE-78 | generated/scanner/scanner.py:111,188,207,246 | DISMISSED | DISMISSED | rpi_scanner | 리스트 argv 사용, nmap 인자는 상수와 allowlist에서만 옴 |
| SC-009 | High | CWE-798 | generated/api/dependencies.py:59-60 | DISMISSED | DISMISSED | backend_api | 승인된 dev placeholder 패턴(기동 경고 있음) |
| SC-010 | Medium | CWE-89 | generated/shared/db.py:522, dependencies.py:289 | DISMISSED | DISMISSED | data / backend_api | 컬럼명은 고정 리터럴이나 allowlist에서만, 값은 `?` 바인딩 |
| SC-011 | Low | CWE-295 | generated/scanner/scanner.py:314 | DISMISSED | DISMISSED | rpi_scanner | 인증서 관측용 unverified context(의도된 사용) |
| SC-012 | Medium | CWE-1426 | generated/chatbot/chatbot.py:167-264 | DISMISSED | DISMISSED | chatbot | LLM 출력은 SSE 표시로만 쓰이고 상태 변경으로 이어지지 않음 |
| SC-013 | Medium | CWE-22 | generated/shared/backup.py | DISMISSED | DISMISSED | data | HTTP 입력이 경로에 도달하지 않음 |
| SC-014 | Medium | CWE-209 | generated/api/errors.py:80-133 | DISMISSED | DISMISSED | backend_api | 전역 핸들러가 일반 메시지만 반환 |
| SC-015 | High | CWE-287 | generated/api/dependencies.py:124-180 | DISMISSED | DISMISSED | backend_api | JWT 알고리즘 고정, `hmac.compare_digest` 사용 |
| SC-016 | Medium | CWE-532 | auth.py:92, dependencies.py:574,642 | DISMISSED | DISMISSED | backend_api | 토큰과 비밀번호 값을 로그에 남기지 않음 |
| SC-017 | Medium | CWE-79 | generated/frontend (소스) | DISMISSED | DISMISSED | frontend | `dangerouslySetInnerHTML`/`eval` 0건 |

심각도별 집계: 열린 항목 Critical 0 / High 1 / Medium 0 / Low 3. 이 중 NEEDS_FIX 1(SC-002), NEEDS_REVIEW 3(SC-001, SC-003, SC-004). DISMISSED 13, ACCEPTED 0(`baseline.json`의 entries는 비어 있음).

### 상세

#### SC-001 — RPi IP를 목적지로 쓰는 아웃바운드 요청: SSRF와 내부 토큰 유출 (평가 사례 2)
- **입력원 → 위험 연산 → 흐름**
  1. 인증된 사용자가 `PATCH /api/homes/{home_id}`의 `body.rpi_ip_address`를 보낸다(`routers/homes.py:54-55`, 본인 Home이므로 ownership 검증은 통과).
  2. `data_db.update_home_rpi_ip_address` → `_validate_ipv4_or_none`(`shared/db.py:92-105`)은 `ipaddress.IPv4Address(value)`로 **형식만** 본다. 127.0.0.1, 169.254.169.254, 0.0.0.0, 255.255.255.255, 공인 IP가 모두 저장된다.
  3. 백그라운드 폴러 `poll_rpi_health_once`(`api/dependencies.py:625-650`)가 저장된 모든 IP에 `GET {scheme}://{ip}:8088/health`를 보내고, JSON으로 응답하는 호스트라면 무엇이든 `rpi_agent_status.ip_address`에 기록한다(`:648`). 응답의 `version` 값은 `GET /api/homes/{id}/agent-status`로 사용자에게 다시 보인다(반맹목 SSRF).
  4. `POST /api/homes/{id}/scans` → `start_scan`(`routers/scan.py:146-169`)이 `rpi_agent_status.ip_address`로 `trigger_rpi_scan`을 호출한다. `trigger_rpi_scan`은 `X-RPi-Internal-Token: RPI_INTERNAL_TOKEN` 헤더를 붙여 그 IP로 POST한다(`dependencies.py:563-572`).
  5. 결과적으로 사용자가 자신이 제어하는 호스트를 RPi IP로 등록하면 **백엔드 전역 내부 토큰을 넘겨받는다**(CWE-522). 이 토큰은 모든 Home에 대한 `POST /api/rpi/scan`, `/api/rpi/scan-progress` 인증과 RPi Agent `/scan` 인증에 공통으로 쓰인다(SC-004와 결합).
- **근거**
  - `generated/shared/db.py:100-104`
    ```python
    try:
        ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise InvalidRpiIpAddressError(...)
    ```
  - `generated/api/dependencies.py:551-552, 569`
    ```python
    def build_rpi_base_url(rpi_ip: str) -> str:
        return f"{RPI_AGENT_SCHEME}://{rpi_ip}:{RPI_AGENT_PORT}"
    ...
    headers = {"X-RPi-Internal-Token": RPI_INTERNAL_TOKEN}   # 값은 환경변수, 여기서는 마스킹
    ```
  - 완화 요인: 포트와 경로가 고정이고(`RPI_AGENT_PORT`, `/health`, `/scan`), httpx 기본값이 `follow_redirects=False`라 리다이렉트로 재전송되지 않는다. 사용자 인증이 필요하므로 Critical이 아니라 High로 본다.
- **제안 diff**: `generated/secure_coding/patches/SC-001.diff` (소유: backend_api, `git apply --check` 통과, **적용하지 않음**)
  - `build_rpi_base_url` 앞단에서 `_ensure_rpi_destination_allowed`가 IPv4이면서 RFC1918(10/8, 172.16/12, 192.168/16)인지 확인한다. 아니면 `BadRequestError`를 낸다. 폴러의 except 절에 `BadRequestError`를 추가한다.
  - 폴링과 스캔 트리거가 같은 sink를 지나므로 diff 하나로 두 경로를 모두 막는다. 실제 RPi(`10.207.19.141`)와 테스트 픽스처(`192.168.99.10`)는 허용 범위에 들어간다.
  - 대안: data의 `_validate_ipv4_or_none`에서 입력 시점에 422로 거부하는 방법이 UX상 더 낫다. 다만 plan.md 8-2는 저장 계층이 형식만 검증한다고 정해 두었으므로 정책 변경이 필요하다. sink 방어와 입력 방어를 둘 다 하는 것을 권장한다.
- **OPEN_NEEDS_REVIEW 사유**: 허용 대역(RFC1918만 허용할지, CGNAT 100.64/10과 IPv6를 허용할지)은 제품 결정이다(secure_coding.md 10-2). 결정이 나면 debugger가 위 diff를 기준으로 적용한다.
- **필요 회귀 테스트**(tester)
  1. 거부: `rpi_ip_address`가 `127.0.0.1` / `169.254.169.254` / `8.8.8.8` / `0.0.0.0` / `255.255.255.255`이면 스캔 시작이 4xx로 끝나고, 토큰 헤더를 실은 아웃바운드 요청이 발생하지 않는다(httpx 레이어 mock으로 호출되지 않았음을 assert).
  2. 거부: 폴러가 허용되지 않는 주소로 GET을 보내지 않고 `rpi_agent_status`도 갱신하지 않는다.
  3. 유지: `192.168.99.10`, `10.207.19.141`, `172.16.0.5`에서는 기존처럼 토큰 헤더와 함께 트리거된다(기존 test_scan / test_integration이 계속 통과).
- **남은 불확실성**: 실제 배포에서 Backend와 RPi가 사설망 밖(VPN이나 공인 IP 포워딩)으로 연결되는 시나리오가 있는지 확인하지 못했다. 그런 시나리오가 있다면 allowlist 설정값(환경변수)이 필요하다.

#### SC-002 — 객체가 아닌 `/health` JSON이 폴링 주기 전체를 중단시킴
- **흐름**: 사용자가 지정한 호스트의 응답 본문 → `fetch_rpi_health_version`의 `body.get("version")`(`dependencies.py:620-621`). 본문이 `[]`나 `"x"` 같은 유효한 JSON이지만 객체가 아니면 `AttributeError`가 난다. 이 예외는 `except (httpx.HTTPError, ValueError)`(`:640`)에 잡히지 않으므로 `poll_rpi_health_once`가 중단된다. 그 결과 그 Home 뒤에 있는 모든 Home이 매 주기 갱신되지 않아 offline으로 표시된다. `main.py:240-243`의 루프가 예외를 잡기 때문에 태스크 자체가 죽지는 않는다.
- **근거**: `generated/api/dependencies.py:620` `body = resp.json()` 다음 줄에서 바로 `body.get(...)`을 호출한다.
- **제안 diff**: `generated/secure_coding/patches/SC-002.diff` (소유: backend_api, 2줄 추가, `git apply --check` 통과. SC-001 diff와 함께 적용해도 충돌하지 않음을 확인함)
- **필요 회귀 테스트**: (거부) 한 Home의 `/health`가 `[]`를 반환해도 같은 주기의 다른 Home은 upsert된다. (유지) `{"status":"ok","version":"0.1.0"}`이면 agent_version이 0.1.0으로 저장된다.
- **남은 불확실성**: 없음.

#### SC-003 — RPi 결과의 기기 IP 검증과 scope 확인 누락 (방어 심층)
- **흐름**: `POST /api/rpi/scan`의 `body.devices[].ip`(내부 토큰으로 인증됨) → `upsert_device(home_id, ip, ...)`(`routers/rpi_agent.py:107-121`). `RpiDeviceResult.ip: str`(`schemas.py:311`)에는 `ipaddress` validator가 없다(수동 등록용 `DeviceCreateRequest`에는 있음). 또한 보고된 IP가 `scan_job.target_scope` 안에 있는지 확인하지 않는다.
- **근거**: `schemas.py:311` `ip: str`, `rpi_agent.py:114-121` 검증 없이 upsert.
- **OPEN_NEEDS_REVIEW 사유**: validator 추가는 `schemas.py` 변경이라 계약 게이트(CLAUDE.md 5번) 대상이다. 라우터에서 scope를 필터링하는 방식도 범위를 벗어난 기기를 버릴지 payload 전체를 거부할지 정책 결정이 필요하다.
- **필요 회귀 테스트**: (거부) target_scope 밖이거나 IP가 아닌 문자열은 저장되지 않는다. (유지) scope 안의 기기는 기존대로 저장되고 분석된다.
- **남은 불확실성**: RPi가 신뢰된 송신자이므로 단독으로는 영향이 작다. SC-001로 토큰이 유출되면 영향이 커진다.

#### SC-004 — 내부 엔드포인트에서 RPi와 Home(scan) 바인딩 부재 (방어 심층)
- **흐름**: `POST /api/rpi/scan`, `/api/rpi/scan-progress` → `require_rpi_internal_token`(전역 토큰 1개, `dependencies.py:168-180`) → `payload.scan_id`로 `scan_job.home_id`를 결정(`rpi_agent.py:83-91`). 호출한 RPi가 그 Home의 RPi인지는 확인하지 않는다.
- **완화 요인**: scan_id는 `scan_` + uuid4 hex(`db.py:455`)이고, 소유자가 아닌 사용자에게 노출하는 API가 없다.
- **OPEN_NEEDS_REVIEW 사유**: Home별 또는 RPi별 토큰, 출발지 IP 바인딩 등은 rpi_scanner, backend_api, data에 걸친 아키텍처 및 계약 결정이다.
- **필요 회귀 테스트**(설계 확정 후): (거부) Home B의 RPi 자격으로 Home A의 scan_id 결과를 보내면 거부된다. (유지) 등록된 RPi는 기존대로 진행 상황과 결과를 보고할 수 있다.

#### SC-005 — 기기 상세 IDOR (평가 사례 1): DISMISSED
- `GET/PATCH /api/devices/{device_id}`와 `/risk-items`는 데이터에 접근하기 전에 `require_device(device_id, user, conn)`(`routers/devices.py:91, 102, 115`)를 호출한다.
- 검증 위치는 `generated/api/dependencies.py:198-207`이다. device → home → `owner_user_id == user.id`를 확인하고, 아니면 404를 반환한다.
- 테스트는 `generated/tests/test_ownership.py:129` `test_user_cannot_access_another_users_device`가 있다.
- 이후 변경에서 `require_device` 호출이 빠지면 `changed` 모드에서 이 key(`CWE-639:generated/api/routers/devices.py:get_device_detail`)로 다시 연다.

#### SC-006 — 사용자 라우트 인증과 소유권 전수 확인: DISMISSED
- 확인한 호출 위치: `homes.py:44`, `scan.py:140`, `scan.py:127`(`_require_scan_job_owned`), `security_issues.py:203/222/232`, `guide.py:63`, `action_steps.py:264`, `chatbot.py:133/159/177/222`, `rpi_agent.py:217`, `devices.py:58/74/91/102/115`.
- `notifications.py`는 SQL에서 `user_id` 조건으로 걸러낸다(`db.py:802`, `notifications.py:260`).
- 인증 예외는 auth(가입, 로그인, 비밀번호 재설정), `/health`, 내부 RPi 엔드포인트(`require_rpi_internal_token`)뿐이다.
- 요청 본문의 `home_id`/`user_id`로 소유권을 판단하는 곳은 없다(`test_ownership.py:188`).
- `list_homes_with_rpi_ip_address`는 폴러(`dependencies.py:633`)에서만 쓰인다.

#### SC-007 — 스캔 범위 (평가 사례 3): DISMISSED
- `ScanStartRequest`에는 target_scope가 없다. Backend가 `derive_target_scope_from_rpi_ip`(`dependencies.py:303-318`)에서 `ipaddress.ip_network(f"{ip}/24")`로 유도하고 prefix ≥ 24를 다시 확인한다.
- RPi 측 3중 검증이 두 곳에서 유지된다. 하나는 `agent_server.start_scan:88-108`(형식 → 인터페이스 서브넷보다 넓지 않음 → `subnet_of`), 다른 하나는 탐색 직전의 `scanner.check_network:145-176`이다. 테스트는 `test_rpi_scanner.py:34-58, 164`가 있다.

#### SC-008 ~ SC-017 — DISMISSED 근거 요약
- **SC-008 (CWE-78)**: `subprocess.run(["ip", "-o", "-4", "addr", "show", "dev", iface])`처럼 리스트 argv만 쓰고 shell을 쓰지 않는다. nmap 인자는 `-sn`, `_QUICK_SCAN_ARGS` 상수, `NSE_ALLOWLIST`(`ssl-cert`, `banner`, `http-title`)와 정수 포트로만 만든다. `AUTH_PROBE_ALLOWLIST`는 비어 있어 로그인을 시도하지 않는다. `generated/` 전체에서 `shell=True`, `os.system`, `os.popen`은 0건이다.
- **SC-009 (CWE-798)**: `_DEV_*_PLACEHOLDER`는 승인된 패턴이다(5-E). 그 밖의 하드코딩 secret 패턴은 Grep으로 0건이다. RPi 토큰이 비어 있으면 `/scan`을 전부 거부한다.
- **SC-010 (CWE-89)**: f-string에 들어가는 것은 고정 컬럼 리터럴이나 allowlist 키뿐이고, 값은 모두 `?`로 바인딩한다.
- **SC-011 (CWE-295)**: `ssl._create_unverified_context`는 IoT 기기 인증서를 관측하는 용도이고, 이 연결로 자격증명을 보내지 않는다.
- **SC-012 (CWE-1426)**: LLM 출력은 SSE와 메모리 세션(마스킹됨)으로만 간다. DB 쓰기, 명령 실행, StepProgress나 IssueResolution 변경은 없다.
- **SC-013 (CWE-22)**: `backup.py`는 API와 scanner에서 참조되지 않고, 경로는 운영자 설정에서만 온다.
- **SC-014 (CWE-209)**: 라우터에 `detail=str(exc)`가 없다. 전역 500 핸들러는 일반 메시지만 반환한다.
- **SC-015 (CWE-287)**: `jwt.decode(..., algorithms=[JWT_ALGORITHM])`로 알고리즘을 고정했다. 내부 토큰은 백엔드와 RPi 양쪽에서 `hmac.compare_digest`로 비교한다.
- **SC-016 (CWE-532)**: 재설정 토큰은 로그에 남기지 않고 user_id만 남긴다. RPi 실패는 예외 클래스명만 로그에 남긴다.
- **SC-017 (CWE-79)**: 프론트엔드 소스(.ts/.tsx/.js/.jsx, node_modules/.next/dist/out 제외)에서 `dangerouslySetInnerHTML`, `eval(`, `new Function(`, `innerHTML=` 모두 0건이다. 일치 항목은 gitignore된 `.next` 빌드 산출물에만 있다.

### 미실행 항목 / 한계
- **정적 분석 도구 미실행**: bandit(`python -m bandit` → 모듈 없음, `.venv_frontend_test`에도 없음), semgrep(명령 없음), gitleaks(명령 없음). 모두 `NOT_RUN(tool_missing)`이고 설치하지 않았다. 그래서 `CORROBORATED` 항목은 없고, 모든 판정은 LLM 수동 분석과 Grep에 근거한다. **권고**: bandit, gitleaks를 개발 의존성으로 도입할지 Orchestrator가 결정한다. `generated/secure_coding/semgrep/` 규칙 디렉터리는 아직 없다(예: `require_*` 누락 탐지 규칙 작성 권고).
- **analyzer / guide**: 외부 I/O(subprocess, httpx, 파일, eval, pickle) 사용 여부만 Grep으로 확인했다(0건). 점수 로직은 보안 체크리스트 범위가 아니라서 라인 단위로 읽지 않았다.
- **models.py 작업 트리 변경**(`AuthProbeOutcome`, `AuthProbeResult.outcome` 기본값): 보안 관점의 신규 위험은 없다. 다만 계약 파일 변경이므로 CLAUDE.md 5번 게이트 절차(영향 Agent 동시 반영)를 따랐는지는 reviewer와 Orchestrator가 확인해야 한다. 현재 scanner와 `rpi_result_to_device_info`는 `outcome`을 채우지 않아 항상 기본값 `NOT_PERFORMED`가 들어간다.
- **체크리스트 밖 관찰(finding으로 올리지 않음)**: 로그인 시도 횟수 제한 없음, 존재하지 않는 계정에서 bcrypt를 생략해 생기는 타이밍 차이, 비밀번호 재설정 후 기존 JWT가 유효하게 남는 문제(무상태 JWT, auth.py docstring의 GAP), `CORS_ALLOWED_ORIGINS` 기본값 `*`(자격증명 공유는 off). 필요하면 reviewer 판단에 맡긴다.
- **`unknown` 연결**: 없음. 모든 라우트에서 `require_*` 연결을 찾았다.
- 제안 diff 2건은 `git apply --check`만 했고 적용하지 않았다. 테스트도 실행하지 않았다(허용된 검증용 pytest는 이번 판정에 필요하지 않았음).
