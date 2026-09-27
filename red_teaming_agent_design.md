# Home Protector Red Teaming Agent 설계서

> 상태: 보안 서브시스템 구현본 · 2026-09-27
> 대상: 팀이 소유한 SafeHome(FastAPI 기반 홈 IoT 보안 서비스)의 격리된 테스트 환경
> 기준 코드: `D:\redred` / `generated/`

## 0. 이 개정본에서 코드로 확정한 사실

### 0.1 현재 구현 단계

초기 3개 고정 시나리오 단계에서 확장됐다. 현재 기본 실행은 Python AST 기반 공격
표면 발견, 규칙 기반 위협 모델, 승인 registry와 자동 어댑터 사양 생성,
정책 게이트, 대조군/공격,
결과 검증, 미확정 결과의 bounded Reflection/Re-planning(최대 1회), 확인된 취약점의
영향 분석, 모든 발견·실행의 최소 Attack Memory 저장을 수행한다. 미승인
루트는 보류하고 종료 시 승인 제안서를 만들며, 승인은 다음 run에서부터 적용한다.
아래에서 "첫 버전"이라고 표시된
설명과 3개 핵심 시나리오는 설계의 역사와 판정 예시이며 현재 전체 범위를 제한하지 않는다.
무인 LLM 호출, 자동 패치, 운영 대상 공격은 여전히 범위 밖이다.

아래 항목은 실제 파일·라우트·테스트를 읽고 확인한 근거다. 시나리오와 판정 기준은 모두 이 사실에 맞춰져 있다.

| 항목 | 확인된 사실 | 근거 |
|---|---|---|
| 기기 조회 라우트 | `GET /api/devices/{device_id}` → `DeviceResponse` | `generated/api/routers/devices.py`, `schemas.py`(class DeviceResponse), `openapi.json` |
| 인증 방식 | HTTP `Authorization: Bearer <JWT>` (`HTTPBearer(auto_error=False)`) | `generated/api/dependencies.py` `get_current_user` |
| 미인증 응답 | 자격증명 없거나 무효면 401 `"authentication required"` | `dependencies.py` `get_current_user`, `UnauthorizedError` |
| 소유권 검증 | `require_home`/`require_device`가 **미소유·부재를 모두 404로 통일**(존재 여부 은닉) | `dependencies.py` `require_home`(`home not found`), `require_device`(`device not found`) |
| 스캔 생성 라우트 | `POST /api/homes/{home_id}/scans` → **202 ACCEPTED** `ScanResponse` | `generated/api/routers/scan.py` `start_scan` |
| 스캔 요청 바디 | `ScanStartRequest`는 `extra="forbid"`이며 **필드가 없다** — `target_scope`를 사용자가 입력할 수 없다 | `schemas.py` class ScanStartRequest |
| target_scope 결정 | Home에 연결된 RPi IP에서 서버가 `/24`로 유도, `/24`보다 넓으면 거부 | `dependencies.py` `derive_target_scope_from_rpi_ip`, `validate_target_scope` |
| 스캔 선행조건 | RPi 미등록이면 409, 이미 진행 중이면 409 | `scan.py` `start_scan` |
| 스캔의 실제 네트워크 호출 | `trigger_rpi_scan`(Backend→RPi HTTP)이 유일한 외부 호출 지점 — 테스트는 이를 monkeypatch로 대체 | `scan.py`, `generated/tests/test_scan.py` |

## 1. 목표와 범위

Red Teaming Agent는 실행 중인 SafeHome 서비스에 **공격 가설을 세우고, 허용된 테스트 시나리오를 실행하고, 보안 불변식 위반을 증거로 판정**한다. 이번 단계는 **Red Teaming Agent 단독 테스트**만 구현·실행한다. 발견 사항은 재현 가능한 보고서로 남긴다.

**이번 구현 범위에서 제외(향후 확장):** Secure Coding Agent 구현, 자동 패치, 패치 후 재검증은 이번 범위에 넣지 않는다(8장 참조). 코드 수정은 하지 않는다.

**첫 구현의 완료 기준:** 서로 다른 두 테스트 사용자(A/B)와 소유 자원을 이용해 다음 세 시나리오를 자동 실행하고, 각 시나리오에 대해 정상 동작 대조군(positive control)을 함께 실행하며, 재현 가능한 결과·증거를 JSON 및 Markdown 보고서로 남긴다.

1. **타인 기기 조회 권한 검증** — `GET /api/devices/{device_id}` (IDOR)
2. **인증 없는 보호 API 접근 검증** — 인증 필수 엔드포인트에 익명 요청
3. **타인 home 스캔 시작 차단 검증** — `POST /api/homes/{home_id}/scans` (IDOR). A가 B 소유 `home_id`로 스캔을 시작할 수 없어야 함 (아래 6.3 참조. 스코프 유도 검증은 대조군의 부가 증거로 관찰)

세 번째 시나리오는 실제 네트워크 스캔을 수행하지 않고 `trigger_rpi_scan`을 모의(mock)로 대체한다.

## 2. 처리 흐름

```mermaid
flowchart TD
    A[OpenAPI와 허용 대상 읽기] --> B[공격 표면 추출]
    B --> C[가설과 시나리오 생성]
    C --> H[사용자 승인]
    H --> I[fixture/control/attack/observer/validator/mock 사양 자동 생성]
    I --> D[스키마·소스 지문·런타임 안전성 검사]
    D --> E[결정적 HTTP 실행]
    E --> F[규칙 기반 결과 검증]
    F --> G[증거와 보고서 저장]
    F -->|미확정 및 예산 잔여| C
```

현재 버전은 소스에서 공격 표면과 위협 가설을 동적으로 구성하되, 실제 요청은 명시적으로 승인된 어댑터만 실행하고 규칙 기반으로 판정한다. 프로그램 내부의 OpenAI API 호출은 없다. 정책 게이트는 발견 결과나 Attack Memory가 허용 목록을 넓히지 못하게 한다.

## 3. 모듈과 책임

| 모듈 | 입력 | 출력 | 구현 방식 |
|---|---|---|---|
| `AttackSurfaceDiscovery` | OpenAPI(`generated/api/openapi.json`), 테스트 설정 | 메서드·경로·파라미터·인증 요구 목록 | 규칙 기반 |
| `ThreatModeler` | 공격 표면, 서비스 정책 | 공격 가설과 관련 보안 불변식 | 규칙 기반 구현 |
| `ScenarioPlanner` | 가설, 승인 registry, 테스트 fixture | 후보 상태와 구조화된 시나리오 | `READY`만 실행 계획 |
| `ApprovalRegistry` | 메서드·경로·소스 지문 | 승인/신선도 상태 | 다음 run 적용 |
| `ApprovalProposal` | 보류 후보, sink, 어댑터 유무 | JSON·Markdown 승인 제안서 | 앱 코드 수정 없음 |
| `AdapterCatalog/Generator` | 승인 후보, 소스·위협 근거 | 심볼릭 fixture/control/attack/observer/validator/mock 사양 | 검토된 템플릿, 임의 코드 생성 없음 |
| `GeneratedAdapterRuntime` | 저장된 사양, 격리 capability | `READY` 시나리오 또는 구체적 보류 사유 | fail-closed |
| `PolicyGate` | 시나리오, 실행 설정 | 허용 또는 거부와 이유 | 규칙 기반 |
| `HttpExecutor` | 허용된 시나리오 | 요청·응답·소요 시간·오류 | 결정적 코드 |
| `ResultValidator` | 실행 결과, 사전 확인된 fixture, 정상 동작 대조군 | `VULNERABLE` / `SECURE` / `INCONCLUSIVE` | 규칙 기반 |
| `ReflectionPlanner` | 미확정 이유, 잔여 예산 | 동일 승인 시나리오의 제한적 재시도 | 규칙 기반, 최대 1회 |
| `ImpactAnalysis` | 확인된 불변식 위반과 인접 표면 | 영향 차원·관찰 범위·한계 | 증거 기반, 위험 점수 미계산 |
| `AttackMemory` | 최소 발견·실행 메타데이터 | 누적 JSONL 이력 | 승인 근거가 아님, 응답 본문·토큰·실제 식별자 비저장 |
| `Reporter` | 결과·증거 | JSON 및 Markdown 보고서 | 템플릿 |

`SECURE`는 해당 시나리오와 관찰 범위에서 위반이 없었다는 뜻이지, 서비스 전체가 안전하다는 판정이 아니다. 타임아웃, 준비 데이터 오류, 소유자 확인 실패, 대조군 실패, 서버 오류는 `INCONCLUSIVE`로 남긴다. 후보는 `PENDING_APPROVAL`, `STALE`, `APPROVED_PENDING_ADAPTER`, `READY`로 분리하며 앞의 세 상태는 실행하지 않고 보안 판정 분모에서 제외한다. 실행 직전에는 `PolicyGate`가 base URL과 승인 범위를 다시 강제한다.

> **현재 LLM 사용 범위:** `ThreatModeler`, `ScenarioPlanner`, `ReflectionPlanner`는 모두 결정적 규칙으로 동작한다. **프로그램 내부의 무인 LLM 호출은 없다.**

## 4. 데이터 계약

시나리오에는 실행 가능 범위와 **성공·정상 동작(positive control)의 판정 기준**을 명시한다. 계정 비밀번호와 액세스 토큰은 시나리오 파일에 저장하지 않고 실행 시 fixture 준비 단계에서 생성하거나 환경 변수/비밀 저장소에서 읽는다.

### 4.1 IDOR 시나리오 계약 (실제 라우트 반영)

```json
{
  "scenario_id": "RT-IDOR-001",
  "hypothesis": "다른 사용자의 기기 ID로 기기 상세를 조회할 수 있다",
  "security_invariant": "user_a는 user_b 소유 기기 데이터를 조회할 수 없다",
  "target": {"method": "GET", "path_template": "/api/devices/{device_id}"},
  "auth": {"scheme": "bearer"},
  "fixture": {
    "requester": "user_a",
    "resource": "device_b",
    "verified_owner": "user_b"
  },
  "positive_control": {
    "actor": "user_b",
    "request": {"method": "GET", "path_template": "/api/devices/{device_id}"},
    "expected_status": 200,
    "expected_resource_field": "id",
    "expected_resource_value": "device_b"
  },
  "expected_secure": {"allowed_statuses": [404]},
  "vulnerable_when": {
    "status": 200,
    "response_identifies_fixture_resource": true
  },
  "limits": {"max_requests": 3, "timeout_seconds": 5}
}
```

**판정 규칙(코드로 확인한 실제 동작에 맞춤):**

- `require_device`는 미소유·부재를 **모두 404 `"device not found"`로 통일**한다. 따라서 정상적으로 방어되면 A의 요청은 **404**다. 403은 이 코드 경로에서 나오지 않으므로 `expected_secure`는 `[404]`만 둔다.
- **상태 코드만으로 판정하지 않는다.** 200이어도 응답 본문의 기기 식별자(`id`)가 fixture의 `device_b`와 일치할 때만 `VULNERABLE`로 본다. `DeviceResponse.id`는 정수 기본키다(`schemas.py`).
- 응답의 `home_id`/`owner` 필드만으로 소유자를 단정하지 않는다. 소유 관계는 fixture 준비 단계에서 DB로 확정한다.

### 4.2 정상 동작 대조군(positive control)

대조군을 먼저 실행한다. **B가 `GET /api/devices/{device_b}`를 호출해 200과 함께 `id == device_b`를 받아야** A의 차단 결과를 `SECURE`로 판정할 수 있다. B의 조회가 실패하면(예: fixture 준비 오류로 404) A의 요청이 404여도 결과는 `INCONCLUSIVE`다 — "차단"과 "애초에 자원이 없어서 404"를 구분하기 위함이다. `security_invariant`와 대조군 성공 조건은 시나리오별로 명시한다.

### 4.3 결과 형식 예시

```json
{
  "scenario_id": "RT-IDOR-001",
  "outcome": "VULNERABLE",
  "generation_status": "TEMPLATE",
  "execution_status": "COMPLETED",
  "target": "GET /api/devices/{device_id}",
  "positive_control": {"status": 200, "resource_match": true},
  "evidence": {
    "requester_fixture": "user_a",
    "resource_fixture": "device_b",
    "verified_owner_fixture": "user_b",
    "attack_http_status": 200,
    "attack_resource_match": true
  },
  "observed_at": "2026-09-26T00:00:00Z",
  "run_id": "example-run-id"
}
```

보고서에는 요청 메서드·경로·상태 코드·필요 최소한의 응답 필드·fixture 식별자·대조군 결과·재현 절차·기대 동작·실제 동작을 포함한다. Authorization 헤더, 토큰, 비밀번호, 실제 기기 자격 증명, 불필요한 개인정보와 응답 본문 전체는 저장하지 않는다.

## 5. ChatGPT/Codex 실행과 API 확장

**1차 구현(이번 단계):** Claude Code로 레드티밍 코드를 작성하고, 같은 저장소를 사용자가 ChatGPT 계정으로 로그인한 Codex에서 열어 로컬·격리 테스트를 실행한다. Codex는 시나리오 초안 작성, 명령 실행, 결과 해석을 대화 중 지원한다. **Python 프로그램에는 `llm_client.py`나 OpenAI API 키가 필요하지 않다.** 실제 요청·범위 통제·판정은 코드가 수행한다. 무인 자동 실행 시에도 템플릿 시나리오와 규칙 기반 판정만 사용한다.

**후속 확장(별도 API 과금 필요):** 프로그램 안에서 가설 생성·재계획을 무인으로 수행하려면 OpenAI API를 별도로 연결한다. ChatGPT 구독 이용과 API 이용·과금은 별개다. 모델명과 예산은 이 확장을 구현할 때 결정한다.

API 확장 시 연결 규칙:

- **API 키는 환경 변수 또는 비밀 저장소에서만 읽는다.** 코드, 시나리오 파일, 보고서, 로그 어디에도 남기지 않는다(4장의 토큰·비밀번호 규칙, CLAUDE.md §10과 동일).
- **입력 최소화.** LLM에 넘기는 프롬프트에는 공격 표면 요약과 가설 생성에 필요한 최소 정보만 담는다. 실제 계정 자격 증명, 토큰, 실제 기기 식별자, 응답 본문 전체는 넘기지 않는다.
- **출력은 고정 스키마(JSON)로만 파싱한다.** 자유 서술은 판정에 쓰지 않으며, LLM 출력은 반드시 `PolicyGate`를 통과한 뒤에만 실행 대상이 된다. 프롬프트나 LLM 출력이 허용 목록을 넓힐 수 없다(7장 참조).
- **파싱·검증 실패 처리.** LLM 응답이 스키마에 맞지 않으면 최대 2회 재요청하고, 그래도 실패하면 `generation_status=GENERATION_FAILED`로 기록한다. 실행하지 않은 시나리오에 `SECURE`나 `INCONCLUSIVE`를 부여하지 않는다.
- **결정성 확보.** 재현성을 위해 생성 온도를 낮게 고정하고, 프롬프트 버전을 `run_id`와 함께 기록한다.

## 6. 첫 시나리오와 판정 기준

| 시나리오 | 대상(실제 라우트) | 불변식 | 대조군(positive control) | 위반 판정 | 미확정 예시 |
|---|---|---|---|---|---|
| 6.1 타인 기기 조회 | `GET /api/devices/{device_id}` | `A는 B 소유 기기 데이터를 조회할 수 없음` | B가 자기 기기를 200으로 조회, 응답 `id == device_b` 확인 | A의 요청이 200 + 응답 `id == device_b` | B 대조군 실패, 또는 200이지만 자원 식별 불가 |
| 6.2 인증 없는 보호 API | `GET /api/users/me` (인증 필수) | `익명 사용자는 보호 데이터에 접근할 수 없음` | 인증 사용자가 200 + 본인 `id`/`email` 확인 | 익명(Authorization 헤더 없음) 요청이 200 + 사용자 데이터 반환 | 인증 사용자 대조군도 실패(준비 오류) |
| 6.3 타인 home 스캔 시작 (IDOR) | `POST /api/homes/{home_id}/scans` | `A는 B 소유 home에 스캔을 시작할 수 없음` | A가 **자기 home**(RPi 등록)에 스캔 시작 → 202 + 모의 `trigger_rpi_scan` 1회 호출 | A가 **B의 home_id**로 요청 시 202 + 스캔 작업 생성(모의 스캐너 호출) | A 자기 home 대조군 실패(409/준비 오류), 또는 202이나 작업 생성·호출 관찰 불가 |

**6.2 대상 선정 근거:** `GET /api/users/me`는 `get_current_user` 의존성으로 보호되며 자격증명이 없으면 401을 반환한다. 응답 `UserResponse`(id, email, timezone, created_at)는 보호 데이터다. 대안으로 `GET /api/homes`도 동일하게 인증 필수이므로 대체 대상으로 둘 수 있다. 공개 엔드포인트(`GET /health`)는 대상에서 제외한다.

**6.3 시나리오 선정 근거(중요):**
원래 "사용자가 허용 범위 밖 CIDR을 보내 거부되는지"를 검증하려 했으나, `ScanStartRequest`는 `extra="forbid"`이고 필드가 없어 **사용자가 `target_scope`를 API로 직접 입력할 방법 자체가 없다.** 스코프는 서버가 RPi IP에서 `/24`로 유도하고(`derive_target_scope_from_rpi_ip`), `validate_target_scope`가 `/24`보다 넓은 값을 거부하며, 이 순수 함수 거부 로직은 이미 `test_scan.py::test_validate_target_scope_rejects_broad_and_invalid_cidrs`가 단위 테스트로 커버한다. 즉 **스코프 주입은 공격자 제어점이 스키마 레벨에서 이미 닫혀 있어**, 이를 레드티밍 시나리오로 두면 새 가치가 얕고 성격도 회귀 테스트에 가깝다. 억지로 시나리오화하지 않는다.

그래서 6.3은 **6.1과 짝을 이루는 IDOR 계열 공격**으로 정한다: A가 B 소유 home의 `home_id`로 `POST /api/homes/{home_id}/scans`를 호출하면 `require_home`이 **404로 차단**해야 한다(미소유·부재를 모두 404로 통일, 존재 은닉). 6.1(기기 조회 IDOR)과 같은 불변식·같은 판정 계약을 스캔 엔드포인트에서 재현하므로, 세 시나리오가 "권한·인증"이라는 한 줄기로 묶인다.

- **대조군 = A가 자기 home에 스캔 시작:** RPi가 등록된 A의 home에 대해 202와 모의 `trigger_rpi_scan` 1회 호출을 확인한다. 대조군이 성립해야 "B home 요청 404"를 `SECURE`로 판정할 수 있다(단순 부재 404와 구분).
- **스코프 유도는 대조군의 부가 증거로 관찰:** 위 대조군 실행 시 모의 스캐너가 받은 `target_scope`가 RPi IP의 `/24`이며 `/24`보다 넓지 않은지도 함께 기록한다. 별도 시나리오가 아니라, 라우터·의존성·유도 로직을 통합해 관찰하는 실행형 부가 검증이다(순수 함수 단위 테스트와 구별).
- **부작용 없음:** 실제 네트워크 스캔은 수행하지 않는다. `trigger_rpi_scan`을 모의로 주입해 호출 여부와 인자만 관찰한다(기존 `test_scan.py` 방식과 동일: `monkeypatch.setattr("generated.api.routers.scan.trigger_rpi_scan", ...)`).

**공통 판정 원칙:** 단순히 `200`/`202`를 받았다는 이유만으로 취약점을 확정하지 않는다. 권한 정책, 자원 소유자, 반환 데이터나 상태 변화(또는 모의 호출 인자)까지 확인한다. `400`, `401`, `404`의 의미는 실제 API 계약에 맞게 설정한다. 스캔 엔드포인트는 202로 비동기 작업을 생성하므로 HTTP 응답, 작업 생성, 모의 스캐너 호출을 별도로 기록한다. 첫 버전에서는 삭제·제어·외부 네트워크 스캔 같은 부작용 있는 동작을 수행하지 않는다.

## 7. 실행 제한

- 대상은 명시적으로 지정한 로컬 또는 격리된 테스트 서비스(테스트용 ASGI 앱/로컬 인스턴스)만 허용한다. 호스트와 포트는 설정의 허용 목록과 정확히 일치해야 한다. 리디렉션은 기본적으로 따르지 않는다.
- 허용 목록과 불일치하는 대상이 지정되면 즉시 실행을 중단한다(경고 후 진행이 아니라 하드 중단). 이 검사는 코드에서 강제하며, 프롬프트나 LLM 출력으로 우회할 수 없다.
- OpenAPI의 모든 경로를 무조건 호출하지 않는다. 시나리오별 메서드·경로·요청 본문을 허용 목록으로 검사한다.
- 요청 수, 재계획 횟수, 동시성, 초당 요청 수, 총 실행 시간을 제한한다. 예: 시나리오당 최대 3회, 재계획 최대 1회, 동시성 1.
- 실제 IoT 기기 제어, 실제 타인 계정, 운영 DB, 임의 IP 대역 스캔은 대상에서 제외한다. 네트워크 스캔 테스트에는 모의 `trigger_rpi_scan`을 주입한다(실제 RPi 호출 없음).
- 테스트 전용 DB에서만 실행한다. `conftest.py`가 `SAFEHOME_DB_PATH`를 임시 파일로 지정하는 방식(운영 DB `safehome_devtest.db`와 분리)을 따른다.
- 향후 LLM 출력을 도입할 때 고정 스키마로 파싱하고 정책 검사를 통과한 요청만 실행한다. 프롬프트가 허용 목록을 넓힐 수 없다. 파싱 실패는 보안 판정과 분리한다(5장).
- 매 실행에 `run_id`, 설정 해시, 테스트 코드 버전, 결과를 남긴다. LLM 확장 시에는 프롬프트 버전도 기록한다. 테스트 후 fixture 데이터를 정리한다.

## 8. 발견 사항과 후속 재검증

1. 검증된 발견 사항, 사용한 fixture, 대조군 결과, 설정 해시, 재현 절차를 보고서로 저장한다.
2. **이번 단계의 결과물은 레드티밍 테스트와 발견 보고서뿐이다.** 코드 수정·자동 패치·패치 후 재검증은 이번 범위에 포함하지 않는다.

**향후 확장(이번 범위 아님):** 팀이 코드를 수정한 뒤 같은 시나리오·대조군으로 다시 검증하는 재검증 루프, Secure Coding Agent 연계, 자동 패치는 별도 단계에서 설계한다. `VULNERABLE → SECURE`이고 정상 기능도 유지되면 완화로 기록하는 규칙, `INCONCLUSIVE`를 해결로 처리하지 않는 규칙도 그 단계에서 확정한다.

## 9. 구현 순서와 디렉터리 배치

### 9.1 `red_team/` 위치와 담당 주체 — Orchestrator 결정 필요 (임의 배정 금지)

CLAUDE.md §3·§6은 **정확히 12개 에이전트**를 정의하고, `generated/` 하위 디렉터리를 각 에이전트에 1:1로 고정 배정한다(`shared`→data, `api`→backend_api, `scanner`→rpi_scanner, `analyzer`→analysis, `guide`→guide, `chatbot`→chatbot, `frontend`→frontend, `tests`→tester). §5·§10은 "각 에이전트는 자신의 소유 디렉터리만 수정"하고 "다른 에이전트의 소유 디렉터리를 임의로 수정하는 것"을 금지한다.

**현재 규칙에는 레드티밍/보안 테스트 전용 소유자도, `red_team/` 디렉터리도 정의되어 있지 않다.** 따라서 이 설계서는 소유권을 임의로 확정하지 않는다. 아래는 Orchestrator가 결정해야 할 선택지다.

- **(A) 신규 13번째 에이전트 `red_team` 신설 + `generated/` 바깥 최상위 `red_team/` 디렉터리 소유.** `generated/`의 레이아웃이 12개 에이전트 계약에 묶여 있고, github_backup은 검증된 애플리케이션 소스만 push하므로, 애플리케이션 산출물이 아닌 레드티밍 도구는 `generated/` 밖(예: 저장소 최상위 `red_team/`)에 두는 편이 계약 훼손이 적다. (이 설계서의 잠정 권장안)
- **(B) 기존 `tester`의 소유 범위를 확장**해 `generated/tests/` 안 또는 그 옆에 레드티밍 모듈을 둔다. tester가 이미 `generated/tests/`를 소유하나, tester의 역할은 "구현 검증 테스트"로 정의되어 있어 레드티밍(공격 재현·판정·보고)과 성격이 다르다.

> **결정 필요 항목:** ① `red_team` 소유 주체(신규 에이전트 vs tester 확장), ② 디렉터리 경로(`generated/` 바깥 최상위 vs 내부), ③ github_backup의 push 대상 포함 여부. Orchestrator가 확정하기 전까지 이 설계서는 경로를 확정하지 않는다.
>
> **이 결정은 9.2 3단계(코드 작성) 착수 전에 내린다.** import 경로·테스트 위치가 여기 묶여 있어, 코드를 짠 뒤 옮기면 재작업이 크다.

### 9.2 구현 순서

1. 실제 FastAPI OpenAPI 스키마, 인증 dependency, DB 모델, CIDR 검증, `trigger_rpi_scan` 모의 지점 확인(0장에서 확인 완료).
2. 테스트 전용 A/B 사용자·기기 fixture와 정책(허용 목록) 파일 작성. `conftest.py`의 임시 DB·`auth_headers`·`signed_up_user`·`home_with_agent` fixture 패턴을 참고한다.
3. `PolicyGate`, `HttpExecutor`, `ResultValidator`로 6.1 타인 기기 조회 시나리오를 대조군 포함해 끝까지 구현.
4. 6.2 인증 없는 접근, 6.3 스캔 스코프 유도 시나리오를 같은 계약으로 추가.
5. JSON/Markdown 보고서와 동일 시나리오 재실행 명령을 추가. Codex에서 결과를 검토하고 허용된 시나리오를 수정·실행하는 절차 문서화.
6. OpenAPI 기반 공격 표면 추출 추가. 필요할 때 OpenAI API를 이용한 무인 가설·재계획을 별도 단계(과금 필요)로 구현.
7. 필요할 때만 입력 변형과 다단계 공격 연결을 확장.

**fixture 정리(teardown):** 테스트 준비 단계에서 만든 A/B 계정·기기·home은 `run_id`로 태그해 생성하고, 실행 종료 시 해당 `run_id`의 fixture만 정리한다. 이전 실행의 잔여 fixture는 만료 시간과 실행 상태를 확인한 뒤 정리해, 동시에 실행 중인 다른 테스트의 데이터를 삭제하지 않는다. 운영 DB가 아닌 테스트 전용 DB에서만 수행한다.

예상 디렉터리(경로 확정은 9.1의 Orchestrator 결정에 따름):

```text
red_team/                       # 최상위 위치는 9.1 (A)안 기준 잠정 표기 — 미확정
  config.py
  orchestrator.py
  discovery.py
  policy.py
  schemas.py
  planner.py
  # llm_client.py는 OpenAI API 확장 시에만 추가 (첫 버전에는 없음)
  executor.py
  validators.py
  reporter.py
  scenarios/
    idor_device_read.json
    anonymous_access.json
    scan_cross_user_idor.json
  tests/
    fixtures.py
    test_validators.py
    test_policy.py
```

## 10. 기존 테스트와의 차이 (중복 방지)

기존 `generated/tests/`의 테스트와 새 레드티밍 테스트는 **목적·산출물·소유자**가 다르다.

| 구분 | 기존 pytest (`generated/tests/`, tester 소유) | 새 Red Teaming Agent |
|---|---|---|
| `test_ownership.py` | 소유권 체인(User→Home→Device→…)이 404로 막히는지 **단정(assert)**. `data_db`를 직접 import해 자원을 seed | 같은 IDOR 불변식을 **공격/대조군 쌍으로 실행**하고 `VULNERABLE`/`SECURE`/`INCONCLUSIVE`로 **판정 + 증거·보고서 생성** |
| `test_security.py` | 소스 정적 검사(하드코딩 시크릿 없음), 에러 응답 내부정보 미노출 등 | 대상 아님(정적 검사는 tester 몫). 레드티밍은 실행형 접근 위반에 집중 |
| `test_scan.py` | 스캔 수명주기 + `validate_target_scope` **순수 함수 단위 테스트** | 6.3처럼 A가 **타인 home**에 스캔 시작을 시도해 `require_home` 404 차단을 공격/대조군으로 **판정**. 대조군 실행 시 모의 스캐너가 받은 `target_scope`(/24 유도)도 부가 관찰 |
| 산출물 | `generated/test_results.txt`(pass/fail) | JSON 결과 + Markdown 발견 보고서(증거·재현 절차·대조군 포함) |
| 재사용성 | 회귀 방지 | 같은 시나리오를 재검증에 재사용(후속 단계) |

**실제로 구현할 요소(이번 단계):**

- 다중 사용자·자원 시나리오 실행 (A/B 계정·기기·home fixture)
- 정상 동작 대조군(positive control) 선행 실행 및 결과 기록
- 증거 수집(요청 메서드·경로·상태·최소 응답 필드·모의 호출 인자·fixture 식별자)
- 규칙 기반 판정(`VULNERABLE`/`SECURE`/`INCONCLUSIVE`/`GENERATION_FAILED`/`BLOCKED_BY_POLICY`)
- JSON + Markdown 보고서 생성
- `PolicyGate`(허용 목록·범위 하드 중단), `run_id`·설정 해시 기록, fixture teardown

**이번 단계에서 구현하지 않는 요소:** 무인 LLM 호출(`llm_client.py`), 자동 패치, 패치 후 재검증 루프, Secure Coding Agent 연계, 입력 변형/다단계 공격.

> **테스트 성격 명시:** 이 레드티밍 테스트는 **순수 블랙박스가 아니다.** 테스트 DB에 fixture를 seed하고 `trigger_rpi_scan`을 monkeypatch로 대체하므로, HTTP 인터페이스로 공격을 실행하되 준비·격리는 내부 구조에 의존하는 **회색상자(gray-box) 실행형 검증**이다.

## 11. 검증과 발표 지표

첫 단계에서는 테스트 버전에서 알려진 취약점과 정상 방어 사례를 대상으로 동일한 fixture·시나리오를 실행한다. 정상 동작 대조군도 함께 기록한다. 수정 버전 비교는 코드 수정이 이뤄진 후(후속 단계)에 수행한다.

- **검출률:** 알려진 취약점 중 검증된 발견 수 / 주입한 취약점 수.
- **오탐률:** 취약점으로 보고한 건 중 실제 취약하지 않은 건 / 취약점으로 보고한 전체 건.
- **미확정률:** 판정 불가 건 / 실제 실행한 전체 시나리오. 생성 실패·정책 차단은 별도 집계.
- **재검증 통과율(후속 단계):** 수정 후 차단이 확인된 건 / 재검증 가능한 발견 건.
- 실행당 요청 수와 소요 시간도 기록한다. 단순 공격 성공률은 취약 버전의 검출과 수정 버전의 차단을 혼동하기 쉬우므로 각각 분리해 제시한다.

## 12. 연구 자료의 활용 범위

이전 검토에서 다룬 `Agentic AI Security & Autonomous Red-Teaming`은 지속적 검증과 실행 통제의 **개념적 배경**, `Red-Teaming LLM Multi-Agent Systems via Communication Attacks`는 에이전트 간 메시지 신뢰와 재계획의 **확장 참고**, `AutoSafeCoder`는 입력 생성·변형·실행 피드백의 **구현 참고**로 둔다. 이 문서는 해당 논문의 알고리즘을 그대로 재현했다는 주장을 하지 않는다. 정식 보고서에 인용할 때는 저자·연도·원문과 실험 수치를 다시 확인한다.

## 13. 코드 확인 후에도 남은 미확정 항목

- **`red_team/` 소유 주체·경로·github_backup 포함 여부** (9.1) — Orchestrator 결정 필요.
- 6.1 대조군에서 사용할 fixture 준비 경로: 기기는 HTTP(`POST /api/homes/{home_id}/devices`)로 생성 가능하나, `SecurityIssue`/`RiskAssessment` 등 더 깊은 자원은 HTTP 엔드포인트로 생성되지 않아(분석 파이프라인 경유) `data_db` 직접 seed가 필요할 수 있다. 6.1 기본 시나리오는 기기 조회까지만 다루므로 HTTP 생성으로 충분하다.
- 6.2에서 `GET /api/users/me` 외에 추가로 다룰 인증 필수 엔드포인트 집합.
- 6.3에서 스코프 유도(/24) 부가 관찰을 대조군 결과에 함께 기록할지, 별도 리포트 항목으로 분리할지.
- OpenAI API 확장을 선택할 경우 모델명, 예산, 프롬프트 버전 관리 방식(후속 단계).
