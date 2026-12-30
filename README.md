# SafeHome: 가정용 IoT 보안 점검 서비스

<img src="mascot_exports/homemungchi_welcome_normal_idle.png" alt="SafeHome 마스코트 홈뭉치" width="140">

집 안의 IoT 기기를 찾아 보안 위험을 분석하고, 사용자가 직접 조치한 뒤 재검사로 해결 여부까지 확인하는 캡스톤 프로젝트입니다.

> 레드티밍과 시큐어 코딩 결과가 포함된 최신 코드는 [`integration`](https://github.com/borichayam/Capstone_public/tree/integration) 브랜치에 있습니다. 아래 설명과 실행 방법은 이 브랜치를 기준으로 합니다.

## 1. 문제 정의

가정에는 카메라, 공유기, 스마트 플러그 같은 기기가 늘고 있지만, 사용자는 다음을 알기 어렵습니다.

- 우리 집 네트워크에 어떤 기기가 연결되어 있는지
- 어떤 기기가 왜 위험한지
- 무엇부터 어떻게 고쳐야 하는지, 고친 뒤 정말 해결되었는지

SafeHome은 취약점 목록만 보여 주지 않고 **탐색 → 분석 → 가이드 → 조치 → 재검사**를 한 흐름으로 잇습니다. 사용자의 "조치 완료" 표시와 재검사로 확인된 "해결"은 서로 다른 상태로 관리합니다.

## 2. 주요 기능

| 기능 | 내용 |
|---|---|
| 기기 탐색 | 라즈베리파이가 nmap으로 기기, 주요 포트, 서비스, TLS 정보를 수집 |
| 위험 분석 | 통신 프로토콜, 불필요한 포트, 인증정보, TLS 버전, 인증서, CVE/CVSS, 업데이트, EOL의 8개 항목을 평가하고 NVD에서 CVE를 조회 |
| 가이드와 액션 플랜 | 발견된 문제별로 위험한 이유와 조치 단계를 규칙 기반으로 제공(LLM 미사용) |
| 재검사 | 문제가 다시 탐지되지 않을 때만 해결로 처리 |
| 보안 도우미 챗봇 | 선택한 기기, 문제, 조치 단계의 문맥으로 질문에 답변(OpenAI API, SSE 스트리밍) |

## 3. 구조

```mermaid
flowchart LR
    U[사용자] --> F[Frontend<br/>Next.js]
    F -->|REST / SSE| B[Backend API<br/>FastAPI]
    B -->|스캔 요청| R[RPi Scanner<br/>FastAPI + nmap]
    R -->|결과 JSON| B
    R -.->|탐색| D[가정 내 IoT 기기]
    B --> A[Analysis<br/>8개 항목, CVE]
    B --> G[Guide<br/>액션 플랜]
    B --> C[Chatbot]
    B --> DB[(SQLite)]
```

스캔은 별도 호스트인 라즈베리파이만 수행합니다. 백엔드와 라즈베리파이는 JSON/HTTP로만 통신합니다.

```text
generated/
├── frontend/       화면 (Next.js 15, React 19, TypeScript)
├── api/            REST API, 인증, 소유권 검증, 스캔 상태 관리
├── scanner/        라즈베리파이에서 실행하는 스캔 에이전트
├── analyzer/       CVE 매칭, 위험도 계산
├── guide/          보안 가이드와 액션 플랜
├── chatbot/        LLM 챗봇
├── shared/         도메인 모델, DB, 암호화 백업
├── secure_coding/  시큐어 코딩 점검 결과 (integration)
└── tests/          애플리케이션 테스트
red_team/           격리 환경 레드티밍 도구 (integration)
security/           보안 검증 절차 문서 (integration)
.claude/agents/     역할별 AI 코딩 에이전트 지침
```

## 4. 실행 방법

필요한 것: Python 3, Node.js. 실제 스캔에는 nmap이 설치된 라즈베리파이가 추가로 필요합니다. Python 명령은 모두 저장소 루트에서 실행합니다.

### 백엔드

```bash
git clone -b integration https://github.com/borichayam/Capstone_public.git
cd Capstone_public
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r generated/api/requirements.txt

export JWT_SECRET="<임의의 긴 문자열>"          # PowerShell: $env:JWT_SECRET="..."
export RPI_INTERNAL_TOKEN="<임의의 긴 문자열>"
export OPENAI_API_KEY="<선택: 챗봇을 쓸 때만>"
uvicorn generated.api.main:app --host 0.0.0.0 --port 8000
```

API 문서는 `http://localhost:8000/docs`에서 볼 수 있습니다. 키와 토큰은 환경 변수로만 넣고 저장소에 커밋하지 않습니다.

### 프론트엔드

```bash
cd generated/frontend
npm ci
npm run dev                        # http://localhost:3000
```

백엔드 주소가 다르면 `NEXT_PUBLIC_API_BASE_URL`로 지정합니다.

### 라즈베리파이 스캐너

라즈베리파이에도 저장소를 받고 루트에서 실행합니다. OS 탐지(`nmap -O`)에는 root 권한이 필요합니다.

```bash
sudo apt install nmap
python3 -m venv .venv
.venv/bin/pip install -r generated/scanner/requirements.txt

sudo RPI_INTERNAL_TOKEN="<백엔드와 같은 값>" \
     FASTAPI_BASE_URL="http://<백엔드 IP>:8000" \
     RPI_IOT_INTERFACE="wlan0" \
     .venv/bin/python -m uvicorn generated.scanner.agent_server:app --host 0.0.0.0 --port 8088
```

그다음 웹 설정 화면에 라즈베리파이의 IP를 등록하고 스캔을 시작합니다. **본인이 소유하거나 허가받은 네트워크만 검사하세요.**

### 테스트와 레드티밍

```bash
pip install pytest pytest-asyncio -r generated/scanner/requirements.txt
python -m pytest generated/tests/
python -m red_team --no-approval-prompt
```

레드티밍 도구는 임시 DB와 앱 내부 테스트 환경만 사용하며 실제 네트워크로 공격 요청을 보내지 않습니다. 보고서는 Git에서 제외된 `red_team/reports/`에 저장됩니다.

## 5. 보안 검증

**레드티밍.** 코드에서 API 경로를 찾아 위협 가설과 시나리오를 만들고, 승인된 대상만 격리 환경에서 실행합니다. 정상 요청이 성공하는지 먼저 확인한 뒤, 다른 사용자의 자원 조회(IDOR)나 비로그인 접근이 차단되는지 비교합니다.

**시큐어 코딩.** 코드 변경분을 CWE 기준으로 점검하고 `발견 → 수정 → 회귀 테스트 → 재점검` 순서로 처리합니다. 점검 역할과 수정 역할을 분리해, 점검 도구가 코드를 직접 고치지 않게 했습니다.

## 6. 결과

`integration` 브랜치 기준입니다(2026-12-31 재실행).

| 검증 | 결과 |
|---|---|
| 애플리케이션 테스트 | 220개 모두 통과 |
| 프론트엔드 타입 검사와 빌드 | 통과 |
| 레드티밍 시나리오 | 실행한 16개 모두 접근 차단 등 기대 동작 확인 |
| 레드티밍 도구 자체 테스트 | 79개 중 73개 통과, 6개 실패 |
| 시큐어 코딩 점검(2026-10-27) | High 1건 수정 완료, 남은 High/Critical 0건 |

- 실패한 6개는 실행 가능한 시나리오 수를 이전 값으로 기대하는 테스트입니다. 보안 수정으로 코드가 바뀌면서 시나리오 1개가 재승인 대기 상태가 되었습니다.
- 레드티밍 결과는 실행한 시나리오에 한정되며 서비스 전체가 안전하다는 뜻은 아닙니다.

### 한계와 다음 과제

- 재승인 대기 시나리오를 다시 검증하고, 아직 실행하지 못한 상태 변경 API로 레드티밍 범위 확대
- 시큐어 코딩 점검에 정적 분석 도구(Bandit, Semgrep, Gitleaks) 추가
- 브라우저 화면부터 실제 스캔까지 잇는 자동화된 종단 간 테스트 추가
- 비밀번호 재설정 이메일 발송 연동

## 7. 역할

2인 팀 프로젝트입니다.

| 담당 | 역할 |
|---|---|
| [borichayam](https://github.com/borichayam) | 레드티밍, 시큐어 코딩, 전체 기능 개발(공동) |
| 팀원 | 전체 기능 개발(공동) |
