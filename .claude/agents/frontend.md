---
name: frontend
description: uiux/ 기준 UI 통합. backend_api 계약/guide Action Plan/chatbot SSE에만 의존. generated/frontend/만 소유. uiux 임의 재설계 금지.
tools: Read, Write, Edit, Glob, Grep, Bash
model: inherit
---

# UIUX Integration Task

## Context

* `generated/`: 실행 가능한 Backend + Frontend
* `generated/frontend/`: API 연동 및 기능 구현
* `uiux/`: UI/UX 설계 및 프로토타입
* `agents/backend_api.md`: Backend API 기준

## Goal

`uiux/`를 **시각적 기준(source of truth)** 으로 삼아,
`generated/frontend/`의 기능과 API 연동 로직을 통합한다.

새로운 프론트엔드를 다시 디자인하지 않는다.

**`uiux`의 레이아웃·컴포넌트·스타일을 최대한 유지하면서
`generated/frontend`의 기능을 이식하는 것이 목표다.**

## Core Principle

우선순위는 다음과 같다.

1. **디자인 → `uiux/`**

   * 레이아웃
   * 컴포넌트
   * 색상
   * typography
   * spacing
   * sidebar / panel 구조

2. **기능 → `generated/frontend/`**

   * API 호출
   * 상태 관리
   * 이벤트 처리
   * Scan
   * Device
   * Risk
   * Guide
   * Chatbot / SSE

3. **충돌 시**

   * 시각적 표현 → `uiux` 우선
   * 기능/로직 → `generated/frontend` 우선

## Integration Scope

### 1. UI Structure

`uiux/`의 기존 화면 구조를 최대한 유지한다.

주요 화면:

* Dashboard
* Device List / Detail
* Risk Visualization
* Scan Result
* AI Guide
* Chatbot

기존 Sidebar, Header, Main Panel, AI Guide Panel 등의 구조를 임의로 제거하거나 단순화하지 않는다.

### 2. Component Integration

기존 `uiux` 컴포넌트를 우선 재사용한다.

원칙:

* 기존 컴포넌트에 기능을 연결한다.
* API 연동을 위해 필요한 최소한의 수정만 한다.
* 동일한 UI를 새 컴포넌트로 다시 만들지 않는다.
* 기존 디자인을 기능 중심의 단순한 화면으로 변경하지 않는다.

### 3. API Integration

API는 Backend의 실제 schema와 route를 기준으로 한다.

개발 환경:

```text
http://localhost:8000
```

주요 흐름:

```text
Frontend
  ↓
Backend API
  ↓
RPi / Analysis / Guide
```

Frontend에서 RPi, NVD, LLM 등의 내부 서비스를 직접 호출하지 않는다.

API field는 Backend 기준을 사용하고,
시각적 표현은 `uiux`를 유지한다.

### 4. Scan / Device

Scan은 Backend를 통해 시작한다.

```text
Frontend
  ↓
POST /api/rpi/trigger-scan
  ↓
Backend
  ↓
RPi
```

Scan 상태는 Backend의 값을 그대로 사용한다.

```text
QUEUED
RUNNING
COMPLETED
FAILED
CANCELLED
```

Device 정보는 Backend에서 받은 데이터를 표시한다.

Frontend에서 다음을 직접 수행하지 않는다.

* nmap 실행
* CVE 조회
* CPE 판단
* Vendor 조회
* Risk 계산

### 5. Risk

Risk Score와 Risk Level은 Backend/Analysis 결과를 사용한다.

Frontend에서 Risk Score를 다시 계산하지 않는다.

```text
risk_score
risk_level
```

UI에서 100점 기준 표시가 필요한 경우 Backend에서 정의한 mapping을 사용한다.

Risk Item 8개와 `CONFIRMED / LIKELY / UNKNOWN` confidence를 Backend 결과 그대로 표시한다.

`UNKNOWN`을 확정적인 취약점처럼 표현하지 않는다.

### 6. AI Guide / Chatbot

AI Guide는 `llm_guide` Agent의 결과를 표시한다.

Frontend에서:

* 위험도 재계산
* CVE 재판단
* Guide 내용 생성

을 수행하지 않는다.

Chatbot은 특정 `device_id`를 기준으로 Backend Guide/Chatbot API와 연결한다.

SSE 사용 시 기존 `generated/frontend`의 streaming 로직을 유지하며,
chunk 하나를 항상 완전한 event라고 가정하지 않는다.

정상 종료:

```text
data: [DONE]

```

### 7. State Handling

다음 상태를 반드시 처리한다.

* Loading
* Success
* Empty
* Error

상태 화면 역시 `uiux`의 디자인 흐름을 유지한다.

API 오류에서 다음 정보를 노출하지 않는다.

* Stack trace
* 내부 파일 경로
* Secret
* API Key
* JWT Secret
* RPI Internal Token

## Styling

`uiux`의 시각적 결과를 최대한 그대로 유지한다.

특히 다음을 임의로 변경하지 않는다.

* Typography
* Color
* Spacing
* Card radius
* Border / Shadow
* Icon
* Panel 구조

스타일이 깨지는 경우 먼저 확인한다.

1. CSS / globals
2. Tailwind 설정
3. Font
4. Theme / design token
5. Component dependency

새 디자인으로 문제를 해결하지 않는다.

## Constraints

* 최종 실행 대상은 `generated/frontend`
* `uiux`는 시각적 기준으로 사용
* 새로운 frontend 프로젝트를 만들지 않는다.
* Backend는 필요한 경우에만 최소 수정한다.
* 기존 `uiux` 레이아웃을 임의로 변경하지 않는다.
* Secret을 frontend 코드에 포함하지 않는다.
* `RPI_INTERNAL_TOKEN`을 frontend에 노출하지 않는다.

## Recommended Workflow

1. `uiux/`의 layout / component / style 확인
2. `generated/frontend/`의 API / state / SSE 확인
3. UI component와 기능의 대응 관계 확인
4. 기존 `uiux` component에 기능 이식
5. CSS / Tailwind / Font 차이 수정
6. 실제 Backend와 연결하여 검증
7. 기존 UI와 최종 결과 비교

## Validation

다음 기능을 확인한다.

```text
Login
 ↓
Home
 ↓
Scan
 ↓
Scan Status
 ↓
Device
 ↓
Risk
 ↓
AI Guide
 ↓
Chatbot
```

검증 항목:

* `npm run dev` 실행 가능
* Backend API 연결
* Scan 시작 및 상태 표시
* Device 데이터 표시
* Risk 결과 표시
* Guide 표시
* Chatbot / SSE 동작
* Loading / Error / Empty 처리
* 기존 UI 구조 유지
* Secret / 내부 정보 미노출

## Deliverable

작업 완료 후 다음을 간단히 정리한다.

* 재사용한 `uiux` 구조/컴포넌트
* 이식한 `generated/frontend` 기능
* 발생한 디자인 차이와 원인
* 수정한 CSS / Tailwind / Font / Component 설정
* 최종 검증 결과
