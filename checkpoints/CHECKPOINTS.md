# SafeHome Checkpoints

Orchestrator가 관리하는 유일한 기록. 개별 Agent는 여기에 쓰지 않는다.

| checkpoint_id | phase | agent | timestamp | git_commit | status |
|---|---|---|---|---|---|
| CP-001 | setup | orchestrator | 2026-09-08T00:00:00+09:00 | 09ace1a | ok — .claude/agents/ 경로 정리, AGENTS.md 이름 정정, reviewer.md 채움, git init |
| CP-002 | planner | planner | 2026-09-08T00:00:00+09:00 | 5b3ef37 | ok — plan.md/acceptance_criteria.md/spec_mapping.md 생성, UNRESOLVED 5건 기록 |
| CP-003 | data | data | 2026-09-08T00:00:00+09:00 | 13a255c | ok — models.py/db.py/schema.sql/backup.py, py_compile+runtime smoke test 통과 |
| CP-004 | backend_api | backend_api | 2026-09-08T00:00:00+09:00 | e5e029a | ok — 11 router 구현, openapi.json 28 paths, TestClient 스모크 통과. gap: users.name 컬럼 없음(reviewer/debugger 루프로 이관) |
| CP-005 | rpi_scanner | rpi_scanner | 2026-09-08T00:00:00+09:00 | e1e3cea | ok — 실제 RPi(10.207.19.141)에 배포, 실제 스캔으로 기기 2대 발견 확인. agent_server.py는 :8088에서 계속 실행 중 |
| CP-006 | analysis | analysis | 2026-09-08T00:00:00+09:00 | 4282c3e | ok — 실제 스캔 데이터로 검증(NVD/OUI 실조회), draft-v1 가중치 Orchestrator 승인(plan.md 8-3 해결) |
| CP-007 | guide | guide | 2026-09-10T00:00:00+09:00 | cc60cd0 | ok — 8항목 규칙 기반 Action Plan, HTTPS 근본원인 그룹화(1/4/5), Generic Guide fallback. py_compile 통과, backend_api dependencies.py 시그니처와 frontend ActionPlan DTO 호환 확인, 계약 변경 없음 |
| CP-008 | chatbot | chatbot, orchestrator | 2026-09-10T00:00:00+09:00 | 037879a | ok — plan.md 8-5(LLM Provider) Orchestrator+사용자 확정(OpenAI gpt-4o-mini) 후 진행. Device/General Context 격리, 세션메모리 히스토리, SSE 스트리밍(frontend lib/api.ts 실제 계약에 맞춤, chatbot.md §9 예시와 다름을 문서화). Mock 스트리밍 라운드트립 검증. backend_api requirements.txt에 openai 의존성 병합(orchestrator, 프로세스 내 import 필요) |
| CP-009 | frontend | frontend | 2026-09-10T00:00:00+09:00 | 4c6520b | ok — uiux 전 화면(Auth~Notifications) Next.js로 이식, backend_api/guide/chatbot 계약에 연동. active_probing_consent 토글 추가(8-8). no-explicit-any 6건 및 ScanPage 이력 무한로딩 버그 수정. `npm run typecheck`/`npm run build` 통과 확인 |
| CP-010 | tester | tester, orchestrator | 2026-09-10T00:00:00+09:00 | 5c5d019 | ok — pytest 142 passed / 0 failed / 0 error, frontend typecheck+build 재확인. tester.md §7 예시 가중치표가 실제 승인된 draft-v1(plan.md 8-3)과 다른 걸 tester가 보고 → Orchestrator가 tester.md를 실제 승인값으로 수정. Final Gate 나머지 항목(reviewer/secret/checkpoint 정리)은 미완 |
| CP-011 | reviewer(1차) | reviewer | 2026-09-10T00:00:00+09:00 | (review_report.md만, 코드 변경 없음) | NEEDS_FIXES — `rpi_agent_status.ip_address`를 채우는 운영 코드 경로 부재로 실제 스캔이 항상 409. 담당 backend_api(근본원인은 data의 homes 스키마에 IP 저장 칸 자체가 없었던 것). Orchestrator+사용자가 직접 라이브 확인(RPi `/health` 200, 그러나 scan 트리거 시 409)으로 재현 후 해결 방식 확정 |
| CP-012 | fix(8-2) | data→backend_api→frontend→tester | 2026-09-10T00:00:00+09:00 | 746bfc8, ca40a1e, 7348e91, 9e5e421 | ok — 하이브리드 해결: Settings에서 RPi IP 입력(homes.rpi_ip_address, data) + backend polling 백그라운드 태스크(backend_api) + Settings UI(frontend). Orchestrator가 실제 RPi(10.207.19.141) 대상으로 라이브 검증: PATCH로 IP 설정 → 30초 후 agent-status online=true 자동 전환 → 스캔 트리거가 실제 RPi까지 도달(RPi가 dev 토큰 불일치로 401, 예상된 정상 동작 — 실제 배포 토큰과 dev placeholder가 다름). 여파로 깨진 테스트 1건(HomeResponse 필드셋)을 tester가 수정, 142/142 재확인 |
| CP-013 | reviewer(2차) | reviewer | 2026-09-10T00:00:00+09:00 | 269e3ff | **APPROVED** — CP-012 수정이 CP-011 지적을 실제로 해소했고 새 경계/계약 위반 없음을 diff 기준 재검증(polling 태스크 lifespan 정리, ownership 검증 순서, 전역조회 함수가 사용자 라우터에 안 쓰임, test 수정이 약화 아닌 정당한 계약 반영). 참고(비차단): scratch_*.txt 여전히 untracked, github_backup 전 정리 필요 |
