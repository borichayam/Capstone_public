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
