-- SafeHome database schema (data Agent, generated/shared/schema.sql)
--
-- 이 파일은 db.py의 init_db()가 실행하는 마이그레이션 원본이며,
-- models.py의 dataclass/Enum과 매핑된다(매핑 방식은 models.py 상단 docstring
-- 표와 data.md 4번 섹션 참고). init_db()는 스키마가 없을 때만 이 파일을
-- 실행하고 기존 데이터를 지우지 않는다.
--
-- Secret 원칙: 비밀번호는 해시만 저장(users.password_hash), Wi-Fi Key/API
-- Key/토큰/개인키는 어떤 테이블에도 평문 컬럼으로 두지 않는다
-- (RPI_INTERNAL_TOKEN, BACKUP_ENCRYPTION_KEY 등은 환경변수로만 다룸).

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    timezone        TEXT NOT NULL DEFAULT 'Asia/Seoul',
    deleted_at      TIMESTAMP,              -- soft delete (회원탈퇴), NULL이면 활성 계정
    created_at      TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token           TEXT PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id),
    expires_at      TIMESTAMP NOT NULL,
    used            BOOLEAN NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS notification_settings (
    user_id                      INTEGER PRIMARY KEY REFERENCES users(id),
    notify_high_risk_found       BOOLEAN NOT NULL DEFAULT 1,
    notify_new_device            BOOLEAN NOT NULL DEFAULT 1,
    notify_scan_completed        BOOLEAN NOT NULL DEFAULT 1,
    notify_rpi_agent_status          BOOLEAN NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS homes (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_user_id            INTEGER NOT NULL REFERENCES users(id),
    name                     TEXT NOT NULL,
    active_probing_consent   BOOLEAN NOT NULL DEFAULT 0,  -- 능동 인증 시도(로그인 시도 등) 허용 여부
    rpi_ip_address           TEXT,                        -- 사용자가 Settings에서 직접 입력하는 RPi IP
                                                            -- (nullable; plan.md 8-2 하이브리드 방식).
                                                            -- backend_api가 이 값을 주기적으로 폴링해
                                                            -- rpi_agent_status를 갱신한다. Wi-Fi Key/토큰
                                                            -- 같은 Secret이 아니라 사용자 네트워크 설정값이다.
    created_at               TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    home_id         INTEGER NOT NULL REFERENCES homes(id),
    ip              TEXT NOT NULL,
    mac             TEXT,
    hostname        TEXT,
    device_type     TEXT NOT NULL,
    vendor          TEXT,                   -- analysis가 식별 후 기록 (models.py 5-1 참고)
    model           TEXT,
    firmware_version TEXT,
    display_name    TEXT,                   -- 사용자가 수정 가능한 이름, 원본 식별값과 분리
    first_seen_at   TIMESTAMP NOT NULL,
    last_seen_at    TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    scan_id           TEXT PRIMARY KEY,
    home_id           INTEGER NOT NULL REFERENCES homes(id),
    requested_by      INTEGER NOT NULL REFERENCES users(id),
    target_scope      TEXT NOT NULL,          -- 예: "192.168.4.0/24"
    status            TEXT NOT NULL,
    stage             TEXT,                   -- 진행 중 세부 단계(선택) — data.md 5-2번 섹션 참고
    consent_snapshot  BOOLEAN NOT NULL,       -- 요청 시점 homes.active_probing_consent 스냅샷
    error             TEXT,
    created_at        TIMESTAMP NOT NULL,
    started_at        TIMESTAMP,
    finished_at       TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scan_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL REFERENCES scan_jobs(scan_id),
    device_id       INTEGER NOT NULL REFERENCES devices(id),
    raw_deviceinfo  TEXT NOT NULL,          -- JSON 직렬화된 DeviceInfo (rpi_scanner 산출물)
    scanned_at      TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS cve_cache (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    cpe_keyword     TEXT NOT NULL,
    cve_data        TEXT NOT NULL,          -- JSON 직렬화된 CVEInfo 목록
    cached_at       TIMESTAMP NOT NULL,
    expires_at      TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS mac_oui_cache (
    mac_prefix      TEXT PRIMARY KEY,       -- MAC 앞 6자리(OUI)
    vendor_name     TEXT,                   -- 조회 실패 시 NULL 허용
    looked_up_at    TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS risk_items (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_result_id        INTEGER NOT NULL REFERENCES scan_results(id),
    item_number           INTEGER NOT NULL,     -- 1~8
    raw_value             REAL NOT NULL,        -- 0 | 0.5 | 1
    confidence            TEXT NOT NULL,
    scoring_rule_version  TEXT NOT NULL,
    computed_at           TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS risk_assessments (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id                INTEGER NOT NULL REFERENCES devices(id),
    scan_result_id           INTEGER NOT NULL REFERENCES scan_results(id),
    risk_score               REAL NOT NULL,
    risk_level               TEXT NOT NULL,
    risk_calculation_version TEXT NOT NULL,
    assessed_at              TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS security_issues (
    id                  TEXT PRIMARY KEY,        -- 예: "CONFIG-0021"
    device_id           INTEGER NOT NULL REFERENCES devices(id),
    scan_result_id      INTEGER NOT NULL REFERENCES scan_results(id),
    item_number         INTEGER NOT NULL,        -- 1~8
    title               TEXT NOT NULL,
    severity            TEXT NOT NULL,
    confidence          TEXT NOT NULL,
    description         TEXT NOT NULL,
    possible_impacts    TEXT NOT NULL,           -- JSON 배열
    evidence            TEXT NOT NULL,
    detection_method    TEXT,
    affected_port       INTEGER,
    affected_service    TEXT,
    detected_at         TIMESTAMP NOT NULL,
    status              TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS action_steps (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    issue_id            TEXT NOT NULL REFERENCES security_issues(id),
    step_order          INTEGER NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL,
    estimated_minutes   INTEGER,
    difficulty          TEXT,
    priority            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS step_progress (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    step_id         INTEGER NOT NULL REFERENCES action_steps(id),
    user_id         INTEGER NOT NULL REFERENCES users(id),
    completed       BOOLEAN NOT NULL DEFAULT 0,  -- 사용자 자가보고 — 검증된 해결과 다름
    completed_at    TIMESTAMP,
    UNIQUE(step_id, user_id)
);

CREATE TABLE IF NOT EXISTS issue_resolutions (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    issue_id                  TEXT NOT NULL REFERENCES security_issues(id),
    verified_scan_result_id   INTEGER REFERENCES scan_results(id),  -- 재검사로 검증한 스캔
    resolved                  BOOLEAN NOT NULL,
    resolved_at               TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id             INTEGER NOT NULL REFERENCES users(id),
    home_id             INTEGER REFERENCES homes(id),
    type                TEXT NOT NULL,        -- HIGH_RISK_FOUND | NEW_DEVICE | SCAN_COMPLETED | SCAN_FAILED
    message             TEXT NOT NULL,
    related_entity_id   TEXT,                 -- 알림이 가리키는 device_id/scan_id/issue_id 등
    is_read             BOOLEAN NOT NULL DEFAULT 0,
    created_at          TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS rpi_agent_status (
    home_id             INTEGER PRIMARY KEY REFERENCES homes(id),
    ip_address          TEXT,
    last_heartbeat_at   TIMESTAMP,
    agent_version       TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER REFERENCES users(id),
    action_type     TEXT NOT NULL,   -- ACCOUNT_DELETED | AGENT_TOKEN_ROTATED | SCORING_RULE_CHANGED 등
    detail          TEXT,
    created_at      TIMESTAMP NOT NULL
);

-- 최소 인덱스 (data.md 4번 섹션)
CREATE INDEX IF NOT EXISTS idx_devices_home_id ON devices(home_id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_home_id ON scan_jobs(home_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_risk_items_scan_result_id ON risk_items(scan_result_id);
CREATE INDEX IF NOT EXISTS idx_risk_assessments_device_id ON risk_assessments(device_id);
CREATE INDEX IF NOT EXISTS idx_security_issues_device_id ON security_issues(device_id);
CREATE INDEX IF NOT EXISTS idx_security_issues_scan_result_id ON security_issues(scan_result_id);
CREATE INDEX IF NOT EXISTS idx_action_steps_issue_id ON action_steps(issue_id);
CREATE INDEX IF NOT EXISTS idx_step_progress_step_id ON step_progress(step_id);
CREATE INDEX IF NOT EXISTS idx_notifications_user_id ON notifications(user_id);
