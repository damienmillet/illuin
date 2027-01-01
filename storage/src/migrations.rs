//! SQL migrations for the SQLite backend.

/// Migration 1: Initial schema.
pub const MIGRATION_1: &str = r#"
CREATE TABLE IF NOT EXISTS monitors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    monitor_type TEXT NOT NULL,
    config_json TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 60,
    timeout_seconds INTEGER NOT NULL DEFAULT 30,
    retries INTEGER NOT NULL DEFAULT 3,
    enabled INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'up',
    group_name TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    success INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    error TEXT,
    cause TEXT,
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_checks_monitor_timestamp
    ON checks(monitor_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    cause TEXT NOT NULL,
    message TEXT NOT NULL,
    started_at TEXT NOT NULL,
    resolved_at TEXT,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    notifications_sent INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_incidents_monitor
    ON incidents(monitor_id, started_at DESC);

CREATE TABLE IF NOT EXISTS status_pages (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    description TEXT,
    public INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS status_page_monitors (
    status_page_id TEXT NOT NULL REFERENCES status_pages(id) ON DELETE CASCADE,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    display_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (status_page_id, monitor_id)
);
"#;

pub const MIGRATION_2: &str = r#"
CREATE TABLE IF NOT EXISTS push_tokens (
    monitor_id TEXT PRIMARY KEY REFERENCES monitors(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_heartbeat_at TEXT
);
"#;

pub const MIGRATION_3: &str = r#"
CREATE TABLE IF NOT EXISTS hourly_aggregates (
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    hour_start TEXT NOT NULL,
    total_checks INTEGER NOT NULL,
    successful_checks INTEGER NOT NULL,
    downtime_seconds INTEGER NOT NULL,
    latency_sample_count INTEGER NOT NULL,
    latency_average_ms INTEGER,
    PRIMARY KEY (monitor_id, hour_start)
);

CREATE INDEX IF NOT EXISTS idx_hourly_aggregates_hour
ON hourly_aggregates(hour_start);
"#;

pub const MIGRATION_4: &str = r#"
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    monitor_id TEXT REFERENCES monitors(id) ON DELETE CASCADE,
    group_name TEXT,
    start TEXT NOT NULL,
    end TEXT NOT NULL,
    recurrence TEXT NOT NULL,
    timezone TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_maintenance_windows_monitor
ON maintenance_windows(monitor_id);

CREATE INDEX IF NOT EXISTS idx_maintenance_windows_group
ON maintenance_windows(group_name);

CREATE TABLE IF NOT EXISTS maintenance_states (
    monitor_id TEXT PRIMARY KEY REFERENCES monitors(id) ON DELETE CASCADE,
    window_id TEXT NOT NULL,
    previous_state TEXT NOT NULL
);
"#;

pub const MIGRATION_5: &str = r#"
CREATE TABLE IF NOT EXISTS notification_deliveries (
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    channel_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    last_attempt_at TEXT NOT NULL,
    send_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (incident_id, channel_key, kind)
);
"#;

pub const MIGRATION_6: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user
    ON sessions(user_id);
"#;

pub const MIGRATION_7: &str = r#"
CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scope TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_hash
ON api_tokens(token_hash);
"#;

pub const MIGRATION_8: &str = r#"
UPDATE users
SET role = 'viewer'
WHERE role NOT IN ('owner', 'admin', 'viewer');

UPDATE users
SET role = 'owner'
WHERE id = (
    SELECT id FROM users ORDER BY created_at, id LIMIT 1
)
AND NOT EXISTS (SELECT 1 FROM users WHERE role = 'owner');
"#;

pub const MIGRATION_9: &str = r#"
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

/// All migrations in order.
pub const MIGRATIONS: &[&str] = &[
    MIGRATION_1,
    MIGRATION_2,
    MIGRATION_3,
    MIGRATION_4,
    MIGRATION_5,
    MIGRATION_6,
    MIGRATION_7,
    MIGRATION_8,
    MIGRATION_9,
];
