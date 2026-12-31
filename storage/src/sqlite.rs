//! SQLite storage backend (WAL mode).
//!
//! Uses tokio-rusqlite for async access. All operations are executed
//! sequentially on a single connection task to avoid concurrent write issues.

use crate::migrations::MIGRATIONS;
use crate::trait_def::Storage;
use async_trait::async_trait;
use illuin_core::{
    CheckDetails, CheckResult, Incident, IncidentCause, Monitor, MonitorConfig, MonitorState,
    MonitorType, UptimeSummary, User, UserRole,
};
use std::path::Path;
use std::str::FromStr;
use tokio_rusqlite::Connection;
use uuid::Uuid;

/// SQLite storage backend.
///
/// Uses tokio-rusqlite which manages a single background thread for all
/// database operations, ensuring serialized writes.
#[derive(Clone)]
pub struct SqliteStorage {
    conn: Connection,
}

fn serde_err<E: std::error::Error + Send + Sync + 'static>(e: E) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
}

impl SqliteStorage {
    /// Create a new SQLite storage at the given path.
    pub async fn new<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let conn = Connection::open(path).await?;

        conn.call(|conn| {
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "foreign_keys", "ON")?;
            conn.busy_timeout(std::time::Duration::from_secs(5))?;
            Ok(())
        })
        .await?;

        Ok(Self { conn })
    }

    /// Create an in-memory SQLite storage (for testing).
    pub async fn new_in_memory() -> anyhow::Result<Self> {
        Self::new(":memory:").await
    }
}

#[async_trait]
impl Storage for SqliteStorage {
    async fn migrate(&self) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                for migration in MIGRATIONS {
                    conn.execute_batch(migration)?;
                }
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn create_monitor(&self, monitor: &Monitor) -> anyhow::Result<()> {
        let monitor = monitor.clone();
        self.conn
            .call(move |conn| {
                let config_json = serde_json::to_string(&monitor.config).map_err(serde_err)?;
                let tags_json = serde_json::to_string(&monitor.tags).map_err(serde_err)?;
                conn.execute(
                    "INSERT INTO monitors (id, name, monitor_type, config_json, interval_seconds, timeout_seconds, retries, enabled, group_name, tags_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    rusqlite::params![
                        monitor.id.to_string(),
                        monitor.name,
                        monitor.monitor_type.to_string(),
                        config_json,
                        monitor.interval_seconds as i64,
                        monitor.timeout_seconds as i64,
                        monitor.retries as i64,
                        if monitor.enabled { 1i64 } else { 0i64 },
                        monitor.group,
                        tags_json,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn get_monitor(&self, id: Uuid) -> anyhow::Result<Option<Monitor>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, name, monitor_type, config_json, interval_seconds, timeout_seconds, retries, enabled, group_name, tags_json FROM monitors WHERE id = ?1",
                )?;
                let mut rows = stmt.query(rusqlite::params![id.to_string()])?;
                if let Some(row) = rows.next()? {
                    Ok(Some(row_to_monitor(row)?))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    async fn list_monitors(&self) -> anyhow::Result<Vec<Monitor>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, name, monitor_type, config_json, interval_seconds, timeout_seconds, retries, enabled, group_name, tags_json FROM monitors ORDER BY name",
                )?;
                let rows: Vec<Monitor> = stmt
                    .query_map([], row_to_monitor)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    async fn get_monitor_state(&self, id: Uuid) -> anyhow::Result<Option<MonitorState>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare("SELECT state FROM monitors WHERE id = ?1")?;
                let mut rows = stmt.query(rusqlite::params![id.to_string()])?;
                if let Some(row) = rows.next()? {
                    let state: String = row.get(0)?;
                    let state = match state.as_str() {
                        "up" => MonitorState::Up,
                        "down" => MonitorState::Down,
                        "degraded" => MonitorState::Degraded,
                        "maintenance" => MonitorState::Maintenance,
                        _ => MonitorState::Up,
                    };
                    Ok(Some(state))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    async fn update_monitor(&self, monitor: &Monitor) -> anyhow::Result<()> {
        let monitor = monitor.clone();
        self.conn
            .call(move |conn| {
                let config_json = serde_json::to_string(&monitor.config).map_err(serde_err)?;
                let tags_json = serde_json::to_string(&monitor.tags).map_err(serde_err)?;
                conn.execute(
                    "UPDATE monitors SET name = ?2, monitor_type = ?3, config_json = ?4, interval_seconds = ?5, timeout_seconds = ?6, retries = ?7, enabled = ?8, group_name = ?9, tags_json = ?10, updated_at = datetime('now') WHERE id = ?1",
                    rusqlite::params![
                        monitor.id.to_string(),
                        monitor.name,
                        monitor.monitor_type.to_string(),
                        config_json,
                        monitor.interval_seconds as i64,
                        monitor.timeout_seconds as i64,
                        monitor.retries as i64,
                        if monitor.enabled { 1i64 } else { 0i64 },
                        monitor.group,
                        tags_json,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn delete_monitor(&self, id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "DELETE FROM monitors WHERE id = ?1",
                    rusqlite::params![id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn set_monitor_state(&self, id: Uuid, state: MonitorState) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE monitors SET state = ?2, updated_at = datetime('now') WHERE id = ?1",
                    rusqlite::params![id.to_string(), state.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn record_check(&self, result: &CheckResult) -> anyhow::Result<()> {
        let result = result.clone();
        self.conn
            .call(move |conn| {
                let details_json = serde_json::to_string(&result.details).map_err(serde_err)?;
                conn.execute(
                    "INSERT INTO checks (monitor_id, timestamp, success, latency_ms, error, cause, details_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        result.monitor_id.to_string(),
                        result.timestamp.to_string(),
                        if result.success { 1i64 } else { 0i64 },
                        result.latency_ms as i64,
                        result.error,
                        result.cause.map(|c| c.to_string()),
                        details_json,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn get_checks(&self, monitor_id: Uuid, limit: usize) -> anyhow::Result<Vec<CheckResult>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT monitor_id, timestamp, success, latency_ms, error, cause, details_json FROM checks WHERE monitor_id = ?1 ORDER BY timestamp DESC LIMIT ?2",
                )?;
                let rows: Vec<CheckResult> = stmt
                    .query_map(
                        rusqlite::params![monitor_id.to_string(), limit as i64],
                        row_to_check_result,
                    )?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    async fn purge_old_checks(&self, older_than_days: u32) -> anyhow::Result<u64> {
        let result = self
            .conn
            .call(move |conn| {
                let count = conn.execute(
                    "DELETE FROM checks WHERE timestamp < datetime('now', ?1)",
                    rusqlite::params![format!("-{older_than_days} days")],
                )?;
                Ok(count)
            })
            .await?;
        Ok(result as u64)
    }

    async fn create_incident(&self, incident: &Incident) -> anyhow::Result<()> {
        let incident = incident.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO incidents (id, monitor_id, state, cause, message, started_at, resolved_at, acknowledged, notifications_sent) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        incident.id.to_string(),
                        incident.monitor_id.to_string(),
                        incident.state.to_string(),
                        incident.cause.to_string(),
                        incident.message,
                        incident.started_at.to_string(),
                        incident.resolved_at.map(|d| d.to_string()),
                        if incident.acknowledged { 1i64 } else { 0i64 },
                        incident.notifications_sent as i64,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn get_incident(&self, id: Uuid) -> anyhow::Result<Option<Incident>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, monitor_id, state, cause, message, started_at, resolved_at, acknowledged, notifications_sent FROM incidents WHERE id = ?1",
                )?;
                let mut rows = stmt.query(rusqlite::params![id.to_string()])?;
                if let Some(row) = rows.next()? {
                    Ok(Some(row_to_incident(row)?))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    async fn list_incidents(&self, monitor_id: Uuid) -> anyhow::Result<Vec<Incident>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, monitor_id, state, cause, message, started_at, resolved_at, acknowledged, notifications_sent FROM incidents WHERE monitor_id = ?1 ORDER BY started_at DESC",
                )?;
                let rows: Vec<Incident> = stmt
                    .query_map(rusqlite::params![monitor_id.to_string()], row_to_incident)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    async fn list_ongoing_incidents(&self) -> anyhow::Result<Vec<Incident>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, monitor_id, state, cause, message, started_at, resolved_at, acknowledged, notifications_sent FROM incidents WHERE resolved_at IS NULL ORDER BY started_at DESC",
                )?;
                let rows: Vec<Incident> = stmt
                    .query_map([], row_to_incident)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    async fn resolve_incident(&self, id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE incidents SET resolved_at = datetime('now'), state = 'up' WHERE id = ?1",
                    rusqlite::params![id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn acknowledge_incident(&self, id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE incidents SET acknowledged = 1 WHERE id = ?1",
                    rusqlite::params![id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn increment_notification_count(&self, id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE incidents SET notifications_sent = notifications_sent + 1 WHERE id = ?1",
                    rusqlite::params![id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn get_uptime_summary(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
    ) -> anyhow::Result<UptimeSummary> {
        let result = self
            .conn
            .call(move |conn| {
                let (total, successful): (i64, i64) = conn.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(success), 0) FROM checks WHERE monitor_id = ?1 AND timestamp > datetime('now', ?2)",
                    rusqlite::params![monitor_id.to_string(), format!("-{period_hours} hours")],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;

                let incident_count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM incidents WHERE monitor_id = ?1 AND started_at > datetime('now', ?2)",
                    rusqlite::params![monitor_id.to_string(), format!("-{period_hours} hours")],
                    |row| row.get(0),
                )?;

                let total = total as u64;
                let successful = successful as u64;
                let uptime_percent = if total > 0 {
                    (successful as f64 / total as f64) * 100.0
                } else {
                    100.0
                };

                Ok(UptimeSummary {
                    monitor_id,
                    period_hours,
                    uptime_percent,
                    total_checks: total,
                    successful_checks: successful,
                    incident_count: incident_count as u32,
                    total_downtime_seconds: 0,
                })
            })
            .await?;
        Ok(result)
    }

    async fn create_user(&self, user: &User) -> anyhow::Result<()> {
        let user = user.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        user.id.to_string(),
                        user.username,
                        user.password_hash,
                        user.role.to_string(),
                        user.created_at.to_string(),
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn get_user_by_username(&self, username: &str) -> anyhow::Result<Option<User>> {
        let username = username.to_string();
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?1",
                )?;
                let mut rows = stmt.query(rusqlite::params![username])?;
                if let Some(row) = rows.next()? {
                    Ok(Some(row_to_user(row)?))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    async fn list_users(&self) -> anyhow::Result<Vec<User>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, username, password_hash, role, created_at FROM users ORDER BY username",
                )?;
                let rows: Vec<User> = stmt
                    .query_map([], row_to_user)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    async fn count_users(&self) -> anyhow::Result<u64> {
        let result = self
            .conn
            .call(move |conn| {
                let count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
                Ok(count as u64)
            })
            .await?;
        Ok(result)
    }

    async fn delete_user(&self, id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "DELETE FROM users WHERE id = ?1",
                    rusqlite::params![id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn create_session(
        &self,
        token_hash: &str,
        user_id: Uuid,
        expires_at: jiff::Timestamp,
    ) -> anyhow::Result<()> {
        let token_hash = token_hash.to_string();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        token_hash,
                        user_id.to_string(),
                        expires_at.to_string(),
                        jiff::Timestamp::now().to_string(),
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn get_session_user(&self, token_hash: &str) -> anyhow::Result<Option<User>> {
        let token_hash = token_hash.to_string();
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT u.id, u.username, u.password_hash, u.role, u.created_at, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?1",
                )?;
                let mut rows = stmt.query(rusqlite::params![token_hash])?;
                if let Some(row) = rows.next()? {
                    let user = row_to_user(row)?;
                    let expires_at: String = row.get(5)?;
                    let expires_at = expires_at
                        .parse::<jiff::Timestamp>()
                        .map_err(serde_err)?;
                    if expires_at <= jiff::Timestamp::now() {
                        return Ok(None);
                    }
                    Ok(Some(user))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    async fn delete_session(&self, token_hash: &str) -> anyhow::Result<()> {
        let token_hash = token_hash.to_string();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "DELETE FROM sessions WHERE token_hash = ?1",
                    rusqlite::params![token_hash],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn delete_expired_sessions(&self) -> anyhow::Result<u64> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare("SELECT token_hash, expires_at FROM sessions")?;
                let rows: Vec<(String, String)> = stmt
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                let now = jiff::Timestamp::now();
                let mut deleted = 0u64;
                for (token_hash, expires_at) in rows {
                    let expired = expires_at
                        .parse::<jiff::Timestamp>()
                        .map(|ts| ts <= now)
                        .unwrap_or(true);
                    if expired {
                        conn.execute(
                            "DELETE FROM sessions WHERE token_hash = ?1",
                            rusqlite::params![token_hash],
                        )?;
                        deleted += 1;
                    }
                }
                Ok(deleted)
            })
            .await?;
        Ok(result)
    }
}

fn row_to_user(row: &rusqlite::Row) -> rusqlite::Result<User> {
    let id_str: String = row.get(0)?;
    let username: String = row.get(1)?;
    let password_hash: String = row.get(2)?;
    let role_str: String = row.get(3)?;
    let created_at_str: String = row.get(4)?;

    let role = match role_str.as_str() {
        "admin" => UserRole::Admin,
        "viewer" => UserRole::Viewer,
        _ => UserRole::Admin,
    };

    Ok(User {
        id: Uuid::from_str(&id_str).map_err(serde_err)?,
        username,
        password_hash,
        role,
        created_at: created_at_str
            .parse::<jiff::Timestamp>()
            .map_err(serde_err)?,
    })
}

fn row_to_monitor(row: &rusqlite::Row) -> rusqlite::Result<Monitor> {
    let id_str: String = row.get(0)?;
    let name: String = row.get(1)?;
    let monitor_type_str: String = row.get(2)?;
    let config_json: String = row.get(3)?;
    let interval_seconds: i64 = row.get(4)?;
    let timeout_seconds: i64 = row.get(5)?;
    let retries: i64 = row.get(6)?;
    let enabled: i64 = row.get(7)?;
    let group: Option<String> = row.get(8)?;
    let tags_json: String = row.get(9)?;

    let monitor_type = match monitor_type_str.as_str() {
        "http" => MonitorType::Http,
        "tcp" => MonitorType::Tcp,
        "icmp" => MonitorType::Icmp,
        "push" => MonitorType::Push,
        "dns" => MonitorType::Dns,
        "tls" => MonitorType::Tls,
        _ => MonitorType::Http,
    };

    let config: MonitorConfig = serde_json::from_str(&config_json).map_err(serde_err)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();

    Ok(Monitor {
        id: Uuid::from_str(&id_str).map_err(serde_err)?,
        name,
        monitor_type,
        config,
        interval_seconds: interval_seconds as u64,
        timeout_seconds: timeout_seconds as u64,
        retries: retries as u32,
        enabled: enabled != 0,
        group,
        tags,
    })
}

fn row_to_check_result(row: &rusqlite::Row) -> rusqlite::Result<CheckResult> {
    let monitor_id_str: String = row.get(0)?;
    let timestamp_str: String = row.get(1)?;
    let success: i64 = row.get(2)?;
    let latency_ms: i64 = row.get(3)?;
    let error: Option<String> = row.get(4)?;
    let cause_str: Option<String> = row.get(5)?;
    let details_json: String = row.get(6)?;

    let cause = cause_str.map(|s| match s.as_str() {
        "timeout" => IncidentCause::Timeout,
        "dns" => IncidentCause::Dns,
        "connection_refused" => IncidentCause::ConnectionRefused,
        "ssl" => IncidentCause::Ssl,
        "http_code" => IncidentCause::HttpCode,
        "keyword_mismatch" => IncidentCause::KeywordMismatch,
        "json_assertion" => IncidentCause::JsonAssertion,
        "banner_mismatch" => IncidentCause::BannerMismatch,
        "packet_loss" => IncidentCause::PacketLoss,
        _ => IncidentCause::Unknown,
    });

    let details: CheckDetails = serde_json::from_str(&details_json).unwrap_or_default();

    Ok(CheckResult {
        monitor_id: Uuid::from_str(&monitor_id_str).map_err(serde_err)?,
        timestamp: timestamp_str
            .parse::<jiff::Timestamp>()
            .map_err(serde_err)?,
        success: success != 0,
        latency_ms: latency_ms as u64,
        error,
        cause,
        details,
    })
}

fn row_to_incident(row: &rusqlite::Row) -> rusqlite::Result<Incident> {
    let id_str: String = row.get(0)?;
    let monitor_id_str: String = row.get(1)?;
    let state_str: String = row.get(2)?;
    let cause_str: String = row.get(3)?;
    let message: String = row.get(4)?;
    let started_at_str: String = row.get(5)?;
    let resolved_at_str: Option<String> = row.get(6)?;
    let acknowledged: i64 = row.get(7)?;
    let notifications_sent: i64 = row.get(8)?;

    let state = match state_str.as_str() {
        "up" => MonitorState::Up,
        "down" => MonitorState::Down,
        "degraded" => MonitorState::Degraded,
        "maintenance" => MonitorState::Maintenance,
        _ => MonitorState::Down,
    };

    let cause = match cause_str.as_str() {
        "timeout" => IncidentCause::Timeout,
        "dns" => IncidentCause::Dns,
        "connection_refused" => IncidentCause::ConnectionRefused,
        "ssl" => IncidentCause::Ssl,
        "http_code" => IncidentCause::HttpCode,
        "keyword_mismatch" => IncidentCause::KeywordMismatch,
        "json_assertion" => IncidentCause::JsonAssertion,
        "banner_mismatch" => IncidentCause::BannerMismatch,
        "packet_loss" => IncidentCause::PacketLoss,
        _ => IncidentCause::Unknown,
    };

    Ok(Incident {
        id: Uuid::from_str(&id_str).map_err(serde_err)?,
        monitor_id: Uuid::from_str(&monitor_id_str).map_err(serde_err)?,
        state,
        cause,
        message,
        started_at: started_at_str
            .parse::<jiff::Timestamp>()
            .map_err(serde_err)?,
        resolved_at: resolved_at_str.and_then(|s| s.parse::<jiff::Timestamp>().ok()),
        acknowledged: acknowledged != 0,
        notifications_sent: notifications_sent as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> SqliteStorage {
        let storage = SqliteStorage::new_in_memory()
            .await
            .expect("In-memory storage should be created");
        storage.migrate().await.expect("Migrations should run");
        storage
    }

    fn test_user(username: &str) -> User {
        User::new(
            username.to_string(),
            "hashed-password".to_string(),
            UserRole::Admin,
        )
    }

    #[tokio::test]
    async fn user_roundtrip() {
        let storage = setup().await;
        let user = test_user("alice");

        storage.create_user(&user).await.unwrap();

        let fetched = storage
            .get_user_by_username("alice")
            .await
            .unwrap()
            .expect("User should exist");
        assert_eq!(fetched.id, user.id);
        assert_eq!(fetched.username, "alice");
        assert_eq!(fetched.password_hash, "hashed-password");
        assert_eq!(fetched.role, UserRole::Admin);

        assert!(storage.get_user_by_username("bob").await.unwrap().is_none());
        assert_eq!(storage.count_users().await.unwrap(), 1);
        assert_eq!(storage.list_users().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn duplicate_username_is_rejected() {
        let storage = setup().await;
        storage.create_user(&test_user("alice")).await.unwrap();
        let result = storage.create_user(&test_user("alice")).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn delete_user_removes_user_and_sessions() {
        let storage = setup().await;
        let user = test_user("alice");
        storage.create_user(&user).await.unwrap();
        storage
            .create_session(
                "token-hash",
                user.id,
                jiff::Timestamp::now() + jiff::Span::new().hours(1),
            )
            .await
            .unwrap();

        storage.delete_user(user.id).await.unwrap();

        assert_eq!(storage.count_users().await.unwrap(), 0);
        assert!(storage
            .get_session_user("token-hash")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn session_returns_user_when_valid() {
        let storage = setup().await;
        let user = test_user("alice");
        storage.create_user(&user).await.unwrap();
        storage
            .create_session(
                "valid-token",
                user.id,
                jiff::Timestamp::now() + jiff::Span::new().hours(1),
            )
            .await
            .unwrap();

        let session_user = storage
            .get_session_user("valid-token")
            .await
            .unwrap()
            .expect("Valid session should return the user");
        assert_eq!(session_user.id, user.id);

        assert!(storage
            .get_session_user("unknown-token")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn expired_session_returns_no_user() {
        let storage = setup().await;
        let user = test_user("alice");
        storage.create_user(&user).await.unwrap();
        storage
            .create_session(
                "expired-token",
                user.id,
                jiff::Timestamp::now() - jiff::Span::new().hours(1),
            )
            .await
            .unwrap();

        assert!(storage
            .get_session_user("expired-token")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn delete_session_and_expired_sessions() {
        let storage = setup().await;
        let user = test_user("alice");
        storage.create_user(&user).await.unwrap();
        storage
            .create_session(
                "valid-token",
                user.id,
                jiff::Timestamp::now() + jiff::Span::new().hours(1),
            )
            .await
            .unwrap();
        storage
            .create_session(
                "expired-token",
                user.id,
                jiff::Timestamp::now() - jiff::Span::new().hours(1),
            )
            .await
            .unwrap();

        let deleted = storage.delete_expired_sessions().await.unwrap();
        assert_eq!(deleted, 1);
        assert!(storage
            .get_session_user("valid-token")
            .await
            .unwrap()
            .is_some());

        storage.delete_session("valid-token").await.unwrap();
        assert!(storage
            .get_session_user("valid-token")
            .await
            .unwrap()
            .is_none());
    }
}
