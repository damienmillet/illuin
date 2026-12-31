//! SQLite storage backend (WAL mode).
//!
//! Uses tokio-rusqlite for async access. All operations are executed
//! sequentially on a single connection task to avoid concurrent write issues.

use crate::migrations::MIGRATIONS;
use crate::trait_def::{PushTokenRecord, Storage};
use async_trait::async_trait;
use illuin_core::{
    is_supported_latency_period, CheckDetails, CheckResult, Incident, IncidentCause,
    LatencySummary, Monitor, MonitorConfig, MonitorState, MonitorType, UptimeSummary,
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

    async fn get_latency_summary_at(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
        end: jiff::Timestamp,
    ) -> anyhow::Result<LatencySummary> {
        if !is_supported_latency_period(period_hours) {
            anyhow::bail!("unsupported latency period: {period_hours} hours");
        }
        let start = end.checked_sub(std::time::Duration::from_secs(
            u64::from(period_hours).saturating_mul(3600),
        ))?;
        let monitor_key = monitor_id.to_string();
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT latency_ms, timestamp FROM checks WHERE monitor_id = ?1 AND success = 1",
                )?;
                let rows = stmt.query_map(rusqlite::params![monitor_key], |row| {
                    let latency_ms: i64 = row.get(0)?;
                    let timestamp: String = row.get(1)?;
                    let timestamp = timestamp
                        .parse::<jiff::Timestamp>()
                        .map_err(serde_err)?;
                    Ok((latency_ms, timestamp))
                })?;
                let mut latencies = Vec::new();
                for row in rows {
                    let (latency_ms, timestamp) = row?;
                    if timestamp >= start && timestamp < end {
                        latencies.push(latency_ms.max(0) as u64);
                    }
                }
                Ok(LatencySummary::from_latencies(
                    monitor_id,
                    period_hours,
                    latencies,
                ))
            })
            .await?;
        Ok(result)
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

    async fn set_push_token(
        &self,
        monitor_id: Uuid,
        token_hash: &str,
        created_at: jiff::Timestamp,
    ) -> anyhow::Result<()> {
        let token_hash = token_hash.to_string();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO push_tokens (monitor_id, token_hash, created_at, last_heartbeat_at) VALUES (?1, ?2, ?3, NULL) ON CONFLICT(monitor_id) DO UPDATE SET token_hash = excluded.token_hash",
                    rusqlite::params![monitor_id.to_string(), token_hash, created_at.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn get_push_token(&self, monitor_id: Uuid) -> anyhow::Result<Option<PushTokenRecord>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT token_hash, created_at, last_heartbeat_at FROM push_tokens WHERE monitor_id = ?1",
                )?;
                let mut rows = stmt.query(rusqlite::params![monitor_id.to_string()])?;
                if let Some(row) = rows.next()? {
                    let token_hash: String = row.get(0)?;
                    let created_at: String = row.get(1)?;
                    let last_heartbeat_at: Option<String> = row.get(2)?;
                    Ok(Some(PushTokenRecord {
                        token_hash,
                        created_at: created_at.parse::<jiff::Timestamp>().map_err(serde_err)?,
                        last_heartbeat_at: last_heartbeat_at
                            .map(|value| value.parse::<jiff::Timestamp>())
                            .transpose()
                            .map_err(serde_err)?,
                    }))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    async fn delete_push_token(&self, monitor_id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "DELETE FROM push_tokens WHERE monitor_id = ?1",
                    rusqlite::params![monitor_id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn record_push_heartbeat(
        &self,
        monitor_id: Uuid,
        timestamp: jiff::Timestamp,
    ) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE push_tokens SET last_heartbeat_at = ?2 WHERE monitor_id = ?1",
                    rusqlite::params![monitor_id.to_string(), timestamp.to_string()],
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

    async fn get_latency_summary(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
    ) -> anyhow::Result<LatencySummary> {
        self.get_latency_summary_at(monitor_id, period_hours, jiff::Timestamp::now())
            .await
    }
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

    fn push_monitor() -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Nightly job".to_string(),
            monitor_type: MonitorType::Push,
            config: MonitorConfig::Push { grace_seconds: 30 },
            interval_seconds: 3600,
            timeout_seconds: 0,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    fn check_at(
        monitor_id: Uuid,
        timestamp: jiff::Timestamp,
        success: bool,
        latency_ms: u64,
    ) -> CheckResult {
        CheckResult {
            monitor_id,
            timestamp,
            success,
            latency_ms,
            error: None,
            cause: None,
            details: CheckDetails::default(),
        }
    }

    #[tokio::test]
    async fn push_token_rotation_preserves_heartbeat_schedule() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let created_at = "2026-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap();
        let heartbeat_at = "2026-01-01T00:10:00Z".parse::<jiff::Timestamp>().unwrap();

        storage
            .set_push_token(monitor.id, "hash-one", created_at)
            .await
            .unwrap();
        storage
            .record_push_heartbeat(monitor.id, heartbeat_at)
            .await
            .unwrap();
        storage
            .set_push_token(
                monitor.id,
                "hash-two",
                "2026-01-02T00:00:00Z".parse::<jiff::Timestamp>().unwrap(),
            )
            .await
            .unwrap();

        let record = storage.get_push_token(monitor.id).await.unwrap().unwrap();
        assert_eq!(record.token_hash, "hash-two");
        assert_eq!(record.created_at, created_at);
        assert_eq!(record.last_heartbeat_at, Some(heartbeat_at));

        storage.delete_push_token(monitor.id).await.unwrap();
        assert!(storage.get_push_token(monitor.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn deleting_monitor_deletes_push_token() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_push_token(
                monitor.id,
                "hash",
                "2026-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap(),
            )
            .await
            .unwrap();

        storage.delete_monitor(monitor.id).await.unwrap();

        assert!(storage.get_push_token(monitor.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn check_timing_details_survive_storage_roundtrip() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let details = CheckDetails {
            dns_ms: Some(1),
            connect_ms: Some(2),
            tls_ms: None,
            ttfb_ms: Some(4),
            ..CheckDetails::default()
        };
        storage
            .record_check(&CheckResult::success(monitor.id, 7, details))
            .await
            .unwrap();

        let checks = storage.get_checks(monitor.id, 10).await.unwrap();

        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].latency_ms, 7);
        assert_eq!(checks[0].details.dns_ms, Some(1));
        assert_eq!(checks[0].details.connect_ms, Some(2));
        assert_eq!(checks[0].details.tls_ms, None);
        assert_eq!(checks[0].details.ttfb_ms, Some(4));
        let serialized = serde_json::to_value(&checks[0].details).unwrap();
        assert!(serialized["tls_ms"].is_null());
    }

    #[tokio::test]
    async fn latency_summary_uses_successful_checks_for_every_supported_period() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();

        let empty = storage.get_latency_summary(monitor.id, 24).await.unwrap();
        assert_eq!(empty.sample_count, 0);
        assert_eq!(empty.p50_ms, None);
        assert_eq!(empty.p95_ms, None);

        for latency in [40, 10, 30, 20] {
            storage
                .record_check(&check_at(monitor.id, jiff::Timestamp::now(), true, latency))
                .await
                .unwrap();
        }
        storage
            .record_check(&check_at(monitor.id, jiff::Timestamp::now(), false, 999))
            .await
            .unwrap();

        for period in illuin_core::LATENCY_PERIODS_HOURS {
            let summary = storage
                .get_latency_summary(monitor.id, period)
                .await
                .unwrap();
            assert_eq!(summary.monitor_id, monitor.id);
            assert_eq!(summary.period_hours, period);
            assert_eq!(summary.sample_count, 4);
            assert_eq!(summary.p50_ms, Some(20));
            assert_eq!(summary.p95_ms, Some(40));
        }
        assert!(storage.get_latency_summary(monitor.id, 1).await.is_err());

        let uptime = storage.get_uptime_summary(monitor.id, 24).await.unwrap();
        assert_eq!(uptime.total_checks, 5);
        assert_eq!(uptime.successful_checks, 4);
        assert_eq!(uptime.uptime_percent, 80.0);
    }

    #[tokio::test]
    async fn latency_summary_uses_explicit_utc_boundaries() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let end = "2026-01-31T00:00:00Z".parse::<jiff::Timestamp>().unwrap();
        let samples = [
            ("2026-01-29T23:59:59.999Z", true, 1),
            ("2026-01-30T00:00:00Z", true, 10),
            ("2026-01-30T00:00:00.500Z", true, 15),
            ("2026-01-30T23:59:59.999Z", true, 20),
            ("2026-01-30T12:00:00Z", false, 999),
            ("2026-01-31T00:00:00Z", true, 30),
        ];
        for (timestamp, success, latency) in samples {
            storage
                .record_check(&check_at(
                    monitor.id,
                    timestamp.parse().unwrap(),
                    success,
                    latency,
                ))
                .await
                .unwrap();
        }

        let summary = storage
            .get_latency_summary_at(monitor.id, 24, end)
            .await
            .unwrap();

        assert_eq!(summary.sample_count, 3);
        assert_eq!(summary.p50_ms, Some(15));
        assert_eq!(summary.p95_ms, Some(20));
    }
}
