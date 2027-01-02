//! SQLite storage backend (WAL mode).
//!
//! Uses tokio-rusqlite for async access. All operations are executed
//! sequentially on a single connection task to avoid concurrent write issues.

mod aggregates;
mod api_tokens;
mod maintenance;
#[cfg(test)]
mod monitor_filters;
mod status_pages;
mod status_timeline;

use crate::migrations::MIGRATIONS;
use crate::trait_def::{
    AcknowledgementOutcome, ApiTokenRecord, NotificationDelivery, NotificationKind,
    PushTokenRecord, Storage,
};
use async_trait::async_trait;
use illuin_core::{
    CheckDetails, CheckResult, HourlyAggregate, Incident, IncidentCause, LatencySummary,
    MaintenanceState, MaintenanceWindow, Monitor, MonitorConfig, MonitorState, MonitorType,
    RetentionReport, StatusPage, StatusPageMonitor, StatusTimeline, UptimeSummary, User, UserRole,
};
use rusqlite::OptionalExtension;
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
    pub(crate) conn: Connection,
}

pub(crate) fn serde_err<E: std::error::Error + Send + Sync + 'static>(e: E) -> rusqlite::Error {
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

    async fn create_maintenance_window(&self, window: &MaintenanceWindow) -> anyhow::Result<()> {
        self.create_maintenance_window(window).await
    }

    async fn get_maintenance_window(&self, id: Uuid) -> anyhow::Result<Option<MaintenanceWindow>> {
        self.get_maintenance_window(id).await
    }

    async fn list_maintenance_windows(&self) -> anyhow::Result<Vec<MaintenanceWindow>> {
        self.list_maintenance_windows().await
    }

    async fn update_maintenance_window(&self, window: &MaintenanceWindow) -> anyhow::Result<()> {
        self.update_maintenance_window(window).await
    }

    async fn delete_maintenance_window(&self, id: Uuid) -> anyhow::Result<()> {
        self.delete_maintenance_window(id).await
    }

    async fn create_maintenance_state(&self, state: &MaintenanceState) -> anyhow::Result<()> {
        self.create_maintenance_state(state).await
    }

    async fn list_maintenance_states(&self) -> anyhow::Result<Vec<MaintenanceState>> {
        self.list_maintenance_states().await
    }

    async fn delete_maintenance_state(&self, monitor_id: Uuid) -> anyhow::Result<()> {
        self.delete_maintenance_state(monitor_id).await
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
        self.purge_old_checks_at(older_than_days, jiff::Timestamp::now())
            .await
    }

    async fn enforce_retention(
        &self,
        retention_days: u32,
        now: jiff::Timestamp,
    ) -> anyhow::Result<RetentionReport> {
        self.enforce_retention_at(retention_days, now).await
    }

    async fn list_hourly_aggregates(
        &self,
        monitor_id: Uuid,
    ) -> anyhow::Result<Vec<HourlyAggregate>> {
        self.list_hourly_aggregates(monitor_id).await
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
                    "UPDATE incidents SET resolved_at = ?2, state = 'up' WHERE id = ?1",
                    rusqlite::params![id.to_string(), jiff::Timestamp::now().to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn acknowledge_incident(&self, id: Uuid) -> anyhow::Result<AcknowledgementOutcome> {
        let result = self
            .conn
            .call(move |conn| {
                let tx = conn.transaction()?;
                let resolved_at = tx
                    .query_row(
                        "SELECT resolved_at FROM incidents WHERE id = ?1",
                        rusqlite::params![id.to_string()],
                        |row| row.get::<_, Option<String>>(0),
                    )
                    .optional()?;
                let outcome = match resolved_at {
                    None => AcknowledgementOutcome::NotFound,
                    Some(Some(_)) => AcknowledgementOutcome::Resolved,
                    Some(None) => {
                        tx.execute(
                            "UPDATE incidents SET acknowledged = 1 WHERE id = ?1 AND resolved_at IS NULL AND acknowledged = 0",
                            rusqlite::params![id.to_string()],
                        )?;
                        AcknowledgementOutcome::Acknowledged
                    }
                };
                tx.commit()?;
                Ok(outcome)
            })
            .await?;
        Ok(result)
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

    async fn list_notification_deliveries(
        &self,
        incident_id: Uuid,
    ) -> anyhow::Result<Vec<NotificationDelivery>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT incident_id, channel_key, kind, last_attempt_at, send_count FROM notification_deliveries WHERE incident_id = ?1 ORDER BY channel_key, kind",
                )?;
                let rows = stmt
                    .query_map(rusqlite::params![incident_id.to_string()], |row| {
                        let incident_id: String = row.get(0)?;
                        let kind: String = row.get(2)?;
                        let kind = match kind.as_str() {
                            "initial" => NotificationKind::Initial,
                            "reminder" => NotificationKind::Reminder,
                            "recovery" => NotificationKind::Recovery,
                            _ => return Err(rusqlite::Error::InvalidQuery),
                        };
                        let last_attempt_at: String = row.get(3)?;
                        let send_count: i64 = row.get(4)?;
                        Ok(NotificationDelivery {
                            incident_id: Uuid::from_str(&incident_id).map_err(serde_err)?,
                            channel_key: row.get(1)?,
                            kind,
                            last_attempt_at: parse_stored_timestamp(&last_attempt_at)
                                .map_err(serde_err)?,
                            send_count: send_count as u32,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    async fn record_notification_attempt(
        &self,
        incident_id: Uuid,
        channel_key: &str,
        kind: NotificationKind,
        attempted_at: jiff::Timestamp,
        sent: bool,
    ) -> anyhow::Result<()> {
        let channel_key = channel_key.to_string();
        self.conn
            .call(move |conn| {
                let tx = conn.transaction()?;
                tx.execute(
                    "INSERT INTO notification_deliveries (incident_id, channel_key, kind, last_attempt_at, send_count) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(incident_id, channel_key, kind) DO UPDATE SET last_attempt_at = excluded.last_attempt_at, send_count = notification_deliveries.send_count + excluded.send_count",
                    rusqlite::params![
                        incident_id.to_string(),
                        channel_key,
                        kind.as_str(),
                        attempted_at.to_string(),
                        if sent { 1i64 } else { 0i64 },
                    ],
                )?;
                if sent {
                    tx.execute(
                        "UPDATE incidents SET notifications_sent = notifications_sent + 1 WHERE id = ?1",
                        rusqlite::params![incident_id.to_string()],
                    )?;
                }
                tx.commit()?;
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
        self.get_uptime_summary_at(monitor_id, period_hours, jiff::Timestamp::now())
            .await
    }

    async fn get_latency_summary(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
    ) -> anyhow::Result<LatencySummary> {
        self.get_latency_summary_at(monitor_id, period_hours, jiff::Timestamp::now())
            .await
    }
    async fn is_monitor_public(&self, monitor_id: Uuid) -> anyhow::Result<bool> {
        Self::is_monitor_public(self, monitor_id).await
    }

    async fn get_status_timeline(
        &self,
        monitor_id: Uuid,
        end: jiff::Timestamp,
    ) -> anyhow::Result<StatusTimeline> {
        Self::get_status_timeline(self, monitor_id, end).await
    }

    async fn create_status_page(
        &self,
        page: &StatusPage,
        monitors: &[StatusPageMonitor],
    ) -> anyhow::Result<()> {
        Self::create_status_page(self, page, monitors).await
    }

    async fn get_status_page(&self, id: Uuid) -> anyhow::Result<Option<StatusPage>> {
        Self::get_status_page(self, id).await
    }

    async fn get_status_page_by_slug(&self, slug: &str) -> anyhow::Result<Option<StatusPage>> {
        Self::get_status_page_by_slug(self, slug).await
    }

    async fn list_status_pages(&self) -> anyhow::Result<Vec<StatusPage>> {
        Self::list_status_pages(self).await
    }

    async fn update_status_page(
        &self,
        page: &StatusPage,
        monitors: &[StatusPageMonitor],
    ) -> anyhow::Result<()> {
        Self::update_status_page(self, page, monitors).await
    }

    async fn delete_status_page(&self, id: Uuid) -> anyhow::Result<()> {
        Self::delete_status_page(self, id).await
    }

    async fn list_status_page_monitors(
        &self,
        status_page_id: Uuid,
    ) -> anyhow::Result<Vec<StatusPageMonitor>> {
        Self::list_status_page_monitors(self, status_page_id).await
    }

    async fn create_api_token(&self, token: &ApiTokenRecord) -> anyhow::Result<()> {
        Self::create_api_token(self, token).await
    }

    async fn list_api_tokens(&self) -> anyhow::Result<Vec<ApiTokenRecord>> {
        Self::list_api_tokens(self).await
    }

    async fn revoke_api_token(
        &self,
        id: Uuid,
        revoked_at: jiff::Timestamp,
    ) -> anyhow::Result<bool> {
        Self::revoke_api_token(self, id, revoked_at).await
    }

    async fn create_user(&self, user: &User) -> anyhow::Result<()> {
        let user = user.clone();
        self.conn
            .call(move |conn| {
                let transaction = conn.transaction()?;
                let count: i64 = transaction.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
                let role = if count == 0 {
                    UserRole::Owner.to_string()
                } else {
                    user.role.to_string()
                };
                transaction.execute(
                    "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        user.id.to_string(),
                        user.username,
                        user.password_hash,
                        role,
                        user.created_at.to_string(),
                    ],
                )?;
                transaction.commit()?;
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

    async fn update_user_role(&self, id: Uuid, role: UserRole) -> anyhow::Result<bool> {
        let result = self
            .conn
            .call(move |conn| {
                let transaction = conn.transaction()?;
                let current = transaction
                    .query_row(
                        "SELECT role FROM users WHERE id = ?1",
                        rusqlite::params![id.to_string()],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                let Some(current) = current else {
                    return Ok(false);
                };
                if current == "owner" && role != UserRole::Owner {
                    let owners: i64 = transaction.query_row(
                        "SELECT COUNT(*) FROM users WHERE role = 'owner'",
                        [],
                        |row| row.get(0),
                    )?;
                    if owners <= 1 {
                        return Err(last_owner_error());
                    }
                }
                transaction.execute(
                    "UPDATE users SET role = ?2 WHERE id = ?1",
                    rusqlite::params![id.to_string(), role.to_string()],
                )?;
                transaction.commit()?;
                Ok(true)
            })
            .await?;
        Ok(result)
    }

    async fn delete_user(&self, id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                let transaction = conn.transaction()?;
                let role = transaction
                    .query_row(
                        "SELECT role FROM users WHERE id = ?1",
                        rusqlite::params![id.to_string()],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                if role.as_deref() == Some("owner") {
                    let owners: i64 = transaction.query_row(
                        "SELECT COUNT(*) FROM users WHERE role = 'owner'",
                        [],
                        |row| row.get(0),
                    )?;
                    if owners <= 1 {
                        return Err(last_owner_error());
                    }
                }
                transaction.execute(
                    "DELETE FROM users WHERE id = ?1",
                    rusqlite::params![id.to_string()],
                )?;
                transaction.commit()?;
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

fn last_owner_error() -> tokio_rusqlite::Error {
    tokio_rusqlite::Error::Other(Box::new(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "the last owner cannot be demoted or deleted",
    )))
}

fn row_to_user(row: &rusqlite::Row) -> rusqlite::Result<User> {
    let id_str: String = row.get(0)?;
    let username: String = row.get(1)?;
    let password_hash: String = row.get(2)?;
    let role_str: String = row.get(3)?;
    let created_at_str: String = row.get(4)?;

    let role = match role_str.as_str() {
        "owner" => UserRole::Owner,
        "admin" => UserRole::Admin,
        _ => UserRole::Viewer,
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
        "starttls" => MonitorType::StartTls,
        "postgres" => MonitorType::Postgres,
        "mysql" => MonitorType::Mysql,
        "udp" => MonitorType::Udp,
        "grpc" => MonitorType::Grpc,
        "ntp" => MonitorType::Ntp,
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
        "clock_drift" => IncidentCause::ClockDrift,
        "version_mismatch" => IncidentCause::VersionMismatch,
        "response_mismatch" => IncidentCause::ResponseMismatch,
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

pub(crate) fn parse_stored_timestamp(value: &str) -> Result<jiff::Timestamp, jiff::Error> {
    value
        .parse()
        .or_else(|_| format!("{}Z", value.replace(' ', "T")).parse())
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
        "clock_drift" => IncidentCause::ClockDrift,
        "version_mismatch" => IncidentCause::VersionMismatch,
        "response_mismatch" => IncidentCause::ResponseMismatch,
        _ => IncidentCause::Unknown,
    };

    Ok(Incident {
        id: Uuid::from_str(&id_str).map_err(serde_err)?,
        monitor_id: Uuid::from_str(&monitor_id_str).map_err(serde_err)?,
        state,
        cause,
        message,
        started_at: parse_stored_timestamp(&started_at_str).map_err(serde_err)?,
        resolved_at: resolved_at_str
            .as_deref()
            .map(parse_stored_timestamp)
            .transpose()
            .map_err(serde_err)?,
        acknowledged: acknowledged != 0,
        notifications_sent: notifications_sent as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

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

    fn uptime_values(summary: UptimeSummary) -> (u64, u64, u32, u64, u64) {
        (
            summary.total_checks,
            summary.successful_checks,
            summary.incident_count,
            summary.total_downtime_seconds,
            summary.uptime_percent.to_bits(),
        )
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
    async fn resolved_incident_timestamps_survive_retention() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let resolved = Incident::new(monitor.id, IncidentCause::Timeout, "Resolved".to_string());
        storage.create_incident(&resolved).await.unwrap();
        storage.resolve_incident(resolved.id).await.unwrap();
        let resolved_id = resolved.id;
        let stored = storage
            .conn
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT resolved_at FROM incidents WHERE id = ?1",
                    rusqlite::params![resolved_id.to_string()],
                    |row| row.get::<_, String>(0),
                )?)
            })
            .await
            .unwrap();
        assert!(stored.parse::<jiff::Timestamp>().is_ok());

        let mut legacy = Incident::new(monitor.id, IncidentCause::Timeout, "Legacy".to_string());
        legacy.started_at = "2025-12-31T23:00:00Z".parse().unwrap();
        storage.create_incident(&legacy).await.unwrap();
        let legacy_id = legacy.id;
        storage
            .conn
            .call(move |conn| {
                Ok(conn.execute(
                    "UPDATE incidents SET resolved_at = '2026-01-01 00:00:00' WHERE id = ?1",
                    rusqlite::params![legacy_id.to_string()],
                )?)
            })
            .await
            .unwrap();

        storage
            .enforce_retention(90, jiff::Timestamp::now())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn acknowledgement_is_idempotent_and_rejects_resolved_or_unknown_incidents() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let ongoing = Incident::new(monitor.id, IncidentCause::Timeout, "Ongoing".to_string());
        storage.create_incident(&ongoing).await.unwrap();

        assert_eq!(
            storage.acknowledge_incident(ongoing.id).await.unwrap(),
            AcknowledgementOutcome::Acknowledged
        );
        let acknowledged = storage.get_incident(ongoing.id).await.unwrap().unwrap();
        assert!(acknowledged.acknowledged);
        assert!(acknowledged.resolved_at.is_none());
        assert_eq!(acknowledged.state, MonitorState::Down);

        assert_eq!(
            storage.acknowledge_incident(ongoing.id).await.unwrap(),
            AcknowledgementOutcome::Acknowledged
        );
        let repeated = storage.get_incident(ongoing.id).await.unwrap().unwrap();
        assert!(repeated.acknowledged);
        assert_eq!(repeated.notifications_sent, acknowledged.notifications_sent);
        assert_eq!(repeated.resolved_at, acknowledged.resolved_at);

        let resolved = Incident::new(monitor.id, IncidentCause::Timeout, "Resolved".to_string());
        storage.create_incident(&resolved).await.unwrap();
        storage.resolve_incident(resolved.id).await.unwrap();
        let before = storage.get_incident(resolved.id).await.unwrap().unwrap();
        assert!(before.resolved_at.is_some());
        assert!(!before.acknowledged);
        assert_eq!(
            storage.acknowledge_incident(resolved.id).await.unwrap(),
            AcknowledgementOutcome::Resolved
        );
        let after = storage.get_incident(resolved.id).await.unwrap().unwrap();
        assert!(!after.acknowledged);
        assert_eq!(after.resolved_at, before.resolved_at);

        assert_eq!(
            storage.acknowledge_incident(Uuid::new_v4()).await.unwrap(),
            AcknowledgementOutcome::NotFound
        );
    }

    #[tokio::test]
    async fn notification_attempts_persist_schedule_and_success_counts() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let incident = Incident::new(monitor.id, IncidentCause::Timeout, "Down".to_string());
        storage.create_incident(&incident).await.unwrap();
        let at = |second: i64| jiff::Timestamp::from_second(1_767_225_600 + second).unwrap();

        storage
            .record_notification_attempt(
                incident.id,
                "webhook:hash",
                NotificationKind::Initial,
                at(0),
                false,
            )
            .await
            .unwrap();
        storage
            .record_notification_attempt(
                incident.id,
                "webhook:hash",
                NotificationKind::Initial,
                at(10),
                true,
            )
            .await
            .unwrap();
        storage
            .record_notification_attempt(
                incident.id,
                "webhook:hash",
                NotificationKind::Reminder,
                at(20),
                true,
            )
            .await
            .unwrap();
        storage
            .record_notification_attempt(
                incident.id,
                "webhook:hash",
                NotificationKind::Reminder,
                at(30),
                false,
            )
            .await
            .unwrap();
        storage
            .record_notification_attempt(
                incident.id,
                "webhook:hash",
                NotificationKind::Recovery,
                at(40),
                true,
            )
            .await
            .unwrap();

        let deliveries = storage
            .list_notification_deliveries(incident.id)
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 3);
        let initial = deliveries
            .iter()
            .find(|delivery| delivery.kind == NotificationKind::Initial)
            .unwrap();
        assert_eq!(initial.send_count, 1);
        assert_eq!(initial.last_attempt_at, at(10));
        let reminder = deliveries
            .iter()
            .find(|delivery| delivery.kind == NotificationKind::Reminder)
            .unwrap();
        assert_eq!(reminder.send_count, 1);
        assert_eq!(reminder.last_attempt_at, at(30));
        let recovery = deliveries
            .iter()
            .find(|delivery| delivery.kind == NotificationKind::Recovery)
            .unwrap();
        assert_eq!(recovery.send_count, 1);
        assert_eq!(
            storage
                .get_incident(incident.id)
                .await
                .unwrap()
                .unwrap()
                .notifications_sent,
            3
        );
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
    async fn grpc_config_survives_storage_roundtrip() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = Monitor {
            id: Uuid::new_v4(),
            name: "gRPC health".to_string(),
            monitor_type: MonitorType::Grpc,
            config: MonitorConfig::Grpc(illuin_core::GrpcMonitorConfig {
                host: "127.0.0.1".to_string(),
                port: 50051,
                service: "example.health".to_string(),
                tls: true,
            }),
            interval_seconds: 60,
            timeout_seconds: 2,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        };
        storage.create_monitor(&monitor).await.unwrap();
        let stored = storage.get_monitor(monitor.id).await.unwrap().unwrap();
        assert_eq!(stored.monitor_type, MonitorType::Grpc);
        match stored.config {
            MonitorConfig::Grpc(config) => {
                assert_eq!(config.service, "example.health");
                assert!(config.tls);
            }
            _ => unreachable!(),
        }
    }

    #[tokio::test]
    async fn version_mismatch_cause_survives_storage_roundtrip() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .record_check(&CheckResult::failure(
                monitor.id,
                7,
                "Service version mismatch".to_string(),
                IncidentCause::VersionMismatch,
                CheckDetails::default(),
            ))
            .await
            .unwrap();

        let checks = storage.get_checks(monitor.id, 10).await.unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].cause, Some(IncidentCause::VersionMismatch));
    }

    #[tokio::test]
    async fn ntp_config_and_clock_drift_cause_survive_storage_roundtrip() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = Monitor {
            id: Uuid::new_v4(),
            name: "NTP clock".to_string(),
            monitor_type: MonitorType::Ntp,
            config: MonitorConfig::Ntp(illuin_core::NtpMonitorConfig {
                host: "127.0.0.1".to_string(),
                port: 123,
                max_offset_ms: 25.5,
            }),
            interval_seconds: 60,
            timeout_seconds: 2,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        };
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .record_check(&CheckResult::failure(
                monitor.id,
                7,
                "NTP clock drift".to_string(),
                IncidentCause::ClockDrift,
                CheckDetails::default(),
            ))
            .await
            .unwrap();

        let stored = storage.get_monitor(monitor.id).await.unwrap().unwrap();
        assert_eq!(stored.monitor_type, MonitorType::Ntp);
        match stored.config {
            MonitorConfig::Ntp(config) => assert_eq!(config.max_offset_ms, 25.5),
            _ => unreachable!(),
        }
        let checks = storage.get_checks(monitor.id, 10).await.unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].cause, Some(IncidentCause::ClockDrift));
    }

    #[tokio::test]
    async fn udp_config_and_response_mismatch_survive_storage_roundtrip() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = Monitor {
            id: Uuid::new_v4(),
            name: "UDP health".to_string(),
            monitor_type: MonitorType::Udp,
            config: MonitorConfig::Udp(illuin_core::UdpMonitorConfig {
                host: "127.0.0.1".to_string(),
                port: 9000,
                payload: "00ff10".to_string(),
                payload_encoding: illuin_core::UdpEncoding::Hex,
                expected_response: Some("80ff".to_string()),
                response_encoding: illuin_core::UdpEncoding::Hex,
                max_response_bytes: 1024,
                send_only: false,
            }),
            interval_seconds: 60,
            timeout_seconds: 2,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        };
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .record_check(&CheckResult::failure(
                monitor.id,
                7,
                "UDP response mismatch".to_string(),
                IncidentCause::ResponseMismatch,
                CheckDetails::default(),
            ))
            .await
            .unwrap();

        let stored = storage.get_monitor(monitor.id).await.unwrap().unwrap();
        assert_eq!(stored.monitor_type, MonitorType::Udp);
        assert!(matches!(stored.config, MonitorConfig::Udp(_)));
        let checks = storage.get_checks(monitor.id, 10).await.unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].cause, Some(IncidentCause::ResponseMismatch));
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

    #[tokio::test]
    async fn retention_preserves_uptime_and_reports_reduced_latency_coverage() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let now = "2026-01-31T12:30:00Z".parse::<jiff::Timestamp>().unwrap();
        for (timestamp, success, latency) in [
            ("2026-01-29T10:00:00Z", true, 100),
            ("2026-01-29T10:05:00Z", true, 300),
            ("2026-01-29T10:10:00Z", false, 999),
            ("2026-01-30T13:00:00Z", true, 200),
            ("2026-01-31T12:15:00Z", true, 300),
        ] {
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
        let mut incident = Incident::new(
            monitor.id,
            IncidentCause::Timeout,
            "controlled downtime".to_string(),
        );
        incident.started_at = "2026-01-29T09:00:00Z".parse().unwrap();
        incident.resolved_at = Some("2026-01-29T11:00:00Z".parse().unwrap());
        incident.state = MonitorState::Up;
        storage.create_incident(&incident).await.unwrap();

        let mut before = HashMap::new();
        for period in illuin_core::LATENCY_PERIODS_HOURS {
            before.insert(
                period,
                uptime_values(
                    storage
                        .get_uptime_summary_at(monitor.id, period, now)
                        .await
                        .unwrap(),
                ),
            );
        }
        let latency_before = storage
            .get_latency_summary_at(monitor.id, 168, now)
            .await
            .unwrap();
        assert_eq!(latency_before.sample_count, 4);

        let report = storage.enforce_retention_at(1, now).await.unwrap();

        assert_eq!(report.aggregated_hours, 2);
        assert_eq!(report.purged_checks, 3);
        assert_eq!(storage.get_checks(monitor.id, 10).await.unwrap().len(), 2);
        let aggregates = storage.list_hourly_aggregates(monitor.id).await.unwrap();
        assert_eq!(aggregates.len(), 2);
        assert_eq!(aggregates[0].total_checks, 3);
        assert_eq!(aggregates[0].successful_checks, 2);
        assert_eq!(aggregates[0].downtime_seconds, 3600);
        assert_eq!(aggregates[0].latency_sample_count, 2);
        assert_eq!(aggregates[0].latency_average_ms, Some(200));

        for period in illuin_core::LATENCY_PERIODS_HOURS {
            let after = storage
                .get_uptime_summary_at(monitor.id, period, now)
                .await
                .unwrap();
            assert_eq!(uptime_values(after), before[&period], "period {period}");
        }
        let latency_after = storage
            .get_latency_summary_at(monitor.id, 168, now)
            .await
            .unwrap();
        assert_eq!(latency_after.sample_count, 3);
        assert_eq!(latency_after.p50_ms, Some(200));
        assert_eq!(latency_after.p95_ms, Some(300));

        let second = storage.enforce_retention_at(1, now).await.unwrap();
        assert_eq!(second.aggregated_hours, 0);
        assert_eq!(second.purged_checks, 0);
        assert_eq!(
            storage
                .list_hourly_aggregates(monitor.id)
                .await
                .unwrap()
                .len(),
            2
        );
        assert!(storage.enforce_retention_at(0, now).await.is_err());
    }

    #[tokio::test]
    async fn retention_uses_exact_day_boundaries() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = push_monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let now = "2026-01-31T12:30:00Z".parse::<jiff::Timestamp>().unwrap();
        for timestamp in [
            "2026-01-30T12:29:59.999999999Z",
            "2026-01-30T12:30:00Z",
            "2026-01-31T12:00:00Z",
        ] {
            storage
                .record_check(&check_at(monitor.id, timestamp.parse().unwrap(), true, 10))
                .await
                .unwrap();
        }

        let report = storage.enforce_retention_at(1, now).await.unwrap();

        assert_eq!(report.purged_checks, 1);
        let remaining = storage.get_checks(monitor.id, 10).await.unwrap();
        assert_eq!(remaining.len(), 2);
        assert!(remaining
            .iter()
            .any(|check| check.timestamp == "2026-01-30T12:30:00Z".parse().unwrap()));
        assert!(remaining
            .iter()
            .any(|check| check.timestamp == "2026-01-31T12:00:00Z".parse().unwrap()));
    }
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
        assert_eq!(fetched.role, UserRole::Owner);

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
        let owner = test_user("alice");
        storage.create_user(&owner).await.unwrap();
        let user = User::new(
            "bob".to_string(),
            "hashed-password".to_string(),
            UserRole::Viewer,
        );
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

        assert_eq!(storage.count_users().await.unwrap(), 1);
        assert!(storage
            .get_session_user("token-hash")
            .await
            .unwrap()
            .is_none());
        assert!(storage.delete_user(owner.id).await.is_err());
        assert_eq!(storage.count_users().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn first_owner_defaults_role_changes_and_restart_are_persistent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("roles.db");
        let storage = SqliteStorage::new(&path).await.unwrap();
        storage.migrate().await.unwrap();
        let first = User::new("first".to_string(), "hash".to_string(), UserRole::Admin);
        storage.create_user(&first).await.unwrap();
        let second = User::new("second".to_string(), "hash".to_string(), UserRole::Viewer);
        storage.create_user(&second).await.unwrap();
        assert_eq!(
            storage
                .get_user_by_username("first")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Owner
        );
        assert_eq!(
            storage
                .get_user_by_username("second")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Viewer
        );
        assert!(storage
            .update_user_role(first.id, UserRole::Viewer)
            .await
            .is_err());
        assert!(storage
            .update_user_role(second.id, UserRole::Admin)
            .await
            .unwrap());
        assert!(storage
            .update_user_role(second.id, UserRole::Owner)
            .await
            .unwrap());
        assert!(storage
            .update_user_role(first.id, UserRole::Viewer)
            .await
            .unwrap());

        let reopened = SqliteStorage::new(&path).await.unwrap();
        reopened.migrate().await.unwrap();
        assert_eq!(
            reopened
                .get_user_by_username("first")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Viewer
        );
        assert_eq!(
            reopened
                .get_user_by_username("second")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Owner
        );
    }

    #[tokio::test]
    async fn migration_promotes_legacy_first_user_and_denies_unknown_roles() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy.db");
        {
            let connection = rusqlite::Connection::open(&path).unwrap();
            for migration in &MIGRATIONS[..7] {
                connection.execute_batch(migration).unwrap();
            }
            for (id, username, role, created_at) in [
                (
                    "00000000-0000-0000-0000-000000000001",
                    "legacy-admin",
                    "admin",
                    "2024-01-01T00:00:00Z",
                ),
                (
                    "00000000-0000-0000-0000-000000000002",
                    "legacy-unknown",
                    "unexpected",
                    "2025-01-01T00:00:00Z",
                ),
            ] {
                connection.execute(
                    "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?1, ?2, 'hash', ?3, ?4)",
                    rusqlite::params![id, username, role, created_at],
                ).unwrap();
            }
        }
        let storage = SqliteStorage::new(&path).await.unwrap();
        storage.migrate().await.unwrap();
        assert_eq!(
            storage
                .get_user_by_username("legacy-admin")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Owner
        );
        assert_eq!(
            storage
                .get_user_by_username("legacy-unknown")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Viewer
        );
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
