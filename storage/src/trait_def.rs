//! Storage trait definition.
//!
//! This trait abstracts the storage backend, allowing SQLite (default)
//! and future PostgreSQL support without changing the rest of the codebase.

use async_trait::async_trait;
use illuin_core::{CheckResult, Incident, Monitor, MonitorState, UptimeSummary, User};
use uuid::Uuid;

/// Storage backend trait.
///
/// All operations are async. Implementations must be thread-safe.
#[async_trait]
pub trait Storage: Send + Sync {
    /// Run database migrations.
    async fn migrate(&self) -> anyhow::Result<()>;

    // --- Monitors ---

    /// Create a new monitor.
    async fn create_monitor(&self, monitor: &Monitor) -> anyhow::Result<()>;

    /// Get a monitor by ID.
    async fn get_monitor(&self, id: Uuid) -> anyhow::Result<Option<Monitor>>;

    /// List all monitors.
    async fn list_monitors(&self) -> anyhow::Result<Vec<Monitor>>;

    async fn get_monitor_state(&self, id: Uuid) -> anyhow::Result<Option<MonitorState>>;

    /// Update an existing monitor.
    async fn update_monitor(&self, monitor: &Monitor) -> anyhow::Result<()>;

    /// Delete a monitor and all its associated data.
    async fn delete_monitor(&self, id: Uuid) -> anyhow::Result<()>;

    /// Update the state of a monitor.
    async fn set_monitor_state(&self, id: Uuid, state: MonitorState) -> anyhow::Result<()>;

    // --- Check results ---

    /// Record a check result.
    async fn record_check(&self, result: &CheckResult) -> anyhow::Result<()>;

    /// Get recent check results for a monitor.
    async fn get_checks(&self, monitor_id: Uuid, limit: usize) -> anyhow::Result<Vec<CheckResult>>;

    /// Purge check results older than the given number of days.
    async fn purge_old_checks(&self, older_than_days: u32) -> anyhow::Result<u64>;

    // --- Incidents ---

    /// Create a new incident.
    async fn create_incident(&self, incident: &Incident) -> anyhow::Result<()>;

    /// Get an incident by ID.
    async fn get_incident(&self, id: Uuid) -> anyhow::Result<Option<Incident>>;

    /// List incidents for a monitor.
    async fn list_incidents(&self, monitor_id: Uuid) -> anyhow::Result<Vec<Incident>>;

    /// List all ongoing (unresolved) incidents.
    async fn list_ongoing_incidents(&self) -> anyhow::Result<Vec<Incident>>;

    /// Resolve an incident.
    async fn resolve_incident(&self, id: Uuid) -> anyhow::Result<()>;

    /// Acknowledge an incident (stops reminders).
    async fn acknowledge_incident(&self, id: Uuid) -> anyhow::Result<()>;

    /// Increment the notification count for an incident.
    async fn increment_notification_count(&self, id: Uuid) -> anyhow::Result<()>;

    // --- Uptime summaries ---

    /// Calculate uptime summary for a monitor over a period.
    async fn get_uptime_summary(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
    ) -> anyhow::Result<UptimeSummary>;

    // --- Users & sessions ---

    /// Create a new user.
    async fn create_user(&self, user: &User) -> anyhow::Result<()>;

    /// Get a user by username.
    async fn get_user_by_username(&self, username: &str) -> anyhow::Result<Option<User>>;

    /// List all users.
    async fn list_users(&self) -> anyhow::Result<Vec<User>>;

    /// Count all users.
    async fn count_users(&self) -> anyhow::Result<u64>;

    /// Delete a user and all their sessions.
    async fn delete_user(&self, id: Uuid) -> anyhow::Result<()>;

    /// Create a session. `token_hash` is the SHA-256 hash of the session token.
    async fn create_session(
        &self,
        token_hash: &str,
        user_id: Uuid,
        expires_at: jiff::Timestamp,
    ) -> anyhow::Result<()>;

    /// Get the user attached to a session token hash, if the session exists
    /// and is not expired.
    async fn get_session_user(&self, token_hash: &str) -> anyhow::Result<Option<User>>;

    /// Delete a session by token hash.
    async fn delete_session(&self, token_hash: &str) -> anyhow::Result<()>;

    /// Delete all expired sessions.
    async fn delete_expired_sessions(&self) -> anyhow::Result<u64>;
}
