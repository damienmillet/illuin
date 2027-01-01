//! Storage trait definition.
//!
//! This trait abstracts the storage backend, allowing SQLite (default)
//! and future PostgreSQL support without changing the rest of the codebase.

use async_trait::async_trait;
use illuin_core::{
    CheckResult, HourlyAggregate, Incident, LatencySummary, MaintenanceState, MaintenanceWindow,
    Monitor, MonitorFilter, MonitorState, RetentionReport, StatusPage, StatusPageMonitor,
    StatusTimeline, UptimeSummary, User, UserRole,
};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTokenRecord {
    pub token_hash: String,
    pub created_at: jiff::Timestamp,
    pub last_heartbeat_at: Option<jiff::Timestamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcknowledgementOutcome {
    Acknowledged,
    NotFound,
    Resolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiTokenScope {
    Read,
    Write,
}

impl ApiTokenScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiTokenRecord {
    pub id: Uuid,
    pub name: String,
    pub token_hash: String,
    pub scope: ApiTokenScope,
    pub created_at: jiff::Timestamp,
    pub revoked_at: Option<jiff::Timestamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationKind {
    Initial,
    Reminder,
    Recovery,
}

impl NotificationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Reminder => "reminder",
            Self::Recovery => "recovery",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationDelivery {
    pub incident_id: Uuid,
    pub channel_key: String,
    pub kind: NotificationKind,
    pub last_attempt_at: jiff::Timestamp,
    pub send_count: u32,
}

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

    /// List monitors matching literal metadata and effective operational-state filters.
    async fn list_monitors_filtered(&self, filter: &MonitorFilter) -> anyhow::Result<Vec<Monitor>> {
        let monitors = self.list_monitors().await?;
        let mut filtered = Vec::new();
        for monitor in monitors {
            if !filter.matches_metadata(&monitor) {
                continue;
            }
            if filter.status.is_some() {
                let state = self
                    .get_monitor_state(monitor.id)
                    .await?
                    .unwrap_or_default();
                if !filter.matches_status(&monitor, state) {
                    continue;
                }
            }
            filtered.push(monitor);
        }
        Ok(filtered)
    }

    async fn get_monitor_state(&self, id: Uuid) -> anyhow::Result<Option<MonitorState>>;

    /// Update an existing monitor.
    async fn update_monitor(&self, monitor: &Monitor) -> anyhow::Result<()>;

    /// Delete a monitor and all its associated data.
    async fn delete_monitor(&self, id: Uuid) -> anyhow::Result<()>;

    /// Update the state of a monitor.
    async fn set_monitor_state(&self, id: Uuid, state: MonitorState) -> anyhow::Result<()>;

    async fn set_push_token(
        &self,
        monitor_id: Uuid,
        token_hash: &str,
        created_at: jiff::Timestamp,
    ) -> anyhow::Result<()>;

    async fn get_push_token(&self, monitor_id: Uuid) -> anyhow::Result<Option<PushTokenRecord>>;

    async fn delete_push_token(&self, monitor_id: Uuid) -> anyhow::Result<()>;

    async fn record_push_heartbeat(
        &self,
        monitor_id: Uuid,
        timestamp: jiff::Timestamp,
    ) -> anyhow::Result<()>;

    async fn create_maintenance_window(&self, window: &MaintenanceWindow) -> anyhow::Result<()>;

    async fn get_maintenance_window(&self, id: Uuid) -> anyhow::Result<Option<MaintenanceWindow>>;

    async fn list_maintenance_windows(&self) -> anyhow::Result<Vec<MaintenanceWindow>>;

    async fn update_maintenance_window(&self, window: &MaintenanceWindow) -> anyhow::Result<()>;

    async fn delete_maintenance_window(&self, id: Uuid) -> anyhow::Result<()>;

    async fn create_maintenance_state(&self, state: &MaintenanceState) -> anyhow::Result<()>;

    async fn list_maintenance_states(&self) -> anyhow::Result<Vec<MaintenanceState>>;

    async fn delete_maintenance_state(&self, monitor_id: Uuid) -> anyhow::Result<()>;

    // --- Check results ---

    /// Record a check result.
    async fn record_check(&self, result: &CheckResult) -> anyhow::Result<()>;

    /// Get recent check results for a monitor.
    async fn get_checks(&self, monitor_id: Uuid, limit: usize) -> anyhow::Result<Vec<CheckResult>>;

    /// Purge check results older than the given number of days.
    async fn purge_old_checks(&self, older_than_days: u32) -> anyhow::Result<u64>;

    async fn enforce_retention(
        &self,
        retention_days: u32,
        now: jiff::Timestamp,
    ) -> anyhow::Result<RetentionReport>;

    async fn list_hourly_aggregates(
        &self,
        monitor_id: Uuid,
    ) -> anyhow::Result<Vec<HourlyAggregate>>;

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
    async fn acknowledge_incident(&self, id: Uuid) -> anyhow::Result<AcknowledgementOutcome>;

    /// Increment the notification count for an incident.
    async fn increment_notification_count(&self, id: Uuid) -> anyhow::Result<()>;

    async fn list_notification_deliveries(
        &self,
        incident_id: Uuid,
    ) -> anyhow::Result<Vec<NotificationDelivery>>;

    async fn record_notification_attempt(
        &self,
        incident_id: Uuid,
        channel_key: &str,
        kind: NotificationKind,
        attempted_at: jiff::Timestamp,
        sent: bool,
    ) -> anyhow::Result<()>;

    // --- Uptime summaries ---

    /// Calculate uptime summary for a monitor over a period.
    async fn get_uptime_summary(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
    ) -> anyhow::Result<UptimeSummary>;

    async fn get_latency_summary(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
    ) -> anyhow::Result<LatencySummary>;

    // --- Status pages ---

    /// Return whether a monitor is associated with at least one published page.
    async fn is_monitor_public(&self, monitor_id: Uuid) -> anyhow::Result<bool>;

    /// Build the 90-bucket, 24-hour public timeline ending at the given UTC instant.
    async fn get_status_timeline(
        &self,
        monitor_id: Uuid,
        end: jiff::Timestamp,
    ) -> anyhow::Result<StatusTimeline>;

    /// Create a status page and its ordered monitor associations atomically.
    async fn create_status_page(
        &self,
        page: &StatusPage,
        monitors: &[StatusPageMonitor],
    ) -> anyhow::Result<()>;

    async fn get_status_page(&self, id: Uuid) -> anyhow::Result<Option<StatusPage>>;

    async fn get_status_page_by_slug(&self, slug: &str) -> anyhow::Result<Option<StatusPage>>;

    async fn list_status_pages(&self) -> anyhow::Result<Vec<StatusPage>>;

    /// Update a status page and replace its ordered monitor associations atomically.
    async fn update_status_page(
        &self,
        page: &StatusPage,
        monitors: &[StatusPageMonitor],
    ) -> anyhow::Result<()>;

    /// Delete a status page and cascade to its monitor associations.
    async fn delete_status_page(&self, id: Uuid) -> anyhow::Result<()>;

    async fn list_status_page_monitors(
        &self,
        status_page_id: Uuid,
    ) -> anyhow::Result<Vec<StatusPageMonitor>>;

    // --- Scoped API tokens ---

    async fn create_api_token(&self, token: &ApiTokenRecord) -> anyhow::Result<()>;
    async fn list_api_tokens(&self) -> anyhow::Result<Vec<ApiTokenRecord>>;
    async fn revoke_api_token(&self, id: Uuid, revoked_at: jiff::Timestamp)
        -> anyhow::Result<bool>;

    // --- Users & sessions ---

    /// Create a new user.
    async fn create_user(&self, user: &User) -> anyhow::Result<()>;

    /// Get a user by username.
    async fn get_user_by_username(&self, username: &str) -> anyhow::Result<Option<User>>;

    /// List all users.
    async fn list_users(&self) -> anyhow::Result<Vec<User>>;

    /// Count all users.
    async fn count_users(&self) -> anyhow::Result<u64>;

    /// Change a user's role without removing the last owner.
    async fn update_user_role(&self, id: Uuid, role: UserRole) -> anyhow::Result<bool>;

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
