use crate::notifications::{NotificationRuntime, NotificationTestResult};
use anyhow::anyhow;
use illuin_checker::create_checker;
use illuin_core::{
    CheckDetails, CheckResult, IncidentCause, MaintenanceState, MaintenanceWindow, Monitor,
    MonitorConfig, MonitorState, Scheduler, StateMachine,
};
use illuin_notify::NotificationManager;
use illuin_storage::{AcknowledgementOutcome, Storage};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatOutcome {
    Recorded,
    Unauthorized,
    Disabled,
}

#[derive(Debug)]
pub struct MonitorInMaintenance;

impl std::fmt::Display for MonitorInMaintenance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Monitor is in maintenance")
    }
}

impl std::error::Error for MonitorInMaintenance {}

#[derive(Clone)]
pub struct MonitorRuntime {
    storage: Arc<dyn Storage>,
    scheduler: Arc<Scheduler>,
    state_machine: Arc<Mutex<StateMachine>>,
    retention_days: u32,
    retention_interval: Duration,
    retention_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    maintenance_interval: Duration,
    maintenance_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    maintenance_lock: Arc<Mutex<()>>,
    notifications: NotificationRuntime,
    notification_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl MonitorRuntime {
    pub fn new(storage: Arc<dyn Storage>) -> Self {
        Self::new_with_retention(storage, 90)
    }

    pub fn new_with_retention(storage: Arc<dyn Storage>, retention_days: u32) -> Self {
        Self::build(
            storage,
            retention_days,
            Duration::from_secs(3600),
            Duration::from_secs(1),
            NotificationRuntime::disabled(),
        )
    }

    pub fn new_with_notifications(
        storage: Arc<dyn Storage>,
        retention_days: u32,
        reminder_interval: Duration,
        manager: NotificationManager,
        channel_keys: Vec<String>,
    ) -> Self {
        Self::build(
            storage,
            retention_days,
            Duration::from_secs(3600),
            Duration::from_secs(1),
            NotificationRuntime::new(
                manager,
                channel_keys,
                reminder_interval,
                Duration::from_secs(1),
            ),
        )
    }

    #[cfg(test)]
    fn new_with_retention_interval(
        storage: Arc<dyn Storage>,
        retention_days: u32,
        retention_interval: Duration,
    ) -> Self {
        Self::build(
            storage,
            retention_days,
            retention_interval,
            Duration::from_secs(1),
            NotificationRuntime::disabled(),
        )
    }

    #[cfg(test)]
    fn new_with_maintenance_interval(
        storage: Arc<dyn Storage>,
        maintenance_interval: Duration,
    ) -> Self {
        Self::build(
            storage,
            90,
            Duration::from_secs(3600),
            maintenance_interval,
            NotificationRuntime::disabled(),
        )
    }

    #[cfg(test)]
    fn new_with_notification_intervals(
        storage: Arc<dyn Storage>,
        manager: NotificationManager,
        channel_keys: Vec<String>,
        reminder_interval: Duration,
        poll_interval: Duration,
    ) -> Self {
        Self::build(
            storage,
            90,
            Duration::from_secs(3600),
            Duration::from_secs(1),
            NotificationRuntime::new(manager, channel_keys, reminder_interval, poll_interval),
        )
    }

    fn build(
        storage: Arc<dyn Storage>,
        retention_days: u32,
        retention_interval: Duration,
        maintenance_interval: Duration,
        notifications: NotificationRuntime,
    ) -> Self {
        let (check_tx, mut check_rx) = mpsc::channel::<(Monitor, CheckResult)>(1024);
        let scheduler = Arc::new(Scheduler::new(check_tx));
        let state_machine = Arc::new(Mutex::new(StateMachine::new()));
        let maintenance_lock = Arc::new(Mutex::new(()));
        let consumer_storage = storage.clone();
        let consumer_state_machine = state_machine.clone();
        let consumer_maintenance_lock = maintenance_lock.clone();
        let consumer_notifications = notifications.clone();

        tokio::spawn(async move {
            while let Some((monitor, result)) = check_rx.recv().await {
                if let Err(error) = process_result(
                    &consumer_storage,
                    &consumer_state_machine,
                    &monitor,
                    &result,
                    &consumer_maintenance_lock,
                    &consumer_notifications,
                )
                .await
                {
                    tracing::error!(
                        monitor_id = %monitor.id,
                        %error,
                        "Failed to process check result"
                    );
                }
            }
        });

        Self {
            storage,
            scheduler,
            state_machine,
            retention_days,
            retention_interval,
            retention_task: Arc::new(Mutex::new(None)),
            maintenance_interval,
            maintenance_task: Arc::new(Mutex::new(None)),
            maintenance_lock,
            notifications,
            notification_task: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn start(&self) -> anyhow::Result<()> {
        self.scheduler.start().await;
        self.storage
            .enforce_retention(self.retention_days, jiff::Timestamp::now())
            .await?;
        self.start_retention().await;
        self.reconcile_maintenance_at(jiff::Timestamp::now(), false)
            .await?;
        self.start_maintenance().await;
        if let Err(error) = self
            .reconcile_notifications_at(jiff::Timestamp::now())
            .await
        {
            tracing::error!(%error, "Failed to reconcile notifications");
        }
        self.start_notifications().await;
        let monitors = self.storage.list_monitors().await?;
        let ongoing_by_monitor: HashMap<_, _> = self
            .storage
            .list_ongoing_incidents()
            .await?
            .into_iter()
            .map(|incident| (incident.monitor_id, incident.id))
            .collect();
        for monitor in monitors {
            let state = self.storage.get_monitor_state(monitor.id).await?;
            self.state_machine.lock().await.restore_state(
                monitor.id,
                state.unwrap_or_default(),
                ongoing_by_monitor.get(&monitor.id).copied(),
            );
            if !monitor.enabled {
                continue;
            }
            if matches!(&monitor.config, MonitorConfig::Push { .. })
                && self.storage.get_push_token(monitor.id).await?.is_none()
            {
                let _ = self.replace_push_token(monitor.id).await?;
            }
            if matches!(state, Some(MonitorState::Maintenance) | None) {
                continue;
            }
            self.add_monitor(monitor).await;
        }
        Ok(())
    }

    async fn start_retention(&self) {
        let mut current_task = self.retention_task.lock().await;
        if current_task.is_some() {
            return;
        }
        let storage = self.storage.clone();
        let retention_days = self.retention_days;
        let retention_interval = self.retention_interval;
        *current_task = Some(tokio::spawn(async move {
            let start = tokio::time::Instant::now() + retention_interval;
            let mut interval = tokio::time::interval_at(start, retention_interval);
            loop {
                interval.tick().await;
                if let Err(error) = storage
                    .enforce_retention(retention_days, jiff::Timestamp::now())
                    .await
                {
                    tracing::error!(%error, "Failed to enforce check retention");
                }
            }
        }));
    }

    async fn start_maintenance(&self) {
        let mut current_task = self.maintenance_task.lock().await;
        if current_task.is_some() {
            return;
        }
        let runtime = self.clone();
        let maintenance_interval = self.maintenance_interval;
        *current_task = Some(tokio::spawn(async move {
            let start = tokio::time::Instant::now() + maintenance_interval;
            let mut interval = tokio::time::interval_at(start, maintenance_interval);
            loop {
                interval.tick().await;
                if let Err(error) = runtime.reconcile_maintenance().await {
                    tracing::error!(%error, "Failed to reconcile maintenance windows");
                }
            }
        }));
    }

    async fn start_notifications(&self) {
        if !self.notifications.has_channels() {
            return;
        }
        let mut current_task = self.notification_task.lock().await;
        if current_task.is_some() {
            return;
        }
        let runtime = self.clone();
        let poll_interval = self.notifications.poll_interval();
        *current_task = Some(tokio::spawn(async move {
            let start = tokio::time::Instant::now() + poll_interval;
            let mut interval = tokio::time::interval_at(start, poll_interval);
            loop {
                interval.tick().await;
                if let Err(error) = runtime
                    .reconcile_notifications_at(jiff::Timestamp::now())
                    .await
                {
                    tracing::error!(%error, "Failed to reconcile notifications");
                }
            }
        }));
    }

    async fn reconcile_notifications_at(&self, now: jiff::Timestamp) -> anyhow::Result<()> {
        let _guard = self.maintenance_lock.lock().await;
        self.notifications.reconcile_all(&self.storage, now).await
    }

    pub async fn stop(&self) {
        if let Some(task) = self.retention_task.lock().await.take() {
            task.abort();
        }
        if let Some(task) = self.maintenance_task.lock().await.take() {
            task.abort();
        }
        if let Some(task) = self.notification_task.lock().await.take() {
            task.abort();
        }
        self.scheduler.stop().await;
    }

    pub(crate) async fn send_notification_tests(
        &self,
        channel: Option<&str>,
    ) -> Option<Vec<NotificationTestResult>> {
        self.notifications.send_tests(channel).await
    }

    pub async fn active_count(&self) -> usize {
        self.scheduler.active_count().await
    }

    pub async fn create_maintenance_window(
        &self,
        mut window: MaintenanceWindow,
    ) -> anyhow::Result<MaintenanceWindow> {
        if window.id.is_nil() {
            window.id = Uuid::new_v4();
        }
        validate_maintenance_window(&self.storage, &window).await?;
        let _guard = self.maintenance_lock.lock().await;
        self.storage.create_maintenance_window(&window).await?;
        self.reconcile_maintenance_locked(jiff::Timestamp::now(), true)
            .await?;
        Ok(window)
    }

    pub async fn update_maintenance_window(
        &self,
        window: MaintenanceWindow,
    ) -> anyhow::Result<bool> {
        validate_maintenance_window(&self.storage, &window).await?;
        let _guard = self.maintenance_lock.lock().await;
        if self
            .storage
            .get_maintenance_window(window.id)
            .await?
            .is_none()
        {
            return Ok(false);
        }
        self.storage.update_maintenance_window(&window).await?;
        self.reconcile_maintenance_locked(jiff::Timestamp::now(), true)
            .await?;
        Ok(true)
    }

    pub async fn delete_maintenance_window(&self, id: Uuid) -> anyhow::Result<bool> {
        let _guard = self.maintenance_lock.lock().await;
        if self.storage.get_maintenance_window(id).await?.is_none() {
            return Ok(false);
        }
        self.storage.delete_maintenance_window(id).await?;
        self.reconcile_maintenance_locked(jiff::Timestamp::now(), true)
            .await?;
        Ok(true)
    }

    pub async fn reconcile_maintenance(&self) -> anyhow::Result<()> {
        self.reconcile_maintenance_at(jiff::Timestamp::now(), true)
            .await
    }

    async fn reconcile_maintenance_at(
        &self,
        now: jiff::Timestamp,
        resume_scheduler: bool,
    ) -> anyhow::Result<()> {
        let _guard = self.maintenance_lock.lock().await;
        self.reconcile_maintenance_locked(now, resume_scheduler)
            .await
    }

    async fn reconcile_maintenance_locked(
        &self,
        now: jiff::Timestamp,
        resume_scheduler: bool,
    ) -> anyhow::Result<()> {
        let windows = self.storage.list_maintenance_windows().await?;
        let monitors: HashMap<Uuid, Monitor> = self
            .storage
            .list_monitors()
            .await?
            .into_iter()
            .map(|monitor| (monitor.id, monitor))
            .collect();
        let states: HashMap<Uuid, MaintenanceState> = self
            .storage
            .list_maintenance_states()
            .await?
            .into_iter()
            .map(|state| (state.monitor_id, state))
            .collect();
        let mut active = HashMap::new();

        for window in windows {
            if !window.is_active_at(now)? {
                continue;
            }
            for monitor in monitors.values() {
                let matches = window.monitor_id == Some(monitor.id)
                    || window
                        .group
                        .as_ref()
                        .is_some_and(|group| monitor.group.as_ref() == Some(group));
                if matches {
                    active.entry(monitor.id).or_insert(window.id);
                }
            }
        }

        for (monitor_id, state) in &states {
            if active.contains_key(monitor_id) {
                continue;
            }
            self.storage
                .set_monitor_state(*monitor_id, state.previous_state)
                .await?;
            self.storage.delete_maintenance_state(*monitor_id).await?;
            let incident_id = ongoing_incident_id(&self.storage, *monitor_id).await?;
            self.state_machine.lock().await.restore_state(
                *monitor_id,
                state.previous_state,
                incident_id,
            );
            if resume_scheduler && state.previous_state != MonitorState::Maintenance {
                if let Some(monitor) = monitors.get(monitor_id) {
                    if monitor.enabled {
                        self.add_monitor(monitor.clone()).await;
                    }
                }
            }
        }

        for (monitor_id, window_id) in active {
            if !monitors.contains_key(&monitor_id) {
                continue;
            }
            let existing_state = states.get(&monitor_id);
            let current_state = self.storage.get_monitor_state(monitor_id).await?;
            let in_memory_state = self.state_machine.lock().await.get_state(monitor_id);
            if existing_state.is_none() {
                let previous_state = current_state.unwrap_or(MonitorState::Up);
                self.storage
                    .create_maintenance_state(&MaintenanceState {
                        monitor_id,
                        window_id,
                        previous_state,
                    })
                    .await?;
            }
            if existing_state.is_none()
                || current_state != Some(MonitorState::Maintenance)
                || in_memory_state != MonitorState::Maintenance
            {
                self.storage
                    .set_monitor_state(monitor_id, MonitorState::Maintenance)
                    .await?;
                self.scheduler.remove_monitor(monitor_id).await;
                let incident_id = ongoing_incident_id(&self.storage, monitor_id).await?;
                self.state_machine.lock().await.restore_state(
                    monitor_id,
                    MonitorState::Maintenance,
                    incident_id,
                );
            }
        }

        Ok(())
    }

    pub async fn create_monitor(&self, monitor: Monitor) -> anyhow::Result<()> {
        self.create_monitor_with_token(monitor).await.map(|_| ())
    }

    pub async fn create_monitor_with_token(
        &self,
        monitor: Monitor,
    ) -> anyhow::Result<Option<String>> {
        validate_monitor(&monitor)?;
        self.storage.create_monitor(&monitor).await?;
        let push_token = if matches!(&monitor.config, MonitorConfig::Push { .. }) {
            Some(self.replace_push_token(monitor.id).await?)
        } else {
            None
        };
        if monitor.enabled {
            self.add_monitor(monitor).await;
        }
        self.reconcile_maintenance().await?;
        Ok(push_token)
    }

    pub async fn update_monitor(&self, monitor: Monitor) -> anyhow::Result<()> {
        validate_monitor(&monitor)?;
        self.storage.update_monitor(&monitor).await?;
        if matches!(&monitor.config, MonitorConfig::Push { .. }) {
            if self.storage.get_push_token(monitor.id).await?.is_none() {
                let _ = self.replace_push_token(monitor.id).await?;
            }
        } else {
            self.storage.delete_push_token(monitor.id).await?;
        }
        self.scheduler.remove_monitor(monitor.id).await;
        let state = self.storage.get_monitor_state(monitor.id).await?;
        if monitor.enabled && !matches!(state, Some(MonitorState::Maintenance) | None) {
            self.add_monitor(monitor).await;
        }
        self.reconcile_maintenance().await
    }

    pub async fn delete_monitor(&self, id: Uuid) -> anyhow::Result<()> {
        self.storage.delete_monitor(id).await?;
        self.scheduler.remove_monitor(id).await;
        self.reconcile_maintenance().await
    }

    pub async fn rotate_push_token(&self, id: Uuid) -> anyhow::Result<Option<String>> {
        let Some(monitor) = self.storage.get_monitor(id).await? else {
            return Ok(None);
        };
        if !matches!(&monitor.config, MonitorConfig::Push { .. }) {
            return Ok(None);
        }
        Ok(Some(self.replace_push_token(id).await?))
    }

    pub async fn record_heartbeat(
        &self,
        id: Uuid,
        token: &str,
    ) -> anyhow::Result<HeartbeatOutcome> {
        let _guard = self.maintenance_lock.lock().await;
        let Some(monitor) = self.storage.get_monitor(id).await? else {
            return Ok(HeartbeatOutcome::Unauthorized);
        };
        if !matches!(&monitor.config, MonitorConfig::Push { .. }) {
            return Ok(HeartbeatOutcome::Unauthorized);
        }
        let Some(record) = self.storage.get_push_token(id).await? else {
            return Ok(HeartbeatOutcome::Unauthorized);
        };
        let actual_hash = hash_push_token(token);
        if !bool::from(record.token_hash.as_bytes().ct_eq(actual_hash.as_bytes())) {
            return Ok(HeartbeatOutcome::Unauthorized);
        }
        if !monitor.enabled
            || matches!(
                self.storage.get_monitor_state(id).await?,
                Some(MonitorState::Maintenance)
            )
        {
            return Ok(HeartbeatOutcome::Disabled);
        }

        let now = jiff::Timestamp::now();
        self.storage.record_push_heartbeat(id, now).await?;
        let result = CheckResult {
            monitor_id: id,
            timestamp: now,
            success: true,
            latency_ms: 0,
            error: None,
            cause: None,
            details: CheckDetails::default(),
        };
        let recorded = process_result_locked(
            &self.storage,
            &self.state_machine,
            &monitor,
            &result,
            &self.notifications,
        )
        .await?;
        Ok(if recorded {
            HeartbeatOutcome::Recorded
        } else {
            HeartbeatOutcome::Disabled
        })
    }

    pub async fn set_monitor_state(&self, id: Uuid, state: MonitorState) -> anyhow::Result<()> {
        let _guard = self.maintenance_lock.lock().await;
        self.storage.set_monitor_state(id, state).await?;
        self.scheduler.remove_monitor(id).await;
        let incident_id = ongoing_incident_id(&self.storage, id).await?;
        self.state_machine
            .lock()
            .await
            .restore_state(id, state, incident_id);
        if state != MonitorState::Maintenance {
            if let Some(monitor) = self.storage.get_monitor(id).await? {
                if monitor.enabled {
                    self.add_monitor(monitor).await;
                }
            }
        }
        self.reconcile_maintenance_locked(jiff::Timestamp::now(), true)
            .await
    }

    pub async fn acknowledge_incident(&self, id: Uuid) -> anyhow::Result<AcknowledgementOutcome> {
        let _guard = self.maintenance_lock.lock().await;
        self.storage.acknowledge_incident(id).await
    }

    pub async fn run_now(&self, id: Uuid) -> anyhow::Result<Option<CheckResult>> {
        let Some(monitor) = self.storage.get_monitor(id).await? else {
            return Ok(None);
        };
        if matches!(
            self.storage.get_monitor_state(id).await?,
            Some(MonitorState::Maintenance)
        ) {
            return Err(MonitorInMaintenance.into());
        }
        let result = self.execute_check(&monitor).await;
        let recorded = process_result(
            &self.storage,
            &self.state_machine,
            &monitor,
            &result,
            &self.maintenance_lock,
            &self.notifications,
        )
        .await?;
        if !recorded {
            return Err(MonitorInMaintenance.into());
        }
        Ok(Some(result))
    }

    async fn add_monitor(&self, monitor: Monitor) {
        let runtime = self.clone();
        self.scheduler
            .add_monitor(monitor, move |monitor| {
                let runtime = runtime.clone();
                async move { runtime.execute_check(&monitor).await }
            })
            .await;
    }

    async fn replace_push_token(&self, id: Uuid) -> anyhow::Result<String> {
        let token = generate_push_token();
        self.storage
            .set_push_token(id, &hash_push_token(&token), jiff::Timestamp::now())
            .await?;
        Ok(token)
    }

    async fn execute_check(&self, monitor: &Monitor) -> CheckResult {
        if matches!(&monitor.config, MonitorConfig::Push { .. }) {
            return self.execute_push_check(monitor).await;
        }
        match create_checker(monitor).check(monitor).await {
            Ok(result) => result,
            Err(error) => CheckResult::failure(
                monitor.id,
                0,
                error.to_string(),
                IncidentCause::Unknown,
                CheckDetails::default(),
            ),
        }
    }

    async fn execute_push_check(&self, monitor: &Monitor) -> CheckResult {
        let grace_seconds = match &monitor.config {
            MonitorConfig::Push { grace_seconds } => *grace_seconds,
            _ => 0,
        };
        let record = match self.storage.get_push_token(monitor.id).await {
            Ok(Some(record)) => record,
            Ok(None) => {
                return CheckResult::failure(
                    monitor.id,
                    0,
                    "Push token is not configured".to_string(),
                    IncidentCause::Unknown,
                    CheckDetails::default(),
                );
            }
            Err(error) => {
                return CheckResult::failure(
                    monitor.id,
                    0,
                    error.to_string(),
                    IncidentCause::Unknown,
                    CheckDetails::default(),
                );
            }
        };
        let reference = record.last_heartbeat_at.unwrap_or(record.created_at);
        let now = jiff::Timestamp::now();
        let elapsed_seconds = now.as_second().saturating_sub(reference.as_second()).max(0) as u64;
        let allowed_seconds = monitor.interval_seconds.saturating_add(grace_seconds);

        if elapsed_seconds <= allowed_seconds {
            CheckResult {
                monitor_id: monitor.id,
                timestamp: now,
                success: true,
                latency_ms: 0,
                error: None,
                cause: None,
                details: CheckDetails::default(),
            }
        } else {
            CheckResult {
                monitor_id: monitor.id,
                timestamp: now,
                success: false,
                latency_ms: elapsed_seconds.saturating_mul(1000),
                error: Some(format!(
                    "No heartbeat received within {allowed_seconds} seconds"
                )),
                cause: Some(IncidentCause::Timeout),
                details: CheckDetails::default(),
            }
        }
    }
}

fn generate_push_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn hash_push_token(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

fn validate_monitor(monitor: &Monitor) -> anyhow::Result<()> {
    monitor
        .validate()
        .map_err(|errors| anyhow!(errors.join(", ")))
}

pub async fn validate_maintenance_window(
    storage: &Arc<dyn Storage>,
    window: &MaintenanceWindow,
) -> anyhow::Result<()> {
    window
        .validate()
        .map_err(|errors| anyhow!(errors.join(", ")))?;
    if let Some(monitor_id) = window.monitor_id {
        if storage.get_monitor(monitor_id).await?.is_none() {
            return Err(anyhow!("Maintenance window monitor does not exist"));
        }
    }
    Ok(())
}

async fn ongoing_incident_id(
    storage: &Arc<dyn Storage>,
    monitor_id: Uuid,
) -> anyhow::Result<Option<Uuid>> {
    Ok(storage
        .list_ongoing_incidents()
        .await?
        .into_iter()
        .find(|incident| incident.monitor_id == monitor_id)
        .map(|incident| incident.id))
}

async fn process_result(
    storage: &Arc<dyn Storage>,
    state_machine: &Arc<Mutex<StateMachine>>,
    monitor: &Monitor,
    result: &CheckResult,
    maintenance_lock: &Arc<Mutex<()>>,
    notifications: &NotificationRuntime,
) -> anyhow::Result<bool> {
    let _guard = maintenance_lock.lock().await;
    process_result_locked(storage, state_machine, monitor, result, notifications).await
}

async fn process_result_locked(
    storage: &Arc<dyn Storage>,
    state_machine: &Arc<Mutex<StateMachine>>,
    monitor: &Monitor,
    result: &CheckResult,
    notifications: &NotificationRuntime,
) -> anyhow::Result<bool> {
    if matches!(
        storage.get_monitor_state(monitor.id).await?,
        Some(MonitorState::Maintenance)
    ) {
        return Ok(false);
    }
    storage.record_check(result).await?;
    let transition = state_machine.lock().await.process_result(monitor, result);

    let state_changed = transition.state_changed();
    let new_state = transition.new_state;
    if let Some(incident) = transition.create_incident {
        storage.create_incident(&incident).await?;
        notifications
            .reconcile_incident(storage, monitor, &incident, result.timestamp)
            .await;
    }
    if let Some(incident_id) = transition.resolve_incident {
        storage.resolve_incident(incident_id).await?;
        match storage.get_incident(incident_id).await {
            Ok(Some(incident)) => {
                notifications
                    .reconcile_incident(storage, monitor, &incident, result.timestamp)
                    .await;
            }
            Ok(None) => {}
            Err(error) => {
                tracing::error!(%incident_id, %error, "Failed to load resolved incident for notification");
            }
        }
    }
    if state_changed {
        storage.set_monitor_state(monitor.id, new_state).await?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notifications::test_support::{count, manager, CallLog};
    use illuin_core::{DnsRecordType, MaintenanceRecurrence, MonitorConfig, MonitorType};
    use illuin_storage::SqliteStorage;

    fn monitor() -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Test".to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url: "https://example.com".to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: None,
                basic_auth_password: None,
                headers: Vec::new(),
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 86400,
            timeout_seconds: 30,
            retries: 3,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    fn maintenance_window(start: &str, end: &str) -> MaintenanceWindow {
        MaintenanceWindow {
            id: Uuid::new_v4(),
            name: "Deploy".to_string(),
            monitor_id: None,
            group: None,
            start: start.parse().unwrap(),
            end: end.parse().unwrap(),
            recurrence: MaintenanceRecurrence::None,
            timezone: "UTC".to_string(),
        }
    }

    #[tokio::test]
    async fn mutations_stay_synchronized_with_the_scheduler() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let runtime = MonitorRuntime::new(storage);
        runtime.start().await.unwrap();
        let monitor = monitor();
        let id = monitor.id;

        runtime.create_monitor(monitor.clone()).await.unwrap();
        assert_eq!(runtime.active_count().await, 1);

        let mut updated = monitor;
        updated.name = "Updated".to_string();
        runtime.update_monitor(updated).await.unwrap();
        assert_eq!(runtime.active_count().await, 1);

        runtime
            .set_monitor_state(id, MonitorState::Maintenance)
            .await
            .unwrap();
        assert_eq!(runtime.active_count().await, 0);

        runtime
            .set_monitor_state(id, MonitorState::Up)
            .await
            .unwrap();
        assert_eq!(runtime.active_count().await, 1);

        runtime.delete_monitor(id).await.unwrap();
        assert_eq!(runtime.active_count().await, 0);
        runtime.stop().await;
    }

    #[tokio::test]
    async fn start_restores_down_state_and_incident_for_recovery() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let mut monitor = monitor();
        monitor.id = uuid::Uuid::from_u128(999);
        monitor.interval_seconds = 3600;
        monitor.retries = 1;
        let id = monitor.id;
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_monitor_state(id, MonitorState::Down)
            .await
            .unwrap();
        let incident = illuin_core::Incident::new(
            id,
            illuin_core::IncidentCause::HttpCode,
            "Fixture failure".to_string(),
        );
        let incident_id = incident.id;
        storage.create_incident(&incident).await.unwrap();

        let runtime = MonitorRuntime::new(storage.clone());
        runtime.start().await.unwrap();
        let result = CheckResult::success(id, 1, CheckDetails::default());
        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &result,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();

        let restored = storage.get_incident(incident_id).await.unwrap().unwrap();
        assert!(restored.resolved_at.is_some());
        runtime.stop().await;
    }

    #[tokio::test]
    async fn periodic_checks_are_executed_and_persisted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });

        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let runtime = MonitorRuntime::new(storage.clone());
        runtime.start().await.unwrap();
        let mut monitor = monitor();
        monitor.interval_seconds = 1;
        monitor.timeout_seconds = 1;
        monitor.retries = 1;
        let MonitorConfig::Http { url, .. } = &mut monitor.config else {
            unreachable!();
        };
        *url = format!("http://{address}/health");
        let id = monitor.id;
        runtime.create_monitor(monitor).await.unwrap();

        let mut checks = Vec::new();
        for _ in 0..100 {
            checks = storage.get_checks(id, 10).await.unwrap();
            if !checks.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!checks.is_empty());
        assert!(checks[0].success);

        runtime.stop().await;
        shutdown_tx.send(()).unwrap();
        server.await.unwrap();
    }

    fn push_monitor() -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Nightly job".to_string(),
            monitor_type: illuin_core::MonitorType::Push,
            config: MonitorConfig::Push { grace_seconds: 30 },
            interval_seconds: 60,
            timeout_seconds: 0,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    #[tokio::test]
    async fn push_token_creation_and_rotation_return_only_raw_tokens() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let runtime = MonitorRuntime::new(storage.clone());

        let token = runtime
            .create_monitor_with_token(push_monitor())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(token.len(), 64);
        let monitor = storage.list_monitors().await.unwrap().remove(0);
        let record = storage.get_push_token(monitor.id).await.unwrap().unwrap();
        assert_eq!(record.token_hash, hash_push_token(&token));
        assert_ne!(record.token_hash, token);

        let rotated = runtime
            .rotate_push_token(monitor.id)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(rotated, token);
        let record = storage.get_push_token(monitor.id).await.unwrap().unwrap();
        assert_eq!(record.token_hash, hash_push_token(&rotated));
    }

    #[tokio::test]
    async fn missed_heartbeat_creates_incident_and_valid_heartbeat_recovers() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let monitor = push_monitor();
        let token = "test-heartbeat-token";
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_push_token(
                monitor.id,
                &hash_push_token(token),
                "2000-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap(),
            )
            .await
            .unwrap();
        let runtime = MonitorRuntime::new(storage.clone());

        let result = runtime.execute_push_check(&monitor).await;
        assert!(!result.success);
        assert_eq!(result.cause, Some(IncidentCause::Timeout));
        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &result,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Down)
        );
        assert_eq!(storage.list_ongoing_incidents().await.unwrap().len(), 1);

        assert_eq!(
            runtime
                .record_heartbeat(monitor.id, "wrong-token")
                .await
                .unwrap(),
            HeartbeatOutcome::Unauthorized
        );
        assert_eq!(storage.list_ongoing_incidents().await.unwrap().len(), 1);

        assert_eq!(
            runtime.record_heartbeat(monitor.id, token).await.unwrap(),
            HeartbeatOutcome::Recorded
        );
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Up)
        );
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());
        assert!(storage
            .get_checks(monitor.id, 10)
            .await
            .unwrap()
            .iter()
            .any(|check| check.success));
    }

    #[tokio::test]
    async fn dns_runtime_honors_retries_and_recovers() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let runtime = MonitorRuntime::new(storage.clone());
        let monitor = Monitor {
            id: Uuid::new_v4(),
            name: "DNS runtime".to_string(),
            monitor_type: MonitorType::Dns,
            config: MonitorConfig::Dns {
                host: "timeout.test.".to_string(),
                record_type: DnsRecordType::A,
                expected_value: None,
                resolver: Some("127.0.0.1:9".to_string()),
            },
            interval_seconds: 60,
            timeout_seconds: 1,
            retries: 2,
            enabled: true,
            group: None,
            tags: Vec::new(),
        };
        runtime.create_monitor(monitor.clone()).await.unwrap();

        let first = runtime.run_now(monitor.id).await.unwrap().unwrap();
        assert!(!first.success);
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());

        let second = runtime.run_now(monitor.id).await.unwrap().unwrap();
        assert!(!second.success);
        assert_eq!(storage.list_ongoing_incidents().await.unwrap().len(), 1);

        let mut recovered = monitor.clone();
        recovered.config = MonitorConfig::Dns {
            host: "localhost".to_string(),
            record_type: DnsRecordType::A,
            expected_value: None,
            resolver: None,
        };
        runtime.update_monitor(recovered).await.unwrap();
        let result = runtime.run_now(monitor.id).await.unwrap().unwrap();
        assert!(result.success, "{:?}", result.error);
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn degraded_results_persist_and_escalate_without_duplicate_incidents() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let runtime = MonitorRuntime::new(storage.clone());
        let monitor = Monitor {
            id: Uuid::new_v4(),
            name: "TLS runtime".to_string(),
            monitor_type: MonitorType::Tls,
            config: MonitorConfig::Tls {
                host: "localhost".to_string(),
                port: 443,
                warning_days: 21,
            },
            interval_seconds: 60,
            timeout_seconds: 5,
            retries: 2,
            enabled: true,
            group: None,
            tags: Vec::new(),
        };
        runtime.create_monitor(monitor.clone()).await.unwrap();
        let details = CheckDetails {
            state: Some(MonitorState::Degraded),
            ..Default::default()
        };
        let degraded = CheckResult {
            monitor_id: monitor.id,
            timestamp: jiff::Timestamp::now(),
            success: true,
            latency_ms: 1,
            error: Some("Certificate expires soon".to_string()),
            cause: Some(IncidentCause::Ssl),
            details,
        };

        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &degraded,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());
        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &degraded,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        let incidents = storage.list_ongoing_incidents().await.unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].state, MonitorState::Degraded);
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Degraded)
        );
        assert_eq!(
            storage.get_checks(monitor.id, 1).await.unwrap()[0]
                .details
                .state,
            Some(MonitorState::Degraded)
        );
        let degraded_incident_id = incidents[0].id;

        let failure = CheckResult::failure(
            monitor.id,
            1,
            "Certificate expired".to_string(),
            IncidentCause::Ssl,
            CheckDetails::default(),
        );
        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &failure,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &failure,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        let incidents = storage.list_ongoing_incidents().await.unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].state, MonitorState::Down);
        assert_ne!(incidents[0].id, degraded_incident_id);

        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &CheckResult::success(monitor.id, 1, CheckDetails::default()),
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Up)
        );
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn maintenance_suppresses_results_and_restores_incident_state_after_overlaps() {
        let storage: Arc<dyn Storage> = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let runtime = MonitorRuntime::new(storage.clone());
        let mut monitor = monitor();
        monitor.retries = 1;
        runtime.create_monitor(monitor.clone()).await.unwrap();
        let failure = CheckResult::failure(
            monitor.id,
            1,
            "Timeout".to_string(),
            IncidentCause::Timeout,
            CheckDetails::default(),
        );
        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &failure,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        let incident_id = storage.list_ongoing_incidents().await.unwrap()[0].id;
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Down)
        );

        let first = MaintenanceWindow {
            monitor_id: Some(monitor.id),
            ..maintenance_window("2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z")
        };
        let second = MaintenanceWindow {
            monitor_id: Some(monitor.id),
            ..maintenance_window("2026-01-01T00:30:00Z", "2026-01-01T02:00:00Z")
        };
        storage.create_maintenance_window(&first).await.unwrap();
        storage.create_maintenance_window(&second).await.unwrap();

        runtime
            .reconcile_maintenance_at("2026-01-01T00:15:00Z".parse().unwrap(), true)
            .await
            .unwrap();
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Maintenance)
        );
        assert_eq!(runtime.active_count().await, 0);
        assert_eq!(
            storage.list_maintenance_states().await.unwrap()[0].previous_state,
            MonitorState::Down
        );

        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &failure,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        assert_eq!(storage.get_checks(monitor.id, 10).await.unwrap().len(), 1);
        assert_eq!(storage.list_ongoing_incidents().await.unwrap().len(), 1);
        let error = runtime.run_now(monitor.id).await.unwrap_err();
        assert!(error.downcast_ref::<MonitorInMaintenance>().is_some());

        storage.delete_maintenance_window(first.id).await.unwrap();
        runtime
            .reconcile_maintenance_at("2026-01-01T01:30:00Z".parse().unwrap(), true)
            .await
            .unwrap();
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Maintenance)
        );
        assert_eq!(storage.list_maintenance_states().await.unwrap().len(), 1);

        runtime
            .reconcile_maintenance_at("2026-01-01T02:00:00Z".parse().unwrap(), true)
            .await
            .unwrap();
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Down)
        );
        assert_eq!(runtime.active_count().await, 1);
        assert!(storage.list_maintenance_states().await.unwrap().is_empty());

        process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &CheckResult::success(monitor.id, 1, CheckDetails::default()),
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());
        assert_eq!(
            storage
                .get_incident(incident_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            MonitorState::Up
        );
        assert_eq!(storage.list_incidents(monitor.id).await.unwrap().len(), 1);
        runtime.stop().await;
    }

    #[tokio::test]
    async fn group_maintenance_survives_restart_and_ends_automatically() {
        let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let mut monitor = monitor();
        monitor.group = Some("web".to_string());
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_monitor_state(monitor.id, MonitorState::Degraded)
            .await
            .unwrap();
        let start = jiff::Timestamp::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap();
        let end = jiff::Timestamp::now()
            .checked_add(Duration::from_secs(2))
            .unwrap();
        let window = MaintenanceWindow {
            group: Some("web".to_string()),
            start,
            end,
            ..maintenance_window("2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z")
        };
        storage.create_maintenance_window(&window).await.unwrap();
        let dyn_storage: Arc<dyn Storage> = storage.clone();

        let runtime = MonitorRuntime::new_with_maintenance_interval(
            dyn_storage.clone(),
            Duration::from_millis(10),
        );
        runtime.start().await.unwrap();
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Maintenance)
        );
        assert_eq!(runtime.active_count().await, 0);
        runtime.stop().await;

        let restarted =
            MonitorRuntime::new_with_maintenance_interval(dyn_storage, Duration::from_millis(10));
        restarted.start().await.unwrap();
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Maintenance)
        );
        assert_eq!(storage.list_maintenance_states().await.unwrap().len(), 1);

        let mut restored = false;
        for _ in 0..500 {
            if storage.get_monitor_state(monitor.id).await.unwrap() == Some(MonitorState::Degraded)
            {
                restored = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(restored);
        assert_eq!(restarted.active_count().await, 1);
        assert!(storage.list_maintenance_states().await.unwrap().is_empty());
        assert!(storage.list_incidents(monitor.id).await.unwrap().is_empty());
        restarted.stop().await;
    }

    #[tokio::test]
    async fn maintenance_window_reference_validation_rejects_unknown_monitors() {
        let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let dyn_storage: Arc<dyn Storage> = storage.clone();
        let runtime = MonitorRuntime::new(dyn_storage);
        let window = MaintenanceWindow {
            monitor_id: Some(Uuid::new_v4()),
            ..maintenance_window("2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z")
        };

        let error = runtime.create_maintenance_window(window).await.unwrap_err();
        assert!(error
            .to_string()
            .contains("Maintenance window monitor does not exist"));
        assert!(storage.list_maintenance_windows().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn result_delivery_wires_initial_and_recovery_without_channel_failures_propagating() {
        let storage: Arc<dyn Storage> = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let calls = CallLog::default();
        let runtime = MonitorRuntime::new_with_notification_intervals(
            storage.clone(),
            manager(&calls, true),
            vec!["a".to_string(), "b".to_string()],
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        let mut monitor = monitor();
        monitor.retries = 1;
        runtime.create_monitor(monitor.clone()).await.unwrap();
        let mut failure = CheckResult::failure(
            monitor.id,
            1,
            "Timeout".to_string(),
            IncidentCause::Timeout,
            CheckDetails::default(),
        );
        failure.timestamp = jiff::Timestamp::from_second(1_767_225_600).unwrap();

        let recorded = process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &failure,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        assert!(recorded);
        assert_eq!(storage.get_checks(monitor.id, 10).await.unwrap().len(), 1);
        assert_eq!(storage.list_ongoing_incidents().await.unwrap().len(), 1);
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Down)
        );
        assert_eq!(count(&calls, "incident:a").await, 1);
        assert_eq!(count(&calls, "incident:b").await, 1);
        assert_eq!(
            storage.list_ongoing_incidents().await.unwrap()[0].notifications_sent,
            1
        );

        let mut success = CheckResult::success(monitor.id, 1, CheckDetails::default());
        success.timestamp = jiff::Timestamp::from_second(1_767_225_660).unwrap();
        let recorded = process_result(
            &storage,
            &runtime.state_machine,
            &monitor,
            &success,
            &runtime.maintenance_lock,
            &runtime.notifications,
        )
        .await
        .unwrap();
        assert!(recorded);
        assert_eq!(storage.get_checks(monitor.id, 10).await.unwrap().len(), 2);
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Up)
        );
        assert_eq!(count(&calls, "recovery:a").await, 1);
        assert_eq!(count(&calls, "recovery:b").await, 1);
        assert_eq!(count(&calls, "incident:a").await, 1);
        assert_eq!(
            storage.list_incidents(monitor.id).await.unwrap()[0].notifications_sent,
            2
        );
        runtime.stop().await;
    }

    #[tokio::test]
    async fn retention_runs_periodically_and_is_idempotent_across_restarts() {
        let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let mut monitor = monitor();
        monitor.enabled = false;
        storage.create_monitor(&monitor).await.unwrap();
        let old_timestamp = jiff::Timestamp::now()
            .checked_sub(Duration::from_secs(2 * 86400))
            .unwrap();
        storage
            .record_check(&CheckResult {
                monitor_id: monitor.id,
                timestamp: old_timestamp,
                success: true,
                latency_ms: 10,
                error: None,
                cause: None,
                details: CheckDetails::default(),
            })
            .await
            .unwrap();
        let dyn_storage: Arc<dyn Storage> = storage.clone();
        let runtime = MonitorRuntime::new_with_retention_interval(
            dyn_storage.clone(),
            1,
            Duration::from_millis(10),
        );

        runtime.start().await.unwrap();
        tokio::time::sleep(Duration::from_millis(35)).await;
        runtime.stop().await;

        assert!(storage.get_checks(monitor.id, 10).await.unwrap().is_empty());
        assert_eq!(
            storage
                .list_hourly_aggregates(monitor.id)
                .await
                .unwrap()
                .len(),
            1
        );

        let restarted =
            MonitorRuntime::new_with_retention_interval(dyn_storage, 1, Duration::from_millis(10));
        restarted.start().await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        restarted.stop().await;

        assert_eq!(
            storage
                .list_hourly_aggregates(monitor.id)
                .await
                .unwrap()
                .len(),
            1
        );
    }
}
