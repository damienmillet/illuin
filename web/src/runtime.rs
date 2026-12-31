use anyhow::anyhow;
use illuin_checker::create_checker;
use illuin_core::{
    CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig, MonitorState, Scheduler,
    StateMachine,
};
use illuin_storage::Storage;
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatOutcome {
    Recorded,
    Unauthorized,
    Disabled,
}

#[derive(Clone)]
pub struct MonitorRuntime {
    storage: Arc<dyn Storage>,
    scheduler: Arc<Scheduler>,
    state_machine: Arc<Mutex<StateMachine>>,
    retention_days: u32,
    retention_interval: Duration,
    retention_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl MonitorRuntime {
    pub fn new(storage: Arc<dyn Storage>) -> Self {
        Self::new_with_retention(storage, 90)
    }

    pub fn new_with_retention(storage: Arc<dyn Storage>, retention_days: u32) -> Self {
        Self::build(storage, retention_days, Duration::from_secs(3600))
    }

    #[cfg(test)]
    fn new_with_retention_interval(
        storage: Arc<dyn Storage>,
        retention_days: u32,
        retention_interval: Duration,
    ) -> Self {
        Self::build(storage, retention_days, retention_interval)
    }

    fn build(storage: Arc<dyn Storage>, retention_days: u32, retention_interval: Duration) -> Self {
        let (check_tx, mut check_rx) = mpsc::channel::<(Monitor, CheckResult)>(1024);
        let scheduler = Arc::new(Scheduler::new(check_tx));
        let state_machine = Arc::new(Mutex::new(StateMachine::new()));
        let consumer_storage = storage.clone();
        let consumer_state_machine = state_machine.clone();

        tokio::spawn(async move {
            while let Some((monitor, result)) = check_rx.recv().await {
                if let Err(error) = process_result(
                    &consumer_storage,
                    &consumer_state_machine,
                    &monitor,
                    &result,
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
        }
    }

    pub async fn start(&self) -> anyhow::Result<()> {
        self.scheduler.start().await;
        self.storage
            .enforce_retention(self.retention_days, jiff::Timestamp::now())
            .await?;
        self.start_retention().await;
        let monitors = self.storage.list_monitors().await?;
        for monitor in monitors {
            if !monitor.enabled {
                continue;
            }
            if matches!(&monitor.config, MonitorConfig::Push { .. })
                && self.storage.get_push_token(monitor.id).await?.is_none()
            {
                let _ = self.replace_push_token(monitor.id).await?;
            }
            let state = self.storage.get_monitor_state(monitor.id).await?;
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

    pub async fn stop(&self) {
        if let Some(task) = self.retention_task.lock().await.take() {
            task.abort();
        }
        self.scheduler.stop().await;
    }

    pub async fn active_count(&self) -> usize {
        self.scheduler.active_count().await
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
        Ok(())
    }

    pub async fn delete_monitor(&self, id: Uuid) -> anyhow::Result<()> {
        self.storage.delete_monitor(id).await?;
        self.scheduler.remove_monitor(id).await;
        Ok(())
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
        process_result(&self.storage, &self.state_machine, &monitor, &result).await?;
        Ok(HeartbeatOutcome::Recorded)
    }

    pub async fn set_monitor_state(&self, id: Uuid, state: MonitorState) -> anyhow::Result<()> {
        self.storage.set_monitor_state(id, state).await?;
        self.scheduler.remove_monitor(id).await;
        if state != MonitorState::Maintenance {
            if let Some(monitor) = self.storage.get_monitor(id).await? {
                if monitor.enabled {
                    self.add_monitor(monitor).await;
                }
            }
        }
        Ok(())
    }

    pub async fn run_now(&self, id: Uuid) -> anyhow::Result<Option<CheckResult>> {
        let Some(monitor) = self.storage.get_monitor(id).await? else {
            return Ok(None);
        };
        let result = self.execute_check(&monitor).await;
        process_result(&self.storage, &self.state_machine, &monitor, &result).await?;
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

async fn process_result(
    storage: &Arc<dyn Storage>,
    state_machine: &Arc<Mutex<StateMachine>>,
    monitor: &Monitor,
    result: &CheckResult,
) -> anyhow::Result<()> {
    storage.record_check(result).await?;
    let transition = state_machine.lock().await.process_result(monitor, result);

    let state_changed = transition.state_changed();
    let new_state = transition.new_state;
    if let Some(incident) = transition.create_incident {
        storage.create_incident(&incident).await?;
    }
    if let Some(incident_id) = transition.resolve_incident {
        storage.resolve_incident(incident_id).await?;
    }
    if state_changed {
        storage.set_monitor_state(monitor.id, new_state).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use illuin_core::{DnsRecordType, MonitorConfig, MonitorType};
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
            },
            interval_seconds: 86400,
            timeout_seconds: 30,
            retries: 3,
            enabled: true,
            group: None,
            tags: Vec::new(),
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
        process_result(&storage, &runtime.state_machine, &monitor, &result)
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

        process_result(&storage, &runtime.state_machine, &monitor, &degraded)
            .await
            .unwrap();
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());
        process_result(&storage, &runtime.state_machine, &monitor, &degraded)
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
        process_result(&storage, &runtime.state_machine, &monitor, &failure)
            .await
            .unwrap();
        process_result(&storage, &runtime.state_machine, &monitor, &failure)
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
