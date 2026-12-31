use anyhow::anyhow;
use illuin_checker::create_checker;
use illuin_core::{
    CheckDetails, CheckResult, IncidentCause, Monitor, MonitorState, Scheduler, StateMachine,
};
use illuin_storage::Storage;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct MonitorRuntime {
    storage: Arc<dyn Storage>,
    scheduler: Arc<Scheduler>,
    state_machine: Arc<Mutex<StateMachine>>,
}

impl MonitorRuntime {
    pub fn new(storage: Arc<dyn Storage>) -> Self {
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
        }
    }

    pub async fn start(&self) -> anyhow::Result<()> {
        self.scheduler.start().await;
        let monitors = self.storage.list_monitors().await?;
        for monitor in monitors {
            if !monitor.enabled {
                continue;
            }
            let state = self.storage.get_monitor_state(monitor.id).await?;
            if matches!(state, Some(MonitorState::Maintenance) | None) {
                continue;
            }
            self.add_monitor(monitor).await;
        }
        Ok(())
    }

    pub async fn stop(&self) {
        self.scheduler.stop().await;
    }

    pub async fn active_count(&self) -> usize {
        self.scheduler.active_count().await
    }

    pub async fn create_monitor(&self, monitor: Monitor) -> anyhow::Result<()> {
        validate_monitor(&monitor)?;
        self.storage.create_monitor(&monitor).await?;
        if monitor.enabled {
            self.add_monitor(monitor).await;
        }
        Ok(())
    }

    pub async fn update_monitor(&self, monitor: Monitor) -> anyhow::Result<()> {
        validate_monitor(&monitor)?;
        self.storage.update_monitor(&monitor).await?;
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

    async fn execute_check(&self, monitor: &Monitor) -> CheckResult {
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
    use illuin_core::{MonitorConfig, MonitorType};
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
}
