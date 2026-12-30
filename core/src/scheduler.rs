//! Scheduler for periodic check execution.

use crate::model::{CheckResult, Monitor};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Scheduler that manages periodic check execution for monitors.
pub struct Scheduler {
    monitors: Arc<RwLock<HashMap<Uuid, Monitor>>>,
    tasks: Arc<RwLock<HashMap<Uuid, JoinHandle<()>>>>,
    check_tx: tokio::sync::mpsc::Sender<(Monitor, CheckResult)>,
    running: Arc<RwLock<bool>>,
}

impl Scheduler {
    /// Create a new scheduler.
    pub fn new(check_tx: tokio::sync::mpsc::Sender<(Monitor, CheckResult)>) -> Self {
        Self {
            monitors: Arc::new(RwLock::new(HashMap::new())),
            tasks: Arc::new(RwLock::new(HashMap::new())),
            check_tx,
            running: Arc::new(RwLock::new(false)),
        }
    }

    /// Add or update a monitor in the scheduler.
    pub async fn add_monitor<F, Fut>(&self, monitor: Monitor, check_fn: F)
    where
        F: Fn(Monitor) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = CheckResult> + Send + 'static,
    {
        let mut monitors = self.monitors.write().await;
        let monitor_id = monitor.id;
        monitors.insert(monitor_id, monitor.clone());
        drop(monitors);

        // Cancel existing task if any
        self.remove_monitor(monitor_id).await;

        // Start new task
        let tx = self.check_tx.clone();
        let running = self.running.clone();
        let interval = Duration::from_secs(monitor.interval_seconds);
        let check_fn = Arc::new(check_fn);

        let handle = tokio::spawn(async move {
            // Stagger initial execution to avoid thundering herd
            let stagger = Duration::from_millis(
                (monitor_id.as_u128() % 1000) as u64 * interval.as_millis() as u64 / 1000,
            );
            tokio::time::sleep(stagger).await;

            let mut interval_timer = tokio::time::interval(interval);
            loop {
                interval_timer.tick().await;

                if !*running.read().await {
                    break;
                }

                let result = check_fn(monitor.clone()).await;
                let _ = tx.send((monitor.clone(), result)).await;
            }
        });

        let mut tasks = self.tasks.write().await;
        tasks.insert(monitor_id, handle);
    }

    /// Remove a monitor from the scheduler.
    pub async fn remove_monitor(&self, monitor_id: Uuid) {
        let mut tasks = self.tasks.write().await;
        if let Some(handle) = tasks.remove(&monitor_id) {
            handle.abort();
        }
        drop(tasks);

        let mut monitors = self.monitors.write().await;
        monitors.remove(&monitor_id);
    }

    /// Start the scheduler.
    pub async fn start(&self) {
        let mut running = self.running.write().await;
        *running = true;
    }

    /// Stop the scheduler (graceful shutdown).
    pub async fn stop(&self) {
        let mut running = self.running.write().await;
        *running = false;
        drop(running);

        let mut tasks = self.tasks.write().await;
        for (_, handle) in tasks.drain() {
            handle.abort();
        }
    }

    /// Trigger an immediate check for a monitor (manual "run now").
    pub async fn run_now<F, Fut>(&self, monitor_id: Uuid, check_fn: F) -> Option<CheckResult>
    where
        F: Fn(Monitor) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = CheckResult> + Send + 'static,
    {
        let monitors = self.monitors.read().await;
        let monitor = monitors.get(&monitor_id)?.clone();
        drop(monitors);

        let result = check_fn(monitor.clone()).await;
        let _ = self.check_tx.send((monitor, result.clone())).await;
        Some(result)
    }

    /// Get the number of active monitor tasks.
    pub async fn active_count(&self) -> usize {
        self.tasks.read().await.len()
    }
}
