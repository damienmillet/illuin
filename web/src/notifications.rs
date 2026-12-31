use illuin_core::{Incident, Monitor, NotificationConfig};
use illuin_notify::NotificationManager;
use illuin_storage::{NotificationDelivery, NotificationKind, Storage};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct NotificationRuntime {
    manager: Arc<NotificationManager>,
    channel_keys: Arc<Vec<String>>,
    reminder_interval: Duration,
    poll_interval: Duration,
}

impl NotificationRuntime {
    pub(crate) fn disabled() -> Self {
        Self::new(
            NotificationManager::new(Vec::new()),
            Vec::new(),
            Duration::from_secs(300),
            Duration::from_secs(1),
        )
    }

    pub(crate) fn new(
        manager: NotificationManager,
        channel_keys: Vec<String>,
        reminder_interval: Duration,
        poll_interval: Duration,
    ) -> Self {
        Self {
            manager: Arc::new(manager),
            channel_keys: Arc::new(channel_keys),
            reminder_interval,
            poll_interval,
        }
    }

    pub(crate) fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    pub(crate) fn has_channels(&self) -> bool {
        !self.channel_keys.is_empty()
    }

    pub(crate) async fn reconcile_all(
        &self,
        storage: &Arc<dyn Storage>,
        now: jiff::Timestamp,
    ) -> anyhow::Result<()> {
        if self.channel_keys.is_empty() {
            return Ok(());
        }
        for monitor in storage.list_monitors().await? {
            if matches!(
                storage.get_monitor_state(monitor.id).await?,
                Some(illuin_core::MonitorState::Maintenance)
            ) {
                continue;
            }
            for incident in storage.list_incidents(monitor.id).await? {
                self.reconcile_incident(storage, &monitor, &incident, now)
                    .await;
            }
        }
        Ok(())
    }

    pub(crate) async fn reconcile_incident(
        &self,
        storage: &Arc<dyn Storage>,
        monitor: &Monitor,
        incident: &Incident,
        now: jiff::Timestamp,
    ) {
        let deliveries = match storage.list_notification_deliveries(incident.id).await {
            Ok(deliveries) => deliveries
                .into_iter()
                .map(|delivery| ((delivery.channel_key.clone(), delivery.kind), delivery))
                .collect::<HashMap<_, _>>(),
            Err(error) => {
                tracing::error!(incident_id = %incident.id, %error, "Failed to load notification deliveries");
                return;
            }
        };

        for (index, channel_key) in self.channel_keys.iter().enumerate() {
            let delivery = |kind| deliveries.get(&(channel_key.clone(), kind));

            if incident.resolved_at.is_some() {
                let recovery = delivery(NotificationKind::Recovery);
                if recovery.is_some_and(|delivery| delivery.send_count > 0)
                    || !attempt_due(recovery, self.reminder_interval, now)
                {
                    continue;
                }
                let sent = self
                    .manager
                    .notify_recovery_at(index, monitor, incident)
                    .await;
                record_attempt(
                    storage,
                    incident.id,
                    channel_key,
                    NotificationKind::Recovery,
                    now,
                    sent,
                )
                .await;
                continue;
            }

            if incident.acknowledged {
                continue;
            }

            let initial = delivery(NotificationKind::Initial);
            match initial {
                Some(initial) if initial.send_count > 0 => {
                    let reminder = delivery(NotificationKind::Reminder);
                    let latest_attempt = match reminder {
                        Some(reminder) if reminder.last_attempt_at > initial.last_attempt_at => {
                            Some(reminder)
                        }
                        _ => Some(initial),
                    };
                    if !attempt_due(latest_attempt, self.reminder_interval, now) {
                        continue;
                    }
                    let sent = self
                        .manager
                        .notify_incident_at(index, monitor, incident)
                        .await;
                    record_attempt(
                        storage,
                        incident.id,
                        channel_key,
                        NotificationKind::Reminder,
                        now,
                        sent,
                    )
                    .await;
                }
                _ => {
                    if !attempt_due(initial, self.reminder_interval, now) {
                        continue;
                    }
                    let sent = self
                        .manager
                        .notify_incident_at(index, monitor, incident)
                        .await;
                    record_attempt(
                        storage,
                        incident.id,
                        channel_key,
                        NotificationKind::Initial,
                        now,
                        sent,
                    )
                    .await;
                }
            }
        }
    }
}

fn attempt_due(
    delivery: Option<&NotificationDelivery>,
    interval: Duration,
    now: jiff::Timestamp,
) -> bool {
    delivery.is_none_or(|delivery| {
        delivery
            .last_attempt_at
            .checked_add(interval)
            .is_ok_and(|due| due <= now)
    })
}

async fn record_attempt(
    storage: &Arc<dyn Storage>,
    incident_id: Uuid,
    channel_key: &str,
    kind: NotificationKind,
    attempted_at: jiff::Timestamp,
    sent: bool,
) {
    if let Err(error) = storage
        .record_notification_attempt(incident_id, channel_key, kind, attempted_at, sent)
        .await
    {
        tracing::error!(%incident_id, %channel_key, ?kind, %error, "Failed to persist notification attempt");
    }
}

pub fn notification_channel_keys(configs: &[NotificationConfig]) -> Vec<String> {
    let mut occurrences = HashMap::new();
    configs
        .iter()
        .map(|config| {
            let (kind, target) = match config {
                NotificationConfig::Webhook { url } => ("webhook", url),
                NotificationConfig::Discord { webhook_url } => ("discord", webhook_url),
                NotificationConfig::Slack { webhook_url } => ("slack", webhook_url),
                NotificationConfig::Ntfy { topic_url } => ("ntfy", topic_url),
            };
            let base = format!("{kind}:{:x}", Sha256::digest(target.as_bytes()));
            let occurrence = occurrences.entry(base.clone()).or_insert(0);
            *occurrence += 1;
            if *occurrence == 1 {
                base
            } else {
                format!("{base}:{}", *occurrence)
            }
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use illuin_notify::Notifier;
    use tokio::sync::Mutex;

    pub(crate) type CallLog = Arc<Mutex<Vec<String>>>;

    struct FakeNotifier {
        label: &'static str,
        calls: CallLog,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl Notifier for FakeNotifier {
        async fn notify_incident(
            &self,
            _monitor: &Monitor,
            _incident: &Incident,
        ) -> anyhow::Result<()> {
            self.calls
                .lock()
                .await
                .push(format!("incident:{}", self.label));
            if self.fail {
                anyhow::bail!("fake incident delivery failure");
            }
            Ok(())
        }

        async fn notify_recovery(
            &self,
            _monitor: &Monitor,
            _incident: &Incident,
        ) -> anyhow::Result<()> {
            self.calls
                .lock()
                .await
                .push(format!("recovery:{}", self.label));
            if self.fail {
                anyhow::bail!("fake recovery delivery failure");
            }
            Ok(())
        }

        async fn send_test(&self) -> anyhow::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn manager(calls: &CallLog, fail_b: bool) -> NotificationManager {
        NotificationManager::new(vec![
            Box::new(FakeNotifier {
                label: "a",
                calls: calls.clone(),
                fail: false,
            }),
            Box::new(FakeNotifier {
                label: "b",
                calls: calls.clone(),
                fail: fail_b,
            }),
        ])
    }

    pub(crate) async fn count(calls: &CallLog, prefix: &str) -> usize {
        calls
            .lock()
            .await
            .iter()
            .filter(|call| call.starts_with(prefix))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notifications::test_support::{count, manager, CallLog};
    use illuin_core::{IncidentCause, MonitorConfig, MonitorState, MonitorType};
    use illuin_storage::SqliteStorage;

    fn at(second: i64) -> jiff::Timestamp {
        jiff::Timestamp::from_second(1_767_225_600 + second).unwrap()
    }

    fn notifications(calls: &CallLog, fail_b: bool) -> NotificationRuntime {
        NotificationRuntime::new(
            manager(calls, fail_b),
            vec!["a".to_string(), "b".to_string()],
            Duration::from_secs(60),
            Duration::from_secs(3600),
        )
    }

    async fn setup() -> (Arc<SqliteStorage>, Arc<dyn Storage>, Monitor, Incident) {
        let concrete = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        concrete.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = concrete.clone();
        let mut monitor = Monitor::new(
            "Notification target".to_string(),
            MonitorType::Push,
            MonitorConfig::Push { grace_seconds: 30 },
        );
        monitor.retries = 1;
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_monitor_state(monitor.id, MonitorState::Down)
            .await
            .unwrap();
        let incident = Incident::new(
            monitor.id,
            IncidentCause::Timeout,
            "Service unavailable".to_string(),
        );
        storage.create_incident(&incident).await.unwrap();
        (concrete, storage, monitor, incident)
    }

    #[tokio::test]
    async fn schedule_survives_restart_acknowledgement_and_recovery() {
        let (_concrete, storage, monitor, incident) = setup().await;
        let calls = CallLog::default();
        let runtime = notifications(&calls, false);

        runtime
            .reconcile_incident(&storage, &monitor, &incident, at(0))
            .await;
        runtime
            .reconcile_incident(&storage, &monitor, &incident, at(0))
            .await;
        assert_eq!(count(&calls, "incident:a").await, 1);
        assert_eq!(count(&calls, "incident:b").await, 1);

        let restarted = notifications(&calls, false);
        restarted.reconcile_all(&storage, at(30)).await.unwrap();
        assert_eq!(count(&calls, "incident:a").await, 1);
        assert_eq!(count(&calls, "incident:b").await, 1);

        restarted.reconcile_all(&storage, at(60)).await.unwrap();
        restarted.reconcile_all(&storage, at(60)).await.unwrap();
        assert_eq!(count(&calls, "incident:a").await, 2);
        assert_eq!(count(&calls, "incident:b").await, 2);

        storage.acknowledge_incident(incident.id).await.unwrap();
        restarted.reconcile_all(&storage, at(120)).await.unwrap();
        assert_eq!(count(&calls, "incident:a").await, 2);
        assert_eq!(count(&calls, "incident:b").await, 2);
        assert!(storage
            .get_incident(incident.id)
            .await
            .unwrap()
            .unwrap()
            .resolved_at
            .is_none());

        storage.resolve_incident(incident.id).await.unwrap();
        restarted.reconcile_all(&storage, at(120)).await.unwrap();
        restarted.reconcile_all(&storage, at(180)).await.unwrap();
        assert_eq!(count(&calls, "recovery:a").await, 1);
        assert_eq!(count(&calls, "recovery:b").await, 1);
        assert_eq!(count(&calls, "incident:a").await, 2);
        assert_eq!(count(&calls, "incident:b").await, 2);
        assert_eq!(
            storage
                .get_incident(incident.id)
                .await
                .unwrap()
                .unwrap()
                .notifications_sent,
            6
        );
    }

    #[tokio::test]
    async fn channel_failures_are_isolated_and_retried_on_the_same_schedule() {
        let (_concrete, storage, monitor, incident) = setup().await;
        let calls = CallLog::default();
        let runtime = notifications(&calls, true);

        runtime
            .reconcile_incident(&storage, &monitor, &incident, at(0))
            .await;
        assert_eq!(count(&calls, "incident:a").await, 1);
        assert_eq!(count(&calls, "incident:b").await, 1);
        assert_eq!(
            storage
                .get_incident(incident.id)
                .await
                .unwrap()
                .unwrap()
                .notifications_sent,
            1
        );

        runtime.reconcile_all(&storage, at(60)).await.unwrap();
        assert_eq!(count(&calls, "incident:a").await, 2);
        assert_eq!(count(&calls, "incident:b").await, 2);
        assert_eq!(storage.list_ongoing_incidents().await.unwrap().len(), 1);

        storage.resolve_incident(incident.id).await.unwrap();
        runtime.reconcile_all(&storage, at(60)).await.unwrap();
        assert_eq!(count(&calls, "recovery:a").await, 1);
        assert_eq!(count(&calls, "recovery:b").await, 1);
        assert!(storage.list_ongoing_incidents().await.unwrap().is_empty());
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
    async fn maintenance_suppresses_notification_reconciliation() {
        let (_concrete, storage, monitor, incident) = setup().await;
        let calls = CallLog::default();
        let runtime = notifications(&calls, false);
        storage
            .set_monitor_state(monitor.id, MonitorState::Maintenance)
            .await
            .unwrap();

        runtime.reconcile_all(&storage, at(0)).await.unwrap();
        assert_eq!(count(&calls, "incident:a").await, 0);
        assert_eq!(count(&calls, "incident:b").await, 0);

        storage
            .set_monitor_state(monitor.id, MonitorState::Down)
            .await
            .unwrap();
        runtime.reconcile_all(&storage, at(0)).await.unwrap();
        assert_eq!(count(&calls, "incident:a").await, 1);
        assert_eq!(count(&calls, "incident:b").await, 1);
        assert_eq!(
            storage.list_ongoing_incidents().await.unwrap()[0].id,
            incident.id
        );
    }

    #[test]
    fn channel_keys_are_stable_hashed_and_disambiguated() {
        let webhook = NotificationConfig::Webhook {
            url: "https://secret.example.com/a".to_string(),
        };
        let slack = NotificationConfig::Slack {
            webhook_url: "https://secret.example.com/b".to_string(),
        };
        let configs = vec![webhook.clone(), slack.clone(), webhook.clone()];
        let keys = notification_channel_keys(&configs);
        assert_eq!(keys.len(), 3);
        assert_ne!(keys[0], keys[2]);
        assert!(keys[2].starts_with(&keys[0]));
        assert!(!keys.join(",").contains("secret.example.com"));

        let reordered = notification_channel_keys(&[slack, webhook.clone(), webhook]);
        assert_eq!(reordered[0], keys[1]);
        assert_eq!(reordered[1], keys[0]);
        assert_eq!(reordered[2], keys[2]);
    }
}
