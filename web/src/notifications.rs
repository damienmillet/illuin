use illuin_core::{Incident, Monitor, NotificationConfig};
use illuin_notify::NotificationManager;
use illuin_storage::{NotificationDelivery, NotificationKind, Storage};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct NotificationRuntime {
    manager: Arc<NotificationManager>,
    channel_keys: Arc<Vec<String>>,
    channel_names: Arc<Vec<String>>,
    reminder_interval: Duration,
    poll_interval: Duration,
}

#[derive(Serialize)]
pub(crate) struct NotificationTestResult {
    pub(crate) channel: String,
    pub(crate) success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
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
        let channel_names = notification_channel_names(&channel_keys);
        Self {
            manager: Arc::new(manager),
            channel_keys: Arc::new(channel_keys),
            channel_names: Arc::new(channel_names),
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

    pub(crate) async fn send_tests(
        &self,
        channel: Option<&str>,
    ) -> Option<Vec<NotificationTestResult>> {
        if let Some(channel) = channel {
            let index = self
                .channel_names
                .iter()
                .position(|candidate| candidate == channel)?;
            let channel = self.channel_names[index].clone();
            let result = self.manager.send_test_at(index).await;
            return Some(vec![notification_test_result(channel, result)]);
        }

        let results = self.manager.send_test_all().await;
        Some(
            results
                .into_iter()
                .enumerate()
                .map(|(index, result)| {
                    notification_test_result(self.channel_names[index].clone(), result)
                })
                .collect(),
        )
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
                        .notify_reminder_at(index, monitor, incident)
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

fn notification_channel_names(keys: &[String]) -> Vec<String> {
    let mut occurrences = HashMap::new();
    keys.iter()
        .map(|key| {
            let kind = key.split(':').next().unwrap_or(key);
            let occurrence = occurrences.entry(kind).or_insert(0);
            *occurrence += 1;
            if *occurrence == 1 {
                kind.to_string()
            } else {
                format!("{kind}:{}", *occurrence)
            }
        })
        .collect()
}

fn notification_test_result(channel: String, result: anyhow::Result<()>) -> NotificationTestResult {
    match result {
        Ok(()) => NotificationTestResult {
            channel,
            success: true,
            error: None,
        },
        Err(_) => NotificationTestResult {
            channel,
            success: false,
            error: Some("Notification delivery failed".to_string()),
        },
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
                NotificationConfig::Webhook { url } => ("webhook", url.clone()),
                NotificationConfig::Discord { webhook_url } => ("discord", webhook_url.clone()),
                NotificationConfig::Slack { webhook_url } => ("slack", webhook_url.clone()),
                NotificationConfig::Ntfy { topic_url } => ("ntfy", topic_url.clone()),
                NotificationConfig::Smtp {
                    host,
                    port,
                    sender,
                    recipients,
                    tls,
                    ..
                } => (
                    "smtp",
                    format!("{host}:{port}:{sender}:{}:{tls:?}", recipients.join(",")),
                ),
                NotificationConfig::Telegram { chat_id, .. } => ("telegram", chat_id.clone()),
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
            self.calls.lock().await.push(format!("test:{}", self.label));
            if self.fail {
                anyhow::bail!("fake test delivery failure for secret-token");
            }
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

    pub(crate) fn single_manager(
        calls: &CallLog,
        label: &'static str,
        fail: bool,
    ) -> NotificationManager {
        NotificationManager::new(vec![Box::new(FakeNotifier {
            label,
            calls: calls.clone(),
            fail,
        })])
    }

    pub(crate) fn failing_first_manager(calls: &CallLog) -> NotificationManager {
        NotificationManager::new(vec![
            Box::new(FakeNotifier {
                label: "telegram",
                calls: calls.clone(),
                fail: true,
            }),
            Box::new(FakeNotifier {
                label: "other",
                calls: calls.clone(),
                fail: false,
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
    use crate::notifications::test_support::{
        count, failing_first_manager, manager, single_manager, CallLog,
    };
    use illuin_core::{IncidentCause, MonitorConfig, MonitorState, MonitorType, SmtpTlsMode};
    use illuin_notify::{SmtpNotifier, SmtpNotifierConfig};
    use illuin_storage::SqliteStorage;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };

    fn at(second: i64) -> jiff::Timestamp {
        jiff::Timestamp::from_second(1_767_225_600 + second).unwrap()
    }

    fn telegram_config(token_env: &str) -> NotificationConfig {
        NotificationConfig::Telegram {
            chat_id: "-100123456789".to_string(),
            token_env: token_env.to_string(),
        }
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

    async fn smtp_fixture(
        expected_connections: usize,
    ) -> (u16, Arc<tokio::sync::Mutex<Vec<String>>>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let messages = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let task_messages = messages.clone();
        let task = tokio::spawn(async move {
            for _ in 0..expected_connections {
                let (stream, _) = listener.accept().await.unwrap();
                handle_smtp_connection(stream, task_messages.clone()).await;
            }
        });
        (port, messages, task)
    }

    async fn handle_smtp_connection(
        mut stream: TcpStream,
        messages: Arc<tokio::sync::Mutex<Vec<String>>>,
    ) {
        let (reader, mut writer) = stream.split();
        let mut lines = BufReader::new(reader).lines();
        writer.write_all(b"220 localhost ESMTP\r\n").await.unwrap();
        while let Some(line) = lines.next_line().await.unwrap() {
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                writer
                    .write_all(b"250-localhost\r\n250 8BITMIME\r\n")
                    .await
                    .unwrap();
            } else if upper == "DATA" {
                writer.write_all(b"354 Send data\r\n").await.unwrap();
                let mut data = String::new();
                while let Some(line) = lines.next_line().await.unwrap() {
                    if line == "." {
                        break;
                    }
                    data.push_str(&line);
                    data.push('\n');
                }
                messages.lock().await.push(data);
                writer.write_all(b"250 Accepted\r\n").await.unwrap();
                break;
            } else if upper == "QUIT" {
                writer.write_all(b"221 Bye\r\n").await.unwrap();
                break;
            } else {
                writer.write_all(b"250 OK\r\n").await.unwrap();
            }
        }
    }

    async fn finish_smtp_fixture(
        mut task: JoinHandle<()>,
        messages: Arc<tokio::sync::Mutex<Vec<String>>>,
    ) -> Vec<String> {
        match tokio::time::timeout(Duration::from_secs(5), &mut task).await {
            Ok(result) => result.unwrap(),
            Err(_) => {
                task.abort();
                panic!("SMTP fixture timed out");
            }
        }
        messages.lock().await.clone()
    }

    #[tokio::test]
    async fn smtp_delivery_uses_persistent_deduplication_across_restarts() {
        let (port, messages, task) = smtp_fixture(2).await;
        let config = || SmtpNotifierConfig {
            host: "127.0.0.1".to_string(),
            port,
            sender: "sender@example.com".to_string(),
            recipients: vec!["recipient@example.com".to_string()],
            tls: SmtpTlsMode::None,
        };
        let runtime = NotificationRuntime::new(
            NotificationManager::new(vec![Box::new(SmtpNotifier::new(config(), None).unwrap())]),
            vec!["smtp".to_string()],
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        let (_concrete, storage, monitor, incident) = setup().await;

        runtime
            .reconcile_incident(&storage, &monitor, &incident, at(0))
            .await;
        runtime
            .reconcile_incident(&storage, &monitor, &incident, at(0))
            .await;

        let restarted = NotificationRuntime::new(
            NotificationManager::new(vec![Box::new(SmtpNotifier::new(config(), None).unwrap())]),
            vec!["smtp".to_string()],
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        restarted.reconcile_all(&storage, at(30)).await.unwrap();
        restarted.reconcile_all(&storage, at(60)).await.unwrap();

        let messages = finish_smtp_fixture(task, messages).await;
        assert_eq!(messages.len(), 2);
        assert!(messages[0].contains("Subject: [Illuin] Notification target is down"));
        assert!(
            messages[1].contains("Subject: [Illuin] Reminder: Notification target is still down")
        );
    }

    #[tokio::test]
    async fn telegram_delivery_uses_persistent_deduplication_across_restarts() {
        let (_concrete, storage, monitor, incident) = setup().await;
        let calls = CallLog::default();
        let config = telegram_config("FIRST_TELEGRAM_TOKEN_ENV");
        let runtime = NotificationRuntime::new(
            single_manager(&calls, "telegram", false),
            notification_channel_keys(std::slice::from_ref(&config)),
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );

        runtime
            .reconcile_incident(&storage, &monitor, &incident, at(0))
            .await;
        runtime
            .reconcile_incident(&storage, &monitor, &incident, at(0))
            .await;
        assert_eq!(count(&calls, "incident:telegram").await, 1);

        let rotated = telegram_config("ROTATED_TELEGRAM_TOKEN_ENV");
        let restarted = NotificationRuntime::new(
            single_manager(&calls, "telegram", false),
            notification_channel_keys(std::slice::from_ref(&rotated)),
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        restarted.reconcile_all(&storage, at(30)).await.unwrap();
        assert_eq!(count(&calls, "incident:telegram").await, 1);
        restarted.reconcile_all(&storage, at(60)).await.unwrap();
        restarted.reconcile_all(&storage, at(60)).await.unwrap();

        assert_eq!(count(&calls, "incident:telegram").await, 2);
        assert_eq!(
            storage
                .get_incident(incident.id)
                .await
                .unwrap()
                .unwrap()
                .notifications_sent,
            2
        );
    }

    #[tokio::test]
    async fn telegram_failures_do_not_stop_other_channels() {
        let (_concrete, storage, monitor, incident) = setup().await;
        let calls = CallLog::default();
        let runtime = NotificationRuntime::new(
            failing_first_manager(&calls),
            vec!["telegram".to_string(), "other".to_string()],
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );

        runtime
            .reconcile_incident(&storage, &monitor, &incident, at(0))
            .await;

        assert_eq!(count(&calls, "incident:telegram").await, 1);
        assert_eq!(count(&calls, "incident:other").await, 1);
        assert_eq!(
            storage
                .get_incident(incident.id)
                .await
                .unwrap()
                .unwrap()
                .notifications_sent,
            1
        );
        assert_eq!(storage.list_ongoing_incidents().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn selected_duplicate_channel_uses_its_occurrence_name() {
        let calls = CallLog::default();
        let configs = vec![
            NotificationConfig::Webhook {
                url: "https://hooks.example.com/first".to_string(),
            },
            NotificationConfig::Webhook {
                url: "https://hooks.example.com/second".to_string(),
            },
        ];
        let runtime = NotificationRuntime::new(
            manager(&calls, false),
            notification_channel_keys(&configs),
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );

        let results = runtime.send_tests(Some("webhook:2")).await.unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].channel, "webhook:2");
        assert!(results[0].success);
        assert_eq!(count(&calls, "test:a").await, 0);
        assert_eq!(count(&calls, "test:b").await, 1);

        assert!(runtime.send_tests(Some("webhook:3")).await.is_none());
        assert_eq!(count(&calls, "test:a").await, 0);
        assert_eq!(count(&calls, "test:b").await, 1);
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

        let smtp = NotificationConfig::Smtp {
            host: "smtp.example.com".to_string(),
            port: 587,
            sender: "sender@example.com".to_string(),
            recipients: vec!["recipient@example.com".to_string()],
            username_env: "FIRST_USERNAME_ENV".to_string(),
            password_env: "FIRST_PASSWORD_ENV".to_string(),
            tls: SmtpTlsMode::StartTls,
        };
        let smtp_key = notification_channel_keys(std::slice::from_ref(&smtp));
        let rotated = NotificationConfig::Smtp {
            host: "smtp.example.com".to_string(),
            port: 587,
            sender: "sender@example.com".to_string(),
            recipients: vec!["recipient@example.com".to_string()],
            username_env: "ROTATED_USERNAME_ENV".to_string(),
            password_env: "ROTATED_PASSWORD_ENV".to_string(),
            tls: SmtpTlsMode::StartTls,
        };
        assert_eq!(smtp_key, notification_channel_keys(&[rotated]));
        assert!(!smtp_key[0].contains("smtp.example.com"));
        assert!(!smtp_key[0].contains("USERNAME_ENV"));

        let telegram = telegram_config("FIRST_TELEGRAM_TOKEN_ENV");
        let telegram_key = notification_channel_keys(std::slice::from_ref(&telegram));
        let rotated = telegram_config("ROTATED_TELEGRAM_TOKEN_ENV");
        assert_eq!(
            telegram_key,
            notification_channel_keys(std::slice::from_ref(&rotated))
        );
        assert!(!telegram_key[0].contains("-100123456789"));
        assert!(!telegram_key[0].contains("TOKEN_ENV"));

        let other_chat = NotificationConfig::Telegram {
            chat_id: "@illuin_alerts".to_string(),
            token_env: "FIRST_TELEGRAM_TOKEN_ENV".to_string(),
        };
        assert_ne!(
            telegram_key,
            notification_channel_keys(std::slice::from_ref(&other_chat))
        );
    }
}
