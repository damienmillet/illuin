//! Notification channels for Illuin.

mod smtp;
mod telegram;

pub use smtp::{SmtpNotifier, SmtpNotifierConfig};
pub use telegram::{TelegramNotifier, TelegramNotifierConfig};

use async_trait::async_trait;
use illuin_core::{Incident, Monitor};
use serde::Serialize;

/// Trait for notification channels.
#[async_trait]
pub trait Notifier: Send + Sync {
    /// Send a notification about an incident.
    async fn notify_incident(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()>;

    /// Send a recovery notification.
    async fn notify_recovery(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()>;

    async fn notify_reminder(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        self.notify_incident(monitor, incident).await
    }

    /// Send a test notification to verify the channel works.
    async fn send_test(&self) -> anyhow::Result<()>;
}

/// Generic webhook notifier.
pub struct WebhookNotifier {
    url: String,
    client: reqwest::Client,
}

impl WebhookNotifier {
    pub fn new(url: String) -> Self {
        Self {
            url,
            client: reqwest::Client::new(),
        }
    }
}

#[derive(Serialize)]
struct WebhookPayload {
    monitor_name: String,
    status: String,
    message: String,
    incident_id: String,
}

#[async_trait]
impl Notifier for WebhookNotifier {
    async fn notify_incident(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        let payload = WebhookPayload {
            monitor_name: monitor.name.clone(),
            status: "down".to_string(),
            message: incident.message.clone(),
            incident_id: incident.id.to_string(),
        };
        self.client.post(&self.url).json(&payload).send().await?;
        Ok(())
    }

    async fn notify_recovery(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        let payload = WebhookPayload {
            monitor_name: monitor.name.clone(),
            status: "up".to_string(),
            message: format!("Recovered: {}", incident.message),
            incident_id: incident.id.to_string(),
        };
        self.client.post(&self.url).json(&payload).send().await?;
        Ok(())
    }

    async fn send_test(&self) -> anyhow::Result<()> {
        let payload = WebhookPayload {
            monitor_name: "Test Monitor".to_string(),
            status: "test".to_string(),
            message: "This is a test notification from Illuin".to_string(),
            incident_id: "test".to_string(),
        };
        self.client
            .post(&self.url)
            .json(&payload)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

/// Discord webhook notifier.
pub struct DiscordNotifier {
    webhook_url: String,
    client: reqwest::Client,
}

impl DiscordNotifier {
    pub fn new(webhook_url: String) -> Self {
        Self {
            webhook_url,
            client: reqwest::Client::new(),
        }
    }
}

#[derive(Serialize)]
struct DiscordPayload {
    content: String,
}

#[async_trait]
impl Notifier for DiscordNotifier {
    async fn notify_incident(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        let payload = DiscordPayload {
            content: format!("🔴 **{}** is DOWN\n{}", monitor.name, incident.message),
        };
        self.client
            .post(&self.webhook_url)
            .json(&payload)
            .send()
            .await?;
        Ok(())
    }

    async fn notify_recovery(&self, monitor: &Monitor, _incident: &Incident) -> anyhow::Result<()> {
        let payload = DiscordPayload {
            content: format!("🟢 **{}** is back UP", monitor.name),
        };
        self.client
            .post(&self.webhook_url)
            .json(&payload)
            .send()
            .await?;
        Ok(())
    }

    async fn send_test(&self) -> anyhow::Result<()> {
        let payload = DiscordPayload {
            content: "✅ Illuin test notification".to_string(),
        };
        self.client
            .post(&self.webhook_url)
            .json(&payload)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

/// Slack webhook notifier.
pub struct SlackNotifier {
    webhook_url: String,
    client: reqwest::Client,
}

impl SlackNotifier {
    pub fn new(webhook_url: String) -> Self {
        Self {
            webhook_url,
            client: reqwest::Client::new(),
        }
    }
}

#[derive(Serialize)]
struct SlackPayload {
    text: String,
}

#[async_trait]
impl Notifier for SlackNotifier {
    async fn notify_incident(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        let payload = SlackPayload {
            text: format!(
                ":red_circle: *{}* is DOWN\n{}",
                monitor.name, incident.message
            ),
        };
        self.client
            .post(&self.webhook_url)
            .json(&payload)
            .send()
            .await?;
        Ok(())
    }

    async fn notify_recovery(&self, monitor: &Monitor, _incident: &Incident) -> anyhow::Result<()> {
        let payload = SlackPayload {
            text: format!(":large_green_circle: *{}* is back UP", monitor.name),
        };
        self.client
            .post(&self.webhook_url)
            .json(&payload)
            .send()
            .await?;
        Ok(())
    }

    async fn send_test(&self) -> anyhow::Result<()> {
        let payload = SlackPayload {
            text: ":white_check_mark: Illuin test notification".to_string(),
        };
        self.client
            .post(&self.webhook_url)
            .json(&payload)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

/// ntfy notifier.
pub struct NtfyNotifier {
    topic_url: String,
    client: reqwest::Client,
}

impl NtfyNotifier {
    pub fn new(topic_url: String) -> Self {
        Self {
            topic_url,
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl Notifier for NtfyNotifier {
    async fn notify_incident(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        self.client
            .post(&self.topic_url)
            .header("Title", format!("{} is DOWN", monitor.name))
            .header("Priority", "high")
            .header("Tags", "warning,red_circle")
            .body(incident.message.clone())
            .send()
            .await?;
        Ok(())
    }

    async fn notify_recovery(&self, monitor: &Monitor, _incident: &Incident) -> anyhow::Result<()> {
        self.client
            .post(&self.topic_url)
            .header("Title", format!("{} is back UP", monitor.name))
            .header("Priority", "default")
            .header("Tags", "white_check_mark,green_circle")
            .body("Service recovered".to_string())
            .send()
            .await?;
        Ok(())
    }

    async fn send_test(&self) -> anyhow::Result<()> {
        self.client
            .post(&self.topic_url)
            .header("Title", "Illuin test")
            .body("Test notification".to_string())
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

/// Notification manager that handles deduplication.
pub struct NotificationManager {
    notifiers: Vec<Box<dyn Notifier>>,
}

impl NotificationManager {
    pub fn new(notifiers: Vec<Box<dyn Notifier>>) -> Self {
        Self { notifiers }
    }

    /// Notify all channels about an incident (with deduplication).
    /// Returns true if any notification was sent.
    pub async fn notify_incident(&self, monitor: &Monitor, incident: &Incident) -> bool {
        // Deduplication: only notify once per incident
        if incident.notifications_sent > 0 {
            return false;
        }

        let mut any_sent = false;
        for notifier in &self.notifiers {
            if notifier.notify_incident(monitor, incident).await.is_ok() {
                any_sent = true;
            }
        }
        any_sent
    }

    /// Notify all channels about a recovery.
    pub async fn notify_recovery(&self, monitor: &Monitor, incident: &Incident) -> bool {
        let mut any_sent = false;
        for notifier in &self.notifiers {
            if notifier.notify_recovery(monitor, incident).await.is_ok() {
                any_sent = true;
            }
        }
        any_sent
    }

    pub async fn notify_incident_at(
        &self,
        index: usize,
        monitor: &Monitor,
        incident: &Incident,
    ) -> bool {
        match self.notifiers.get(index) {
            Some(notifier) => notifier.notify_incident(monitor, incident).await.is_ok(),
            None => false,
        }
    }

    pub async fn notify_recovery_at(
        &self,
        index: usize,
        monitor: &Monitor,
        incident: &Incident,
    ) -> bool {
        match self.notifiers.get(index) {
            Some(notifier) => notifier.notify_recovery(monitor, incident).await.is_ok(),
            None => false,
        }
    }

    pub async fn notify_reminder_at(
        &self,
        index: usize,
        monitor: &Monitor,
        incident: &Incident,
    ) -> bool {
        match self.notifiers.get(index) {
            Some(notifier) => notifier.notify_reminder(monitor, incident).await.is_ok(),
            None => false,
        }
    }

    pub async fn send_test_at(&self, index: usize) -> anyhow::Result<()> {
        match self.notifiers.get(index) {
            Some(notifier) => notifier.send_test().await,
            None => anyhow::bail!("Unknown notification channel"),
        }
    }

    /// Send test notifications to all channels.
    pub async fn send_test_all(&self) -> Vec<anyhow::Result<()>> {
        let mut results = Vec::new();
        for notifier in &self.notifiers {
            results.push(notifier.send_test().await);
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };

    async fn status_server(status: u16) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0; 1024];
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read > 0);
                let response = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        (port, task)
    }

    fn http_manager(url: String) -> NotificationManager {
        NotificationManager::new(vec![
            Box::new(WebhookNotifier::new(url.clone())),
            Box::new(DiscordNotifier::new(url.clone())),
            Box::new(SlackNotifier::new(url.clone())),
            Box::new(NtfyNotifier::new(url)),
        ])
    }

    #[tokio::test]
    async fn http_test_notifications_check_status_and_continue() {
        for (status, expected_success) in [(500, false), (200, true)] {
            let (port, task) = status_server(status).await;
            let results = http_manager(format!("http://127.0.0.1:{port}/secret"))
                .send_test_all()
                .await;
            assert_eq!(results.len(), 4);
            assert!(results
                .into_iter()
                .all(|result| result.is_ok() == expected_success));
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
        }
    }
}
