use crate::Notifier;
use async_trait::async_trait;
use illuin_core::{Incident, Monitor, SmtpTlsMode};
use lettre::{
    message::{header::ContentType, Mailbox},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
        AsyncSmtpTransport,
    },
    AsyncTransport, Message, Tokio1Executor,
};
use std::{net::IpAddr, time::Duration};

#[derive(Debug, Clone)]
pub struct SmtpNotifierConfig {
    pub host: String,
    pub port: u16,
    pub sender: String,
    pub recipients: Vec<String>,
    pub tls: SmtpTlsMode,
}

pub struct SmtpNotifier {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    sender: Mailbox,
    recipients: Vec<Mailbox>,
    host: String,
    tls: SmtpTlsMode,
}

impl SmtpNotifier {
    pub fn new(
        config: SmtpNotifierConfig,
        credentials: Option<(String, String)>,
    ) -> anyhow::Result<Self> {
        if config.host.trim().is_empty()
            || config.host.contains("://")
            || config.host.contains('@')
            || config.host.chars().any(char::is_whitespace)
        {
            anyhow::bail!("SMTP host must be a hostname without a scheme or userinfo");
        }
        if config.port == 0 {
            anyhow::bail!("SMTP port must be between 1 and 65535");
        }
        if config.recipients.is_empty() {
            anyhow::bail!("SMTP requires at least one recipient");
        }
        if credentials
            .as_ref()
            .is_some_and(|(username, password)| username.is_empty() || password.is_empty())
        {
            anyhow::bail!("SMTP username and password cannot be empty");
        }
        if credentials.is_some() && config.tls == SmtpTlsMode::None && !is_loopback(&config.host) {
            anyhow::bail!("SMTP credentials require STARTTLS or implicit TLS for remote hosts");
        }

        let sender = config
            .sender
            .parse::<Mailbox>()
            .map_err(|_| anyhow::anyhow!("Invalid SMTP sender address"))?;
        let recipients = config
            .recipients
            .iter()
            .map(|recipient| {
                recipient
                    .parse::<Mailbox>()
                    .map_err(|_| anyhow::anyhow!("Invalid SMTP recipient address"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let tls_parameters = || {
            TlsParameters::new(config.host.clone())
                .map_err(|_| anyhow::anyhow!("Invalid SMTP TLS configuration"))
        };
        let mut builder =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(config.host.clone())
                .port(config.port)
                .timeout(Some(Duration::from_secs(10)));
        builder = match config.tls {
            SmtpTlsMode::None => builder.tls(Tls::None),
            SmtpTlsMode::StartTls => builder.tls(Tls::Required(tls_parameters()?)),
            SmtpTlsMode::Tls => builder.tls(Tls::Wrapper(tls_parameters()?)),
        };
        if let Some((username, password)) = credentials {
            builder = builder.credentials(Credentials::new(username, password));
        }

        Ok(Self {
            transport: builder.build(),
            sender,
            recipients,
            host: config.host,
            tls: config.tls,
        })
    }

    async fn send(&self, subject: String, body: String) -> anyhow::Result<()> {
        let mut builder = Message::builder()
            .from(self.sender.clone())
            .subject(subject)
            .header(ContentType::TEXT_PLAIN);
        for recipient in &self.recipients {
            builder = builder.to(recipient.clone());
        }
        let message = builder
            .body(body)
            .map_err(|_| anyhow::anyhow!("Failed to build SMTP message"))?;
        self.transport.send(message).await.map_err(|error| {
            let error = self.delivery_error(error);
            tracing::warn!(%error, "SMTP delivery failed");
            error
        })?;
        Ok(())
    }

    fn delivery_error(&self, error: lettre::transport::smtp::Error) -> anyhow::Error {
        let detail = error.to_string().to_ascii_lowercase();
        let category = if error.is_tls() || detail.contains("tls") {
            "TLS negotiation failed".to_string()
        } else if detail.contains("auth") {
            "authentication failed".to_string()
        } else if error.is_timeout() {
            "connection timed out".to_string()
        } else if let Some(code) = error.status() {
            format!("server rejected the command with SMTP {code}")
        } else if error.is_client() {
            "client configuration failed".to_string()
        } else {
            "connection or delivery failed".to_string()
        };
        anyhow::anyhow!(
            "SMTP {category} for host '{}' with TLS mode {:?}",
            self.host,
            self.tls
        )
    }
}

#[async_trait]
impl Notifier for SmtpNotifier {
    async fn notify_incident(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        self.send(
            format!("[Illuin] {} is down", monitor.name),
            format!(
                "Monitor '{}' is down.\n\n{}\n\nIncident: {}",
                monitor.name, incident.message, incident.id
            ),
        )
        .await
    }

    async fn notify_reminder(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        self.send(
            format!("[Illuin] Reminder: {} is still down", monitor.name),
            format!(
                "Monitor '{}' is still down.\n\n{}\n\nIncident: {}\nThis is a repeated reminder until acknowledgement or recovery.",
                monitor.name, incident.message, incident.id
            ),
        )
        .await
    }

    async fn notify_recovery(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        self.send(
            format!("[Illuin] {} has recovered", monitor.name),
            format!(
                "Monitor '{}' has recovered.\n\nIncident: {}\nOriginal issue: {}",
                monitor.name, incident.id, incident.message
            ),
        )
        .await
    }

    async fn send_test(&self) -> anyhow::Result<()> {
        self.send(
            "[Illuin] Test notification".to_string(),
            "This is a test notification from Illuin.".to_string(),
        )
        .await
    }
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use illuin_core::{IncidentCause, MonitorConfig, MonitorType};
    use std::{net::SocketAddr, sync::Arc};
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
        sync::Mutex,
        task::JoinHandle,
    };

    #[derive(Clone, Debug, Default)]
    struct CapturedMessage {
        mail_from: String,
        recipients: Vec<String>,
        data: String,
    }

    #[derive(Clone, Copy)]
    enum AuthMode {
        Disabled,
        Accept,
        Reject,
    }

    struct Fixture {
        address: SocketAddr,
        messages: Arc<Mutex<Vec<CapturedMessage>>>,
        commands: Arc<Mutex<Vec<String>>>,
        task: JoinHandle<()>,
    }

    impl Fixture {
        async fn start(expected_connections: usize, auth: AuthMode) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let messages = Arc::new(Mutex::new(Vec::new()));
            let commands = Arc::new(Mutex::new(Vec::new()));
            let task_messages = messages.clone();
            let task_commands = commands.clone();
            let task = tokio::spawn(async move {
                for _ in 0..expected_connections {
                    let (stream, _) = listener.accept().await.unwrap();
                    handle_connection(stream, auth, task_messages.clone(), task_commands.clone())
                        .await;
                }
            });
            Self {
                address,
                messages,
                commands,
                task,
            }
        }

        fn port(&self) -> u16 {
            self.address.port()
        }

        async fn finish(self) -> (Vec<CapturedMessage>, Vec<String>) {
            let mut task = self.task;
            match tokio::time::timeout(Duration::from_secs(5), &mut task).await {
                Ok(result) => result.unwrap(),
                Err(_) => {
                    task.abort();
                    panic!("SMTP fixture timed out");
                }
            }
            let messages = self.messages.lock().await.clone();
            let commands = self.commands.lock().await.clone();
            (messages, commands)
        }
    }

    async fn handle_connection(
        mut stream: TcpStream,
        auth: AuthMode,
        messages: Arc<Mutex<Vec<CapturedMessage>>>,
        commands: Arc<Mutex<Vec<String>>>,
    ) {
        let (reader, mut writer) = stream.split();
        let mut lines = BufReader::new(reader).lines();
        let mut captured = CapturedMessage::default();
        writer.write_all(b"220 localhost ESMTP\r\n").await.unwrap();

        while let Some(line) = lines.next_line().await.unwrap() {
            commands.lock().await.push(line.clone());
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                match auth {
                    AuthMode::Disabled => {
                        writer
                            .write_all(b"250-localhost\r\n250 8BITMIME\r\n")
                            .await
                            .unwrap();
                    }
                    AuthMode::Accept | AuthMode::Reject => {
                        writer
                            .write_all(b"250-localhost\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
                            .await
                            .unwrap();
                    }
                }
            } else if upper.starts_with("MAIL FROM:") {
                captured.mail_from = line["MAIL FROM:".len()..].trim().to_string();
                writer.write_all(b"250 OK\r\n").await.unwrap();
            } else if upper.starts_with("RCPT TO:") {
                captured
                    .recipients
                    .push(line["RCPT TO:".len()..].trim().to_string());
                writer.write_all(b"250 OK\r\n").await.unwrap();
            } else if upper.starts_with("AUTH") {
                match auth {
                    AuthMode::Accept => writer.write_all(b"235 Accepted\r\n").await.unwrap(),
                    AuthMode::Reject => {
                        writer
                            .write_all(b"535 5.7.8 Authentication failed\r\n")
                            .await
                            .unwrap();
                    }
                    AuthMode::Disabled => {
                        writer
                            .write_all(b"500 Authentication disabled\r\n")
                            .await
                            .unwrap();
                    }
                }
            } else if upper == "DATA" {
                writer
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await
                    .unwrap();
                while let Some(line) = lines.next_line().await.unwrap() {
                    if line == "." {
                        break;
                    }
                    captured.data.push_str(&line);
                    captured.data.push('\n');
                }
                messages.lock().await.push(captured);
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

    fn config(port: u16, tls: SmtpTlsMode) -> SmtpNotifierConfig {
        SmtpNotifierConfig {
            host: "127.0.0.1".to_string(),
            port,
            sender: "sender@example.com".to_string(),
            recipients: vec!["one@example.com".to_string(), "two@example.com".to_string()],
            tls,
        }
    }

    fn monitor() -> Monitor {
        Monitor::new(
            "Website".to_string(),
            MonitorType::Push,
            MonitorConfig::Push { grace_seconds: 30 },
        )
    }

    fn incident(monitor: &Monitor) -> Incident {
        Incident::new(
            monitor.id,
            IncidentCause::Timeout,
            "Service unavailable".to_string(),
        )
    }

    #[tokio::test]
    async fn fixture_receives_incident_reminder_recovery_and_test_messages() {
        let fixture = Fixture::start(4, AuthMode::Disabled).await;
        let notifier = SmtpNotifier::new(config(fixture.port(), SmtpTlsMode::None), None).unwrap();
        let monitor = monitor();
        let incident = incident(&monitor);

        notifier.notify_incident(&monitor, &incident).await.unwrap();
        notifier.notify_reminder(&monitor, &incident).await.unwrap();
        notifier.notify_recovery(&monitor, &incident).await.unwrap();
        notifier.send_test().await.unwrap();

        let (messages, _) = fixture.finish().await;
        assert_eq!(messages.len(), 4);
        for message in &messages {
            assert!(message.mail_from.contains("sender@example.com"));
            assert_eq!(message.recipients.len(), 2);
            assert!(message.recipients[0].contains("one@example.com"));
            assert!(message.recipients[1].contains("two@example.com"));
        }
        assert!(messages[0]
            .data
            .contains("Subject: [Illuin] Website is down"));
        assert!(messages[0].data.contains("Service unavailable"));
        assert!(messages[1]
            .data
            .contains("Subject: [Illuin] Reminder: Website is still down"));
        assert!(messages[1].data.contains("repeated reminder"));
        assert!(messages[2]
            .data
            .contains("Subject: [Illuin] Website has recovered"));
        assert!(messages[2].data.contains("has recovered"));
        assert!(messages[3]
            .data
            .contains("Subject: [Illuin] Test notification"));
        assert!(messages[3].data.contains("test notification from Illuin"));
    }

    #[tokio::test]
    async fn authentication_success_allows_delivery() {
        let fixture = Fixture::start(1, AuthMode::Accept).await;
        let notifier = SmtpNotifier::new(
            config(fixture.port(), SmtpTlsMode::None),
            Some(("smtp-user".to_string(), "smtp-password".to_string())),
        )
        .unwrap();

        notifier.send_test().await.unwrap();
        let (messages, commands) = fixture.finish().await;
        assert_eq!(messages.len(), 1);
        assert!(commands.iter().any(|command| command.starts_with("AUTH")));
    }

    #[tokio::test]
    async fn authentication_failure_is_reported_without_credentials() {
        let fixture = Fixture::start(1, AuthMode::Reject).await;
        let notifier = SmtpNotifier::new(
            config(fixture.port(), SmtpTlsMode::None),
            Some((
                "smtp-user-secret".to_string(),
                "smtp-password-secret".to_string(),
            )),
        )
        .unwrap();

        let error = notifier.send_test().await.unwrap_err();
        let message = error.to_string();
        assert!(message.contains("authentication failed"), "{message}");
        assert!(!message.contains("smtp-user-secret"));
        assert!(!message.contains("smtp-password-secret"));
        let (_, commands) = fixture.finish().await;
        assert!(commands.iter().any(|command| command.starts_with("AUTH")));
    }

    #[tokio::test]
    async fn starttls_failure_occurs_before_authentication_and_is_redacted() {
        let fixture = Fixture::start(1, AuthMode::Disabled).await;
        let notifier = SmtpNotifier::new(
            config(fixture.port(), SmtpTlsMode::StartTls),
            Some((
                "smtp-user-secret".to_string(),
                "smtp-password-secret".to_string(),
            )),
        )
        .unwrap();

        let error = notifier.send_test().await.unwrap_err();
        let message = error.to_string();
        assert!(message.contains("TLS"), "{message}");
        assert!(!message.contains("smtp-user-secret"));
        assert!(!message.contains("smtp-password-secret"));
        let (_, commands) = fixture.finish().await;
        assert!(!commands.iter().any(|command| command.starts_with("AUTH")));
    }

    #[tokio::test]
    async fn connection_failure_is_reported_without_credentials() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let notifier = SmtpNotifier::new(
            config(port, SmtpTlsMode::None),
            Some((
                "smtp-user-secret".to_string(),
                "smtp-password-secret".to_string(),
            )),
        )
        .unwrap();

        let error = notifier.send_test().await.unwrap_err();
        let message = error.to_string();
        assert!(message.contains("SMTP"), "{message}");
        assert!(!message.contains("smtp-user-secret"));
        assert!(!message.contains("smtp-password-secret"));
    }

    #[test]
    fn constructor_rejects_remote_plaintext_credentials_and_invalid_addresses() {
        let mut remote = config(25, SmtpTlsMode::None);
        remote.host = "smtp.example.com".to_string();
        let error = SmtpNotifier::new(
            remote,
            Some((
                "smtp-user-secret".to_string(),
                "smtp-password-secret".to_string(),
            )),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("require STARTTLS"));
        assert!(!error.to_string().contains("smtp-password-secret"));

        let mut invalid = config(25, SmtpTlsMode::None);
        invalid.recipients = vec!["invalid".to_string()];
        assert!(SmtpNotifier::new(invalid, None).is_err());
        let invalid = config(0, SmtpTlsMode::None);
        assert!(SmtpNotifier::new(invalid, None).is_err());
    }
}
