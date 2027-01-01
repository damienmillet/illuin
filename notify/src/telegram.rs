use crate::Notifier;
use async_trait::async_trait;
use illuin_core::{Incident, Monitor};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

const TELEGRAM_API_BASE_URL: &str = "https://api.telegram.org";

pub struct TelegramNotifierConfig {
    pub chat_id: String,
}

pub struct TelegramNotifier {
    client: reqwest::Client,
    api_base_url: String,
    bot_token: String,
    chat_id: Value,
}

#[derive(Deserialize)]
struct TelegramResponse {
    ok: bool,
    error_code: Option<u16>,
    parameters: Option<TelegramParameters>,
}

#[derive(Deserialize)]
struct TelegramParameters {
    retry_after: Option<u64>,
}

impl TelegramNotifier {
    pub fn new(config: TelegramNotifierConfig, bot_token: String) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| anyhow::anyhow!("Failed to configure Telegram HTTPS client"))?;
        Self::with_client(config, bot_token, client, TELEGRAM_API_BASE_URL)
    }

    fn with_client(
        config: TelegramNotifierConfig,
        bot_token: String,
        client: reqwest::Client,
        api_base_url: &str,
    ) -> anyhow::Result<Self> {
        if !api_base_url.starts_with("https://") {
            anyhow::bail!("Telegram API base URL must use HTTPS");
        }
        if bot_token.is_empty() || bot_token.chars().any(char::is_whitespace) {
            anyhow::bail!("Telegram bot token must be non-empty and contain no whitespace");
        }
        let chat_id = parse_chat_id(&config.chat_id)?;
        Ok(Self {
            client,
            api_base_url: api_base_url.trim_end_matches('/').to_string(),
            bot_token,
            chat_id,
        })
    }

    async fn send_message(&self, text: String) -> anyhow::Result<()> {
        let url = format!("{}/bot{}/sendMessage", self.api_base_url, self.bot_token);
        let response = self
            .client
            .post(url)
            .json(&json!({ "chat_id": &self.chat_id, "text": text }))
            .send()
            .await
            .map_err(|error| delivery_error(transport_error(&error)))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|_| delivery_error("Telegram response could not be read".to_string()))?;
        let parsed = serde_json::from_slice::<TelegramResponse>(&body).ok();
        let error_code = parsed.as_ref().and_then(|response| response.error_code);

        if status == reqwest::StatusCode::TOO_MANY_REQUESTS || error_code == Some(429) {
            return Err(rate_limit_error(parsed.as_ref()));
        }
        if status == reqwest::StatusCode::UNAUTHORIZED || error_code == Some(401) {
            return Err(delivery_error(
                "Telegram authentication failed (HTTP 401)".to_string(),
            ));
        }
        if status == reqwest::StatusCode::FORBIDDEN || error_code == Some(403) {
            return Err(delivery_error(
                "Telegram rejected the bot or destination chat (HTTP 403)".to_string(),
            ));
        }
        if !status.is_success() {
            return Err(delivery_error(format!(
                "Telegram API returned HTTP {}",
                status.as_u16()
            )));
        }
        let Some(response) = parsed else {
            return Err(delivery_error(
                "Telegram API returned a malformed response".to_string(),
            ));
        };
        if !response.ok {
            if let Some(code) = response.error_code {
                return Err(delivery_error(format!(
                    "Telegram API rejected the message with error {code}"
                )));
            }
            return Err(delivery_error(
                "Telegram API rejected the message".to_string(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl Notifier for TelegramNotifier {
    async fn notify_incident(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        self.send_message(format!(
            "[Illuin] {} is down\n\n{}\n\nIncident: {}",
            monitor.name, incident.message, incident.id
        ))
        .await
    }

    async fn notify_reminder(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        self.send_message(format!(
            "[Illuin] Reminder: {} is still down\n\n{}\n\nIncident: {}\nThis is a repeated reminder until acknowledgement or recovery.",
            monitor.name, incident.message, incident.id
        ))
        .await
    }

    async fn notify_recovery(&self, monitor: &Monitor, incident: &Incident) -> anyhow::Result<()> {
        self.send_message(format!(
            "[Illuin] {} has recovered\n\nIncident: {}\nOriginal issue: {}",
            monitor.name, incident.id, incident.message
        ))
        .await
    }

    async fn send_test(&self) -> anyhow::Result<()> {
        self.send_message(
            "[Illuin] Test notification\n\nThis is a test notification from Illuin.".to_string(),
        )
        .await
    }
}

fn parse_chat_id(value: &str) -> anyhow::Result<Value> {
    if let Ok(id) = value.parse::<i64>() {
        if id != 0 {
            return Ok(json!(id));
        }
    }
    let valid_username = value.strip_prefix('@').is_some_and(|username| {
        (5..=32).contains(&username.len())
            && username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    });
    if valid_username {
        return Ok(Value::String(value.to_string()));
    }
    anyhow::bail!("Invalid Telegram chat ID; expected a non-zero integer or @channel_username");
}

fn transport_error(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "Telegram request timed out".to_string()
    } else if error.is_connect() {
        "Telegram connection failed".to_string()
    } else {
        "Telegram HTTPS transport failed".to_string()
    }
}

fn rate_limit_error(response: Option<&TelegramResponse>) -> anyhow::Error {
    let retry_after = response
        .and_then(|response| response.parameters.as_ref())
        .and_then(|parameters| parameters.retry_after);
    match retry_after {
        Some(seconds) => delivery_error(format!(
            "Telegram rate limit exceeded; retry after {seconds} seconds"
        )),
        None => delivery_error("Telegram rate limit exceeded".to_string()),
    }
}

fn delivery_error(message: String) -> anyhow::Error {
    let error = anyhow::anyhow!(message);
    tracing::warn!(%error, "Telegram delivery failed");
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use illuin_core::{IncidentCause, MonitorConfig, MonitorType};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer},
        ServerConfig,
    };
    use std::{
        net::SocketAddr,
        sync::{Arc, Mutex as StdMutex, Once},
    };
    use time::OffsetDateTime;
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::TcpListener,
        sync::Mutex,
        task::JoinHandle,
    };
    use tokio_rustls::TlsAcceptor;
    use tracing_subscriber::fmt::MakeWriter;

    const TOKEN: &str = "123456:telegram-test-token-secret";

    struct TestCertificate {
        ca: CertificateDer<'static>,
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    }

    #[derive(Clone)]
    struct CapturedRequest {
        path: String,
        payload: Value,
    }

    #[derive(Clone)]
    struct FixtureResponse {
        status: u16,
        body: String,
        delay: Duration,
    }

    impl FixtureResponse {
        fn json(status: u16, body: &str) -> Self {
            Self {
                status,
                body: body.to_string(),
                delay: Duration::ZERO,
            }
        }

        fn delayed(status: u16, body: &str, delay: Duration) -> Self {
            Self {
                status,
                body: body.to_string(),
                delay,
            }
        }
    }

    struct Fixture {
        ca: CertificateDer<'static>,
        address: SocketAddr,
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        task: JoinHandle<()>,
    }

    impl Fixture {
        #[allow(deprecated)]
        async fn start(responses: Vec<FixtureResponse>) -> Self {
            let TestCertificate {
                ca,
                certificate,
                key,
            } = certificate("localhost");
            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate], key)
                .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let task_requests = requests.clone();
            let task = tokio::spawn(async move {
                for response in responses {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = acceptor.accept(stream).await.unwrap();
                    let raw = read_request(&mut stream).await.unwrap();
                    let header_end = find_header_end(&raw).unwrap();
                    let head = String::from_utf8_lossy(&raw[..header_end]);
                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap()
                        .to_string();
                    let payload = serde_json::from_slice(&raw[header_end + 4..]).unwrap();
                    task_requests
                        .lock()
                        .await
                        .push(CapturedRequest { path, payload });
                    tokio::time::sleep(response.delay).await;
                    let reason = match response.status {
                        200 => "OK",
                        400 => "Bad Request",
                        401 => "Unauthorized",
                        429 => "Too Many Requests",
                        _ => "Response",
                    };
                    let http = format!(
                        "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response.status,
                        response.body.len(),
                        response.body
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                }
            });
            Self {
                ca,
                address,
                requests,
                task,
            }
        }

        fn base_url(&self) -> String {
            format!("https://localhost:{}", self.address.port())
        }

        fn client(&self, timeout: Duration) -> reqwest::Client {
            let root = reqwest::Certificate::from_der(self.ca.as_ref()).unwrap();
            reqwest::Client::builder()
                .add_root_certificate(root)
                .resolve("localhost", self.address)
                .no_proxy()
                .timeout(timeout)
                .build()
                .unwrap()
        }

        fn notifier(&self, chat_id: &str) -> TelegramNotifier {
            TelegramNotifier::with_client(
                config(chat_id),
                TOKEN.to_string(),
                self.client(Duration::from_secs(2)),
                &self.base_url(),
            )
            .unwrap()
        }

        async fn finish(self) -> Vec<CapturedRequest> {
            let Self {
                mut task, requests, ..
            } = self;
            match tokio::time::timeout(Duration::from_secs(5), &mut task).await {
                Ok(result) => result.unwrap(),
                Err(_) => {
                    task.abort();
                    panic!("Telegram fixture timed out");
                }
            }
            let captured = requests.lock().await.clone();
            captured
        }
    }

    static LOGS: StdMutex<Vec<u8>> = StdMutex::new(Vec::new());
    static LOG_INIT: Once = Once::new();

    #[derive(Clone)]
    struct LogBuffer;

    struct LogWriter;

    impl std::io::Write for LogWriter {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            LOGS.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for LogBuffer {
        type Writer = LogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            LogWriter
        }
    }

    fn init_log_capture() {
        LOG_INIT.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::TRACE)
                .with_writer(LogBuffer)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
    }

    fn log_contents() -> String {
        String::from_utf8(LOGS.lock().unwrap().clone()).unwrap()
    }

    fn certificate(host: &str) -> TestCertificate {
        let now = OffsetDateTime::now_utc();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec!["Illuin Test CA".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.not_before = now - time::Duration::days(1);
        ca_params.not_after = now + time::Duration::days(3650);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let server_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![host.to_string()]).unwrap();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(60);
        let certificate = params.signed_by(&server_key, &ca, &ca_key).unwrap();
        TestCertificate {
            ca: ca.der().clone(),
            certificate: certificate.der().clone(),
            key: PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        }
    }

    fn find_header_end(request: &[u8]) -> Option<usize> {
        request.windows(4).position(|window| window == b"\r\n\r\n")
    }

    async fn read_request<S>(stream: &mut S) -> std::io::Result<Vec<u8>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
            if let Some(header_end) = find_header_end(&request) {
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if request.len() >= header_end + 4 + content_length {
                    break;
                }
            }
        }
        Ok(request)
    }

    fn config(chat_id: &str) -> TelegramNotifierConfig {
        TelegramNotifierConfig {
            chat_id: chat_id.to_string(),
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
    async fn fixture_receives_all_notification_types_and_message_payloads() {
        let fixture = Fixture::start(vec![
            FixtureResponse::json(200, r#"{"ok":true,"result":{}}"#);
            4
        ])
        .await;
        let notifier = fixture.notifier("-100123456789");
        let monitor = monitor();
        let incident = incident(&monitor);

        notifier.notify_incident(&monitor, &incident).await.unwrap();
        notifier.notify_reminder(&monitor, &incident).await.unwrap();
        notifier.notify_recovery(&monitor, &incident).await.unwrap();
        notifier.send_test().await.unwrap();

        let requests = fixture.finish().await;
        assert_eq!(requests.len(), 4);
        for request in &requests {
            assert_eq!(request.path, format!("/bot{TOKEN}/sendMessage"));
            assert_eq!(request.payload["chat_id"], json!(-100123456789i64));
        }
        assert_eq!(
            requests[0].payload["text"],
            json!(format!(
                "[Illuin] Website is down\n\nService unavailable\n\nIncident: {}",
                incident.id
            ))
        );
        assert_eq!(
            requests[1].payload["text"],
            json!(format!(
                "[Illuin] Reminder: Website is still down\n\nService unavailable\n\nIncident: {}\nThis is a repeated reminder until acknowledgement or recovery.",
                incident.id
            ))
        );
        assert_eq!(
            requests[2].payload["text"],
            json!(format!(
                "[Illuin] Website has recovered\n\nIncident: {}\nOriginal issue: Service unavailable",
                incident.id
            ))
        );
        assert_eq!(
            requests[3].payload["text"],
            json!("[Illuin] Test notification\n\nThis is a test notification from Illuin.")
        );
    }

    #[test]
    fn constructor_validates_chat_ids_and_tokens_without_disclosing_them() {
        assert_eq!(
            parse_chat_id("@illuin_alerts").unwrap(),
            json!("@illuin_alerts")
        );
        assert_eq!(parse_chat_id("12345").unwrap(), json!(12345));
        for invalid in ["", "0", "abc", "@tiny", "@bad-name", " 12345"] {
            let error = TelegramNotifier::new(config(invalid), TOKEN.to_string())
                .err()
                .unwrap();
            assert!(error.to_string().contains("chat ID"));
            assert!(!error.to_string().contains(TOKEN));
        }
        for invalid in ["", " token with whitespace "] {
            let error = TelegramNotifier::new(config("12345"), invalid.to_string())
                .err()
                .unwrap();
            assert!(error.to_string().contains("bot token"));
            if !invalid.is_empty() {
                assert!(!error.to_string().contains(invalid));
            }
        }
    }

    #[tokio::test]
    async fn invalid_token_errors_and_logs_are_redacted() {
        init_log_capture();
        let body =
            format!(r#"{{"ok":false,"error_code":401,"description":"Unauthorized {TOKEN}"}}"#);
        let fixture = Fixture::start(vec![FixtureResponse::json(401, &body)]).await;
        let notifier = fixture.notifier("12345");

        let error = notifier.send_test().await.unwrap_err();
        let logs = log_contents();
        fixture.finish().await;

        assert!(error.to_string().contains("authentication failed"));
        assert!(!error.to_string().contains(TOKEN));
        assert!(!error.to_string().contains("Unauthorized"));
        assert!(logs.contains("authentication failed"));
        assert!(!logs.contains(TOKEN));
        assert!(!logs.contains("Unauthorized"));
    }

    #[tokio::test]
    async fn rate_limits_are_sanitized_and_include_retry_after() {
        let body = format!(
            r#"{{"ok":false,"error_code":429,"description":"raw-rate-limit-description {TOKEN}","parameters":{{"retry_after":7}}}}"#
        );
        let fixture = Fixture::start(vec![FixtureResponse::json(429, &body)]).await;
        let notifier = fixture.notifier("12345");

        let error = notifier.send_test().await.unwrap_err();
        fixture.finish().await;

        assert!(error.to_string().contains("rate limit"));
        assert!(error.to_string().contains("7 seconds"));
        assert!(!error.to_string().contains(TOKEN));
        assert!(!error.to_string().contains("raw-rate-limit-description"));
    }

    #[tokio::test]
    async fn timeouts_are_redacted() {
        let fixture = Fixture::start(vec![FixtureResponse::delayed(
            200,
            r#"{"ok":true,"result":{}}"#,
            Duration::from_millis(200),
        )])
        .await;
        let notifier = TelegramNotifier::with_client(
            config("12345"),
            TOKEN.to_string(),
            fixture.client(Duration::from_millis(50)),
            &fixture.base_url(),
        )
        .unwrap();

        let error = notifier.send_test().await.unwrap_err();
        fixture.finish().await;

        assert!(error.to_string().contains("timed out"));
        assert!(!error.to_string().contains(TOKEN));
    }

    #[tokio::test]
    async fn malformed_responses_are_redacted() {
        let fixture = Fixture::start(vec![FixtureResponse::json(
            200,
            &format!("not-json-{TOKEN}"),
        )])
        .await;
        let notifier = fixture.notifier("12345");

        let error = notifier.send_test().await.unwrap_err();
        fixture.finish().await;

        assert!(error.to_string().contains("malformed response"));
        assert!(!error.to_string().contains(TOKEN));
        assert!(!error.to_string().contains("not-json"));
    }

    #[tokio::test]
    async fn connection_failures_are_redacted() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let notifier = TelegramNotifier::with_client(
            config("12345"),
            TOKEN.to_string(),
            client,
            &format!("https://127.0.0.1:{port}"),
        )
        .unwrap();

        let error = notifier.send_test().await.unwrap_err();

        assert!(error.to_string().contains("Telegram"));
        assert!(!error.to_string().contains(TOKEN));
        assert!(!error.to_string().contains("127.0.0.1"));
    }
}
