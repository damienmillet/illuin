use crate::Checker;
use async_trait::async_trait;
use illuin_core::{
    CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig, UdpMonitorConfig,
};
use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

pub struct UdpChecker;

impl UdpChecker {
    pub fn new() -> Self {
        Self
    }
}

impl Default for UdpChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct UdpFailure {
    cause: IncidentCause,
    message: String,
}

impl UdpFailure {
    fn new(cause: IncidentCause, message: impl Into<String>) -> Self {
        Self {
            cause,
            message: message.into(),
        }
    }
}

fn invalid_config() -> UdpFailure {
    UdpFailure::new(IncidentCause::Unknown, "invalid UDP configuration")
}

fn prepare(config: &UdpMonitorConfig) -> Result<(Vec<u8>, Option<Vec<u8>>), UdpFailure> {
    let valid_host = !config.host.trim().is_empty()
        && !config.host.contains("://")
        && !config.host.contains('@')
        && !config.host.chars().any(char::is_whitespace);
    let valid_mode = (config.send_only && config.expected_response.is_none())
        || (!config.send_only && config.expected_response.is_some());
    if !valid_host
        || config.port == 0
        || config.payload.is_empty()
        || config.expected_response.as_deref() == Some("")
        || config.max_response_bytes == 0
        || config.max_response_bytes > 65_507
        || !valid_mode
    {
        return Err(invalid_config());
    }
    let payload = config
        .payload_encoding
        .decode(&config.payload)
        .map_err(|_| invalid_config())?;
    let expected_response = config
        .expected_response
        .as_deref()
        .map(|response| config.response_encoding.decode(response))
        .transpose()
        .map_err(|_| invalid_config())?;
    Ok((payload, expected_response))
}

async fn resolve(config: &UdpMonitorConfig) -> Result<SocketAddr, UdpFailure> {
    tokio::net::lookup_host((config.host.as_str(), config.port))
        .await
        .map_err(|_| UdpFailure::new(IncidentCause::Dns, "UDP DNS resolution failed"))?
        .next()
        .ok_or_else(|| {
            UdpFailure::new(
                IncidentCause::Dns,
                "UDP DNS resolution returned no addresses",
            )
        })
}

fn send_failure(error: io::Error) -> UdpFailure {
    if error.kind() == io::ErrorKind::ConnectionRefused {
        UdpFailure::new(
            IncidentCause::ConnectionRefused,
            "UDP port unreachable during send",
        )
    } else {
        UdpFailure::new(IncidentCause::Unknown, "UDP send failed")
    }
}

fn receive_failure(error: io::Error) -> UdpFailure {
    if error.kind() == io::ErrorKind::ConnectionRefused {
        UdpFailure::new(IncidentCause::ConnectionRefused, "UDP port unreachable")
    } else {
        UdpFailure::new(IncidentCause::Unknown, "UDP receive failed")
    }
}

fn failure_result(monitor: &Monitor, start: Instant, failure: UdpFailure) -> CheckResult {
    CheckResult::failure(
        monitor.id,
        start.elapsed().as_millis() as u64,
        failure.message,
        failure.cause,
        CheckDetails::default(),
    )
}

async fn check_inner(
    monitor: &Monitor,
    config: &UdpMonitorConfig,
    payload: Vec<u8>,
    expected_response: Option<Vec<u8>>,
) -> Result<CheckResult, UdpFailure> {
    let remote = resolve(config).await?;
    let bind_address = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_address).await.map_err(send_failure)?;
    socket.connect(remote).await.map_err(send_failure)?;
    let sent = socket.send(&payload).await.map_err(send_failure)?;
    if sent != payload.len() {
        return Err(UdpFailure::new(IncidentCause::Unknown, "UDP send failed"));
    }

    let mut details = CheckDetails::default();
    details.extra.insert(
        "udp_mode".to_string(),
        if config.send_only {
            "send_only"
        } else {
            "request_response"
        }
        .to_string(),
    );
    details
        .extra
        .insert("payload_bytes".to_string(), payload.len().to_string());
    if config.send_only {
        return Ok(CheckResult::success(monitor.id, 0, details));
    }

    let Some(expected_response) = expected_response else {
        return Err(invalid_config());
    };
    let mut buffer = vec![0; usize::from(config.max_response_bytes) + 1];
    let received = socket.recv(&mut buffer).await.map_err(receive_failure)?;
    if received > usize::from(config.max_response_bytes) {
        return Err(UdpFailure::new(
            IncidentCause::ResponseMismatch,
            "UDP response exceeded max_response_bytes",
        ));
    }
    if buffer[..received] != expected_response {
        return Err(UdpFailure::new(
            IncidentCause::ResponseMismatch,
            "UDP response mismatch",
        ));
    }
    details
        .extra
        .insert("response_bytes".to_string(), received.to_string());
    Ok(CheckResult::success(monitor.id, 0, details))
}

#[async_trait]
impl Checker for UdpChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let config = match &monitor.config {
            MonitorConfig::Udp(config) => config,
            _ => anyhow::bail!("Invalid config type for UDP checker"),
        };
        let start = Instant::now();
        let (payload, expected_response) = match prepare(config) {
            Ok(prepared) => prepared,
            Err(failure) => return Ok(failure_result(monitor, start, failure)),
        };
        match tokio::time::timeout(
            Duration::from_secs(monitor.timeout_seconds),
            check_inner(monitor, config, payload, expected_response),
        )
        .await
        {
            Ok(Ok(mut result)) => {
                result.latency_ms = start.elapsed().as_millis() as u64;
                Ok(result)
            }
            Ok(Err(failure)) => Ok(failure_result(monitor, start, failure)),
            Err(_) => Ok(failure_result(
                monitor,
                start,
                UdpFailure::new(
                    IncidentCause::Timeout,
                    format!(
                        "UDP check timed out after {} seconds",
                        monitor.timeout_seconds
                    ),
                ),
            )),
        }
    }
}
