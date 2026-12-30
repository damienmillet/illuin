//! TCP checker.

use crate::Checker;
use async_trait::async_trait;
use illuin_core::{CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig};
use std::time::Instant;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// TCP checker implementation.
pub struct TcpChecker;

impl TcpChecker {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TcpChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Checker for TcpChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let (host, port, banner_expected, read_timeout) = match &monitor.config {
            MonitorConfig::Tcp {
                host,
                port,
                banner_expected,
                read_timeout_seconds,
            } => (host, port, banner_expected, read_timeout_seconds),
            _ => anyhow::bail!("Invalid config type for TCP checker"),
        };

        let start = Instant::now();
        let details = CheckDetails::default();
        let addr = format!("{}:{}", host, port);

        let stream = match tokio::time::timeout(
            std::time::Duration::from_secs(monitor.timeout_seconds),
            TcpStream::connect(&addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let latency = start.elapsed().as_millis() as u64;
                return Ok(CheckResult::failure(
                    monitor.id,
                    latency,
                    format!("Connection failed: {}", e),
                    IncidentCause::ConnectionRefused,
                    details,
                ));
            }
            Err(_) => {
                let latency = start.elapsed().as_millis() as u64;
                return Ok(CheckResult::failure(
                    monitor.id,
                    latency,
                    "Connection timeout".to_string(),
                    IncidentCause::Timeout,
                    details,
                ));
            }
        };

        let latency = start.elapsed().as_millis() as u64;

        // Read banner if expected
        if let Some(expected_banner) = banner_expected {
            let mut stream = stream;
            let mut buf = vec![0u8; 1024];
            let read_result = tokio::time::timeout(
                std::time::Duration::from_secs(*read_timeout),
                stream.read(&mut buf),
            )
            .await;

            match read_result {
                Ok(Ok(n)) if n > 0 => {
                    let banner = String::from_utf8_lossy(&buf[..n]);
                    if !banner.contains(expected_banner.as_str()) {
                        return Ok(CheckResult::failure(
                            monitor.id,
                            latency,
                            format!(
                                "Banner mismatch: expected '{}', got '{}'",
                                expected_banner,
                                banner.trim()
                            ),
                            IncidentCause::BannerMismatch,
                            details,
                        ));
                    }
                }
                Ok(Ok(_)) => {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        "Empty banner received".to_string(),
                        IncidentCause::BannerMismatch,
                        details,
                    ));
                }
                Ok(Err(e)) => {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        format!("Failed to read banner: {}", e),
                        IncidentCause::Unknown,
                        details,
                    ));
                }
                Err(_) => {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        "Banner read timeout".to_string(),
                        IncidentCause::Timeout,
                        details,
                    ));
                }
            }
        }

        Ok(CheckResult::success(monitor.id, latency, details))
    }
}
