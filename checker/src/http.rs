//! HTTP/HTTPS checker.

use crate::Checker;
use async_trait::async_trait;
use illuin_core::{CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig};
use std::time::Instant;

/// HTTP/HTTPS checker implementation.
pub struct HttpChecker;

impl HttpChecker {
    pub fn new() -> Self {
        Self
    }

    fn build_client(follow_redirects: bool) -> reqwest::Client {
        let mut builder = reqwest::Client::builder().use_rustls_tls();
        if !follow_redirects {
            builder = builder.redirect(reqwest::redirect::Policy::none());
        }
        builder.build().expect("Failed to build HTTP client")
    }
}

impl Default for HttpChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Checker for HttpChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let (
            url,
            expected_status,
            keyword,
            keyword_inverted,
            json_path,
            json_expected,
            follow_redirects,
            basic_auth_user,
            basic_auth_password,
            headers,
        ) = match &monitor.config {
            MonitorConfig::Http {
                url,
                expected_status,
                keyword,
                keyword_inverted,
                json_path,
                json_expected,
                follow_redirects,
                basic_auth_user,
                basic_auth_password,
                headers,
            } => (
                url,
                expected_status,
                keyword,
                keyword_inverted,
                json_path,
                json_expected,
                follow_redirects,
                basic_auth_user,
                basic_auth_password,
                headers,
            ),
            _ => anyhow::bail!("Invalid config type for HTTP checker"),
        };

        let client = Self::build_client(*follow_redirects);
        let start = Instant::now();
        let details = CheckDetails::default();

        let mut request = client.get(url);

        if let (Some(user), Some(pass)) = (basic_auth_user, basic_auth_password) {
            request = request.basic_auth(user, Some(pass));
        }

        for (key, value) in headers {
            request = request.header(key, value);
        }

        request = request.timeout(std::time::Duration::from_secs(monitor.timeout_seconds));

        let response = match request.send().await {
            Ok(resp) => resp,
            Err(e) => {
                let latency = start.elapsed().as_millis() as u64;
                let cause = if e.is_timeout() {
                    IncidentCause::Timeout
                } else if e.is_connect() {
                    IncidentCause::ConnectionRefused
                } else {
                    IncidentCause::Unknown
                };
                return Ok(CheckResult::failure(
                    monitor.id,
                    latency,
                    e.to_string(),
                    cause,
                    details,
                ));
            }
        };

        let latency = start.elapsed().as_millis() as u64;
        let status = response.status().as_u16();

        if let Some(expected) = expected_status {
            if status != *expected {
                return Ok(CheckResult::failure(
                    monitor.id,
                    latency,
                    format!("Expected status {}, got {}", expected, status),
                    IncidentCause::HttpCode,
                    details,
                ));
            }
        } else if !response.status().is_success() {
            return Ok(CheckResult::failure(
                monitor.id,
                latency,
                format!("Unexpected status {}", status),
                IncidentCause::HttpCode,
                details,
            ));
        }

        let body = response.text().await.unwrap_or_default();

        if let Some(kw) = keyword {
            let contains = body.contains(kw.as_str());
            if *keyword_inverted {
                if contains {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        format!("Keyword '{}' found but inversion is set", kw),
                        IncidentCause::KeywordMismatch,
                        details,
                    ));
                }
            } else if !contains {
                return Ok(CheckResult::failure(
                    monitor.id,
                    latency,
                    format!("Keyword '{}' not found", kw),
                    IncidentCause::KeywordMismatch,
                    details,
                ));
            }
        }

        if let (Some(path), Some(expected)) = (json_path, json_expected) {
            let json: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        format!("Invalid JSON: {}", e),
                        IncidentCause::JsonAssertion,
                        details,
                    ));
                }
            };

            match get_json_path(&json, path) {
                Some(v) => {
                    let actual = match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    if actual != *expected {
                        return Ok(CheckResult::failure(
                            monitor.id,
                            latency,
                            format!(
                                "JSON path '{}': expected '{}', got '{}'",
                                path, expected, actual
                            ),
                            IncidentCause::JsonAssertion,
                            details,
                        ));
                    }
                }
                None => {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        format!("JSON path '{}' not found", path),
                        IncidentCause::JsonAssertion,
                        details,
                    ));
                }
            }
        }

        Ok(CheckResult::success(monitor.id, latency, details))
    }
}

/// Extract a value from a JSON object using a simple dot-notation path.
fn get_json_path<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let parts: Vec<&str> = path.split('.').collect();
    let mut current = value;
    for part in parts {
        current = current.get(part)?;
    }
    Some(current)
}
