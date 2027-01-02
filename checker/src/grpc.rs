use crate::Checker;
use async_trait::async_trait;
use illuin_core::{
    CheckDetails, CheckResult, GrpcMonitorConfig, IncidentCause, Monitor, MonitorConfig,
};
use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tonic::transport::{ClientTlsConfig, Endpoint};
use tonic_health::pb::{
    health_check_response::ServingStatus, health_client::HealthClient, HealthCheckRequest,
};

pub struct GrpcChecker {
    root: Option<tonic::transport::Certificate>,
}

impl GrpcChecker {
    pub fn new() -> Self {
        Self { root: None }
    }

    #[cfg(test)]
    pub(crate) fn with_root(pem: String) -> Self {
        Self {
            root: Some(tonic::transport::Certificate::from_pem(pem)),
        }
    }
}

impl Default for GrpcChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct GrpcFailure {
    cause: IncidentCause,
    message: String,
}

impl GrpcFailure {
    fn new(cause: IncidentCause, message: impl Into<String>) -> Self {
        Self {
            cause,
            message: message.into(),
        }
    }
}

fn invalid_config() -> GrpcFailure {
    GrpcFailure::new(IncidentCause::Unknown, "invalid gRPC configuration")
}

fn validate(config: &GrpcMonitorConfig) -> Result<(), GrpcFailure> {
    let valid_host = !config.host.trim().is_empty()
        && !config.host.contains("://")
        && !config.host.contains('@')
        && !config.host.chars().any(char::is_whitespace);
    if !valid_host || config.port == 0 || config.service.chars().any(char::is_whitespace) {
        return Err(invalid_config());
    }
    Ok(())
}

async fn resolve(config: &GrpcMonitorConfig) -> Result<SocketAddr, GrpcFailure> {
    tokio::net::lookup_host((config.host.as_str(), config.port))
        .await
        .map_err(|_| GrpcFailure::new(IncidentCause::Dns, "gRPC DNS resolution failed"))?
        .next()
        .ok_or_else(|| {
            GrpcFailure::new(
                IncidentCause::Dns,
                "gRPC DNS resolution returned no addresses",
            )
        })
}

fn error_chain_io_kind(error: &(dyn std::error::Error + 'static)) -> Option<io::ErrorKind> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return Some(error.kind());
        }
        current = error.source();
    }
    None
}

fn classify_connect(error: tonic::transport::Error, tls: bool) -> GrpcFailure {
    let kind = error_chain_io_kind(&error);
    let description = error.to_string().to_ascii_lowercase();
    if kind == Some(io::ErrorKind::ConnectionRefused) || description.contains("connection refused")
    {
        return GrpcFailure::new(
            IncidentCause::ConnectionRefused,
            "gRPC server is unavailable",
        );
    }
    if kind == Some(io::ErrorKind::TimedOut) || description.contains("timed out") {
        return GrpcFailure::new(IncidentCause::Timeout, "gRPC connection timed out");
    }
    if tls {
        GrpcFailure::new(IncidentCause::Ssl, "gRPC TLS handshake failed")
    } else {
        GrpcFailure::new(
            IncidentCause::ConnectionRefused,
            "gRPC server is unavailable",
        )
    }
}

fn classify_status(status: tonic::Status) -> GrpcFailure {
    match status.code() {
        tonic::Code::DeadlineExceeded => {
            GrpcFailure::new(IncidentCause::Timeout, "gRPC health RPC deadline exceeded")
        }
        tonic::Code::NotFound => {
            GrpcFailure::new(IncidentCause::Unknown, "gRPC service is unknown")
        }
        tonic::Code::Unavailable => GrpcFailure::new(
            IncidentCause::ConnectionRefused,
            "gRPC server is unavailable",
        ),
        tonic::Code::Unimplemented => GrpcFailure::new(
            IncidentCause::Unknown,
            "gRPC health check is not implemented",
        ),
        tonic::Code::InvalidArgument => {
            GrpcFailure::new(IncidentCause::Unknown, "gRPC health RPC was rejected")
        }
        code => GrpcFailure::new(
            IncidentCause::Unknown,
            format!("gRPC health RPC failed with status {code:?}"),
        ),
    }
}

fn response_failure(status: i32) -> GrpcFailure {
    let message = if status == ServingStatus::Unknown as i32 {
        "gRPC health status is UNKNOWN"
    } else if status == ServingStatus::NotServing as i32 {
        "gRPC health status is NOT_SERVING"
    } else if status == ServingStatus::ServiceUnknown as i32 {
        "gRPC health status is SERVICE_UNKNOWN"
    } else {
        "gRPC health response contained an unknown status"
    };
    GrpcFailure::new(IncidentCause::Unknown, message)
}

fn failure_result(monitor: &Monitor, start: Instant, failure: GrpcFailure) -> CheckResult {
    CheckResult::failure(
        monitor.id,
        start.elapsed().as_millis() as u64,
        failure.message,
        failure.cause,
        CheckDetails::default(),
    )
}

async fn check_inner(
    checker: &GrpcChecker,
    monitor: &Monitor,
    config: &GrpcMonitorConfig,
) -> Result<CheckResult, GrpcFailure> {
    let remote = resolve(config).await?;
    let scheme = if config.tls { "https" } else { "http" };
    let uri = format!("{scheme}://{remote}");
    let timeout = Duration::from_secs(monitor.timeout_seconds);
    let mut endpoint = Endpoint::from_shared(uri)
        .map_err(|_| invalid_config())?
        .connect_timeout(timeout);
    if config.tls {
        let mut tls = ClientTlsConfig::new()
            .with_webpki_roots()
            .domain_name(config.host.clone())
            .timeout(timeout);
        if let Some(root) = &checker.root {
            tls = tls.ca_certificate(root.clone());
        }
        endpoint = endpoint
            .tls_config(tls)
            .map_err(|_| GrpcFailure::new(IncidentCause::Ssl, "gRPC TLS configuration failed"))?;
    }
    let channel = endpoint
        .connect()
        .await
        .map_err(|error| classify_connect(error, config.tls))?;
    let mut client = HealthClient::new(channel);
    let response = client
        .check(HealthCheckRequest {
            service: config.service.clone(),
        })
        .await
        .map_err(classify_status)?;
    let status = response.into_inner().status;
    if status != ServingStatus::Serving as i32 {
        return Err(response_failure(status));
    }

    let mut details = CheckDetails::default();
    details
        .extra
        .insert("grpc_status".to_string(), "SERVING".to_string());
    details.extra.insert(
        "service_name_configured".to_string(),
        (!config.service.is_empty()).to_string(),
    );
    details
        .extra
        .insert("tls_required".to_string(), config.tls.to_string());
    Ok(CheckResult::success(monitor.id, 0, details))
}

#[async_trait]
impl Checker for GrpcChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let config = match &monitor.config {
            MonitorConfig::Grpc(config) => config,
            _ => anyhow::bail!("Invalid config type for gRPC checker"),
        };
        let start = Instant::now();
        if let Err(failure) = validate(config) {
            return Ok(failure_result(monitor, start, failure));
        }
        match tokio::time::timeout(
            Duration::from_secs(monitor.timeout_seconds),
            check_inner(self, monitor, config),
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
                GrpcFailure::new(
                    IncidentCause::Timeout,
                    format!(
                        "gRPC health check timed out after {} seconds",
                        monitor.timeout_seconds
                    ),
                ),
            )),
        }
    }
}
