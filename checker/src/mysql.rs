use crate::{
    sql::{
        failure_result, io_failure, password, resolve, success_details, validate_config,
        SqlDialect, SqlFailure, HEALTH_QUERY,
    },
    Checker,
};
use async_trait::async_trait;
use illuin_core::{CheckResult, IncidentCause, Monitor, MonitorConfig, SqlMonitorConfig};
use mysql_async::{prelude::Queryable, Conn, DriverError, Error, IoError, OptsBuilder, SslOpts};
use rustls::pki_types::CertificateDer;
use std::time::{Duration, Instant};

pub struct MysqlChecker {
    root_certificate: Option<CertificateDer<'static>>,
}

impl MysqlChecker {
    pub fn new() -> Self {
        Self {
            root_certificate: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_root(certificate: CertificateDer<'static>) -> Self {
        Self {
            root_certificate: Some(certificate),
        }
    }

    async fn check_inner(
        &self,
        monitor: &Monitor,
        config: &SqlMonitorConfig,
        password: &str,
    ) -> Result<CheckResult, SqlFailure> {
        let addresses = resolve(SqlDialect::Mysql, config).await?;
        let mut builder = OptsBuilder::default()
            .ip_or_hostname(config.host.clone())
            .tcp_port(config.port)
            .user(Some(config.username.clone()))
            .pass(Some(password.to_string()))
            .db_name(Some(config.database.clone()))
            .prefer_socket(false)
            .max_allowed_packet(Some(1_048_576))
            .wait_timeout(Some(
                usize::try_from(monitor.timeout_seconds).unwrap_or(usize::MAX),
            ))
            .resolved_ips(Some(addresses));
        if config.tls {
            let mut ssl = SslOpts::default();
            if let Some(root) = &self.root_certificate {
                ssl = ssl
                    .with_root_certs(vec![root.as_ref().to_vec().into()])
                    .with_disable_built_in_roots(true);
            }
            builder = builder.ssl_opts(Some(ssl));
        }

        let mut connection = Conn::new(builder)
            .await
            .map_err(|error| classify_connect(error, config.tls))?;
        let result = connection.query_first::<i32, _>(HEALTH_QUERY).await;
        let _ = connection.disconnect().await;
        let value = result.map_err(|_| query_failure())?;
        if value != Some(1) {
            return Err(query_failure());
        }
        Ok(CheckResult::success(
            monitor.id,
            0,
            success_details(SqlDialect::Mysql, config.tls),
        ))
    }
}

impl Default for MysqlChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Checker for MysqlChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let config = match &monitor.config {
            MonitorConfig::Mysql(config) => config,
            _ => anyhow::bail!("Invalid config type for MySQL checker"),
        };
        let start = Instant::now();
        if let Err(failure) = validate_config(SqlDialect::Mysql, config) {
            return Ok(failure_result(monitor, start, failure));
        }
        let password = match password(SqlDialect::Mysql, config) {
            Ok(password) => password,
            Err(failure) => return Ok(failure_result(monitor, start, failure)),
        };
        match tokio::time::timeout(
            Duration::from_secs(monitor.timeout_seconds),
            self.check_inner(monitor, config, &password),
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
                SqlFailure::timeout(SqlDialect::Mysql, monitor.timeout_seconds),
            )),
        }
    }
}

fn query_failure() -> SqlFailure {
    SqlFailure::new(
        SqlDialect::Mysql,
        IncidentCause::Unknown,
        "query failed or returned an unexpected result",
    )
}

fn classify_connect(error: Error, tls: bool) -> SqlFailure {
    match &error {
        Error::Server(server) if server.code == 1045 || server.state.starts_with("28") => {
            SqlFailure::new(
                SqlDialect::Mysql,
                IncidentCause::Unknown,
                "authentication failed",
            )
        }
        Error::Server(_) => SqlFailure::new(
            SqlDialect::Mysql,
            IncidentCause::ConnectionRefused,
            "connection failed",
        ),
        Error::Io(IoError::Tls(_)) => SqlFailure::new(
            SqlDialect::Mysql,
            IncidentCause::Ssl,
            "TLS handshake failed",
        ),
        Error::Io(IoError::Io(error))
            if tls && error.kind() == std::io::ErrorKind::ConnectionReset =>
        {
            SqlFailure::new(
                SqlDialect::Mysql,
                IncidentCause::Ssl,
                "TLS handshake failed",
            )
        }
        Error::Io(IoError::Io(error)) => io_failure(SqlDialect::Mysql, error.kind(), tls),
        Error::Driver(DriverError::NoClientSslFlagFromServer) => SqlFailure::new(
            SqlDialect::Mysql,
            IncidentCause::Ssl,
            "TLS handshake failed",
        ),
        _ => SqlFailure::new(
            SqlDialect::Mysql,
            IncidentCause::ConnectionRefused,
            "connection failed",
        ),
    }
}
