use illuin_core::{CheckDetails, CheckResult, IncidentCause, Monitor, SqlMonitorConfig};
use std::time::Instant;

pub(crate) const HEALTH_QUERY: &str = "SELECT 1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SqlDialect {
    Postgres,
    Mysql,
}

impl SqlDialect {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
        }
    }

    fn uppercase(self) -> &'static str {
        match self {
            Self::Postgres => "POSTGRESQL",
            Self::Mysql => "MYSQL",
        }
    }
}

#[derive(Debug)]
pub(crate) struct SqlFailure {
    pub(crate) cause: IncidentCause,
    pub(crate) message: String,
}

impl SqlFailure {
    pub(crate) fn new(dialect: SqlDialect, cause: IncidentCause, detail: &'static str) -> Self {
        Self {
            cause,
            message: format!("{} SQL check failed: {detail}", dialect.uppercase()),
        }
    }

    pub(crate) fn timeout(dialect: SqlDialect, seconds: u64) -> Self {
        Self {
            cause: IncidentCause::Timeout,
            message: format!(
                "{} SQL check timed out after {seconds} seconds",
                dialect.uppercase()
            ),
        }
    }
}

pub(crate) fn validate_config(
    dialect: SqlDialect,
    config: &SqlMonitorConfig,
) -> Result<(), SqlFailure> {
    let valid = !config.host.trim().is_empty()
        && !config.host.contains("://")
        && !config.host.contains('@')
        && !config.host.chars().any(char::is_whitespace)
        && config.port != 0
        && !config.database.trim().is_empty()
        && !config.username.trim().is_empty()
        && !config.password_env.trim().is_empty()
        && !config
            .password_env
            .chars()
            .any(|character| character == '=' || character == '\0' || character.is_whitespace());
    if valid {
        Ok(())
    } else {
        Err(SqlFailure::new(
            dialect,
            IncidentCause::Unknown,
            "invalid host, port, database, username, or password_env configuration",
        ))
    }
}

pub(crate) fn password(
    dialect: SqlDialect,
    config: &SqlMonitorConfig,
) -> Result<String, SqlFailure> {
    std::env::var(&config.password_env)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            SqlFailure::new(
                dialect,
                IncidentCause::Unknown,
                "password environment variable is not set or empty",
            )
        })
}

pub(crate) async fn resolve(
    dialect: SqlDialect,
    config: &SqlMonitorConfig,
) -> Result<Vec<std::net::IpAddr>, SqlFailure> {
    let addresses = tokio::net::lookup_host((config.host.as_str(), config.port))
        .await
        .map_err(|_| SqlFailure::new(dialect, IncidentCause::Dns, "DNS resolution failed"))?
        .map(|address| address.ip())
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(SqlFailure::new(
            dialect,
            IncidentCause::Dns,
            "DNS resolution returned no addresses",
        ));
    }
    Ok(addresses)
}

pub(crate) fn success_details(dialect: SqlDialect, tls: bool) -> CheckDetails {
    let mut details = CheckDetails::default();
    details
        .extra
        .insert("sql_dialect".to_string(), dialect.as_str().to_string());
    details
        .extra
        .insert("tls_required".to_string(), tls.to_string());
    details
}

pub(crate) fn failure_result(
    monitor: &Monitor,
    start: Instant,
    failure: SqlFailure,
) -> CheckResult {
    CheckResult::failure(
        monitor.id,
        start.elapsed().as_millis() as u64,
        failure.message,
        failure.cause,
        CheckDetails::default(),
    )
}

pub(crate) fn io_failure(dialect: SqlDialect, kind: std::io::ErrorKind, tls: bool) -> SqlFailure {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::TimedOut => {
            SqlFailure::new(dialect, IncidentCause::Timeout, "connection timed out")
        }
        ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::NotConnected
        | ErrorKind::BrokenPipe
        | ErrorKind::AddrNotAvailable => SqlFailure::new(
            dialect,
            IncidentCause::ConnectionRefused,
            "connection failed",
        ),
        _ if tls => SqlFailure::new(dialect, IncidentCause::Ssl, "TLS handshake failed"),
        _ => SqlFailure::new(
            dialect,
            IncidentCause::ConnectionRefused,
            "connection failed",
        ),
    }
}
