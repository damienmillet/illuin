use crate::{
    sql::{
        failure_result, io_failure, password, resolve, success_details, validate_config,
        SqlDialect, SqlFailure, HEALTH_QUERY,
    },
    Checker,
};
use async_trait::async_trait;
use illuin_core::{CheckResult, IncidentCause, Monitor, MonitorConfig, SqlMonitorConfig};
use rustls::{ClientConfig, RootCertStore};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Connection, NoTls, SimpleQueryMessage};
use tokio_postgres_rustls::MakeRustlsConnect;

pub struct PostgresChecker {
    roots: Arc<RootCertStore>,
}

impl PostgresChecker {
    pub fn new() -> Self {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self {
            roots: Arc::new(roots),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_root(certificate: rustls::pki_types::CertificateDer<'static>) -> Self {
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        Self {
            roots: Arc::new(roots),
        }
    }

    #[allow(deprecated)]
    fn client_config(&self) -> ClientConfig {
        ClientConfig::builder()
            .with_root_certificates(self.roots.as_ref().clone())
            .with_no_client_auth()
    }

    async fn check_inner(
        &self,
        monitor: &Monitor,
        config: &SqlMonitorConfig,
        password: &str,
    ) -> Result<CheckResult, SqlFailure> {
        let addresses = resolve(SqlDialect::Postgres, config).await?;
        let mut pg_config = tokio_postgres::Config::new();
        for address in addresses {
            pg_config.host(config.host.clone()).hostaddr(address);
        }
        pg_config
            .port(config.port)
            .user(config.username.clone())
            .password(password)
            .dbname(config.database.clone())
            .ssl_mode(if config.tls {
                SslMode::Require
            } else {
                SslMode::Disable
            })
            .connect_timeout(Duration::from_secs(monitor.timeout_seconds));

        if config.tls {
            let tls = MakeRustlsConnect::new(self.client_config());
            let (client, connection) = pg_config
                .connect(tls)
                .await
                .map_err(|error| classify_connect(error, true))?;
            drive(monitor, true, client, connection).await
        } else {
            let (client, connection) = pg_config
                .connect(NoTls)
                .await
                .map_err(|error| classify_connect(error, false))?;
            drive(monitor, false, client, connection).await
        }
    }
}

impl Default for PostgresChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Checker for PostgresChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let config = match &monitor.config {
            MonitorConfig::Postgres(config) => config,
            _ => anyhow::bail!("Invalid config type for PostgreSQL checker"),
        };
        let start = Instant::now();
        if let Err(failure) = validate_config(SqlDialect::Postgres, config) {
            return Ok(failure_result(monitor, start, failure));
        }
        let password = match password(SqlDialect::Postgres, config) {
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
                SqlFailure::timeout(SqlDialect::Postgres, monitor.timeout_seconds),
            )),
        }
    }
}

async fn drive<S, T>(
    monitor: &Monitor,
    tls: bool,
    client: Client,
    connection: Connection<S, T>,
) -> Result<CheckResult, SqlFailure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let task = tokio::spawn(connection);
    let result = client.simple_query(HEALTH_QUERY).await;
    drop(client);
    let _ = task.await;
    let messages = result.map_err(|_| query_failure())?;
    let mut rows = messages.iter().filter_map(|message| match message {
        SimpleQueryMessage::Row(row) => Some(row),
        _ => None,
    });
    let valid =
        matches!(rows.next(), Some(row) if row.get(0) == Some("1")) && rows.next().is_none();
    if !valid {
        return Err(query_failure());
    }
    Ok(CheckResult::success(
        monitor.id,
        0,
        success_details(SqlDialect::Postgres, tls),
    ))
}

fn query_failure() -> SqlFailure {
    SqlFailure::new(
        SqlDialect::Postgres,
        IncidentCause::Unknown,
        "query failed or returned an unexpected result",
    )
}

fn classify_connect(error: tokio_postgres::Error, tls: bool) -> SqlFailure {
    if let Some(database) = error.as_db_error() {
        if database.code().code().starts_with("28") {
            return SqlFailure::new(
                SqlDialect::Postgres,
                IncidentCause::Unknown,
                "authentication failed",
            );
        }
        return SqlFailure::new(
            SqlDialect::Postgres,
            IncidentCause::ConnectionRefused,
            "connection failed",
        );
    }
    if error_chain_contains::<rustls::Error>(&error) {
        return SqlFailure::new(
            SqlDialect::Postgres,
            IncidentCause::Ssl,
            "TLS handshake failed",
        );
    }
    if let Some(kind) = error_chain_io_kind(&error) {
        return io_failure(SqlDialect::Postgres, kind, tls);
    }
    if tls {
        SqlFailure::new(
            SqlDialect::Postgres,
            IncidentCause::Ssl,
            "TLS handshake failed",
        )
    } else {
        SqlFailure::new(
            SqlDialect::Postgres,
            IncidentCause::ConnectionRefused,
            "connection failed",
        )
    }
}

fn error_chain_contains<T: std::error::Error + 'static>(
    error: &(dyn std::error::Error + 'static),
) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if error.downcast_ref::<T>().is_some() {
            return true;
        }
        current = error.source();
    }
    false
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
