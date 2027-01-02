use crate::sql::SqlDialect;
use illuin_core::{
    CheckResult, IncidentCause, Monitor, MonitorConfig, MonitorType, SqlMonitorConfig,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use uuid::Uuid;

mod mysql;
mod postgres;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixtureMode {
    Success,
    BadAuth,
    QueryFailure,
    Timeout,
    TlsFailure,
}

struct TestCertificate {
    ca: CertificateDer<'static>,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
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

struct EnvGuard {
    name: String,
}

impl EnvGuard {
    fn new(name: &str, value: &str) -> Self {
        std::env::set_var(name, value);
        Self {
            name: name.to_string(),
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        std::env::remove_var(&self.name);
    }
}

fn monitor(dialect: SqlDialect, port: u16, tls: bool, password_env: &str) -> Monitor {
    let config = SqlMonitorConfig {
        host: "127.0.0.1".to_string(),
        port,
        database: "app".to_string(),
        username: "monitor".to_string(),
        password_env: password_env.to_string(),
        tls,
    };
    let (monitor_type, config) = match dialect {
        SqlDialect::Postgres => (MonitorType::Postgres, MonitorConfig::Postgres(config)),
        SqlDialect::Mysql => (MonitorType::Mysql, MonitorConfig::Mysql(config)),
    };
    Monitor {
        id: Uuid::new_v4(),
        name: format!("{} SQL", dialect.as_str()),
        monitor_type,
        config,
        interval_seconds: 60,
        timeout_seconds: 2,
        retries: 1,
        enabled: true,
        group: None,
        tags: Vec::new(),
    }
}

fn assert_success(result: &CheckResult, dialect: SqlDialect, tls: bool) {
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.cause, None);
    assert_eq!(
        result.details.extra.get("sql_dialect").map(String::as_str),
        Some(dialect.as_str())
    );
    assert_eq!(
        result.details.extra.get("tls_required").map(String::as_str),
        Some(if tls { "true" } else { "false" })
    );
}

fn assert_failure(result: &CheckResult, cause: IncidentCause, message: &str) {
    assert!(!result.success);
    assert_eq!(result.cause, Some(cause), "{:?}", result.error);
    assert!(
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains(message)),
        "expected {message:?} in {:?}",
        result.error
    );
}

async fn assert_server(server: JoinHandle<anyhow::Result<()>>) {
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("fixture timed out")
        .expect("fixture panicked")
        .expect("fixture failed");
}
