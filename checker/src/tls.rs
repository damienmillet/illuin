use crate::Checker;
use anyhow::anyhow;
use async_trait::async_trait;
use illuin_core::{CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig, MonitorState};
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::{certificate::X509Certificate, prelude::FromDer};

pub struct TlsChecker {
    roots: Arc<RootCertStore>,
}

impl TlsChecker {
    pub fn new() -> Self {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self {
            roots: Arc::new(roots),
        }
    }

    #[cfg(test)]
    fn with_root(certificate: rustls::pki_types::CertificateDer<'static>) -> Self {
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        Self {
            roots: Arc::new(roots),
        }
    }

    #[allow(deprecated)]
    async fn check_inner(
        &self,
        monitor: &Monitor,
        host: &str,
        port: u16,
        warning_days: u32,
    ) -> anyhow::Result<CheckResult> {
        let tcp = TcpStream::connect((host, port)).await?;
        let server_name = ServerName::try_from(host.to_string())?;
        let config = ClientConfig::builder()
            .with_root_certificates(self.roots.as_ref().clone())
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let stream = connector.connect(server_name, tcp).await?;
        let certificates = stream
            .get_ref()
            .1
            .peer_certificates()
            .ok_or_else(|| anyhow!("TLS peer did not provide a certificate"))?;
        let der = certificates
            .first()
            .ok_or_else(|| anyhow!("TLS peer certificate chain is empty"))?;
        let (_, certificate) = X509Certificate::from_der(der.as_ref())
            .map_err(|error| anyhow!("Failed to parse TLS certificate: {error}"))?;
        let expires_at = certificate.validity().not_after.timestamp();
        let remaining = expires_at.saturating_sub(jiff::Timestamp::now().as_second());
        let warning_seconds = i64::from(warning_days).saturating_mul(86400);
        let mut details = CheckDetails::default();
        details
            .extra
            .insert("warning_days".to_string(), warning_days.to_string());
        details.extra.insert(
            "expiration_seconds".to_string(),
            remaining.max(0).to_string(),
        );

        if remaining <= 0 {
            return Ok(CheckResult::failure(
                monitor.id,
                0,
                "TLS certificate is expired".to_string(),
                IncidentCause::Ssl,
                details,
            ));
        }
        if remaining <= warning_seconds {
            let details = CheckDetails {
                state: Some(MonitorState::Degraded),
                ..details
            };
            return Ok(CheckResult {
                monitor_id: monitor.id,
                timestamp: jiff::Timestamp::now(),
                success: true,
                latency_ms: 0,
                error: Some(format!("TLS certificate expires in {} seconds", remaining)),
                cause: Some(IncidentCause::Ssl),
                details,
            });
        }

        Ok(CheckResult::success(monitor.id, 0, details))
    }
}

impl Default for TlsChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Checker for TlsChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let (host, port, warning_days) = match &monitor.config {
            MonitorConfig::Tls {
                host,
                port,
                warning_days,
            } => (host.as_str(), *port, *warning_days),
            _ => anyhow::bail!("Invalid config type for TLS checker"),
        };
        let start = Instant::now();
        match tokio::time::timeout(
            Duration::from_secs(monitor.timeout_seconds),
            self.check_inner(monitor, host, port, warning_days),
        )
        .await
        {
            Ok(Ok(mut result)) => {
                result.latency_ms = start.elapsed().as_millis() as u64;
                Ok(result)
            }
            Ok(Err(error)) => Ok(CheckResult::failure(
                monitor.id,
                start.elapsed().as_millis() as u64,
                error.to_string(),
                IncidentCause::Ssl,
                CheckDetails::default(),
            )),
            Err(_) => Ok(CheckResult::failure(
                monitor.id,
                start.elapsed().as_millis() as u64,
                "TLS check timed out".to_string(),
                IncidentCause::Timeout,
                CheckDetails::default(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use illuin_core::MonitorType;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer},
        ServerConfig,
    };
    use time::{Duration as TimeDuration, OffsetDateTime};
    use tokio::{net::TcpListener, task::JoinHandle};
    use tokio_rustls::TlsAcceptor;
    use uuid::Uuid;

    struct TestCertificate {
        ca: CertificateDer<'static>,
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    }

    fn certificate(host: &str, validity_days: i64) -> TestCertificate {
        let now = OffsetDateTime::now_utc();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec!["Illuin Test CA".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.not_before = now - TimeDuration::days(1);
        ca_params.not_after = now + TimeDuration::days(3650);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let server_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![host.to_string()]).unwrap();
        params.not_before = now - TimeDuration::days(2);
        params.not_after = now + TimeDuration::days(validity_days);
        let certificate = params.signed_by(&server_key, &ca, &ca_key).unwrap();
        TestCertificate {
            ca: ca.der().clone(),
            certificate: certificate.der().clone(),
            key: PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        }
    }

    #[allow(deprecated)]
    async fn spawn_server(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        hang: bool,
    ) -> (u16, JoinHandle<()>) {
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if hang {
                tokio::time::sleep(Duration::from_secs(2)).await;
            } else {
                let _ = acceptor.accept(stream).await;
            }
        });
        (port, handle)
    }

    fn monitor(port: u16, warning_days: u32, timeout_seconds: u64) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Localhost certificate".to_string(),
            monitor_type: MonitorType::Tls,
            config: MonitorConfig::Tls {
                host: "localhost".to_string(),
                port,
                warning_days,
            },
            interval_seconds: 60,
            timeout_seconds,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    #[tokio::test]
    async fn valid_and_expiring_certificates_are_distinguished() {
        let valid = certificate("localhost", 60);
        let checker = TlsChecker::with_root(valid.ca.clone());
        let (port, server) = spawn_server(valid.certificate, valid.key, false).await;
        let result = checker.check(&monitor(port, 21, 2)).await.unwrap();
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.details.state, None);
        server.abort();

        let expiring = certificate("localhost", 10);
        let checker = TlsChecker::with_root(expiring.ca.clone());
        let (port, server) = spawn_server(expiring.certificate, expiring.key, false).await;
        let result = checker.check(&monitor(port, 21, 2)).await.unwrap();
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.details.state, Some(MonitorState::Degraded));
        assert_eq!(result.cause, Some(IncidentCause::Ssl));
        server.abort();
    }

    #[tokio::test]
    async fn invalid_certificates_fail_the_check() {
        let expired = certificate("localhost", -1);
        let checker = TlsChecker::with_root(expired.ca.clone());
        let (port, server) = spawn_server(expired.certificate, expired.key, false).await;
        let result = checker.check(&monitor(port, 21, 2)).await.unwrap();
        assert!(!result.success);
        assert_eq!(result.cause, Some(IncidentCause::Ssl));
        server.abort();

        let wrong_name = certificate("other.example", 60);
        let checker = TlsChecker::with_root(wrong_name.ca.clone());
        let (port, server) = spawn_server(wrong_name.certificate, wrong_name.key, false).await;
        let result = checker.check(&monitor(port, 21, 2)).await.unwrap();
        assert!(!result.success);
        assert_eq!(result.cause, Some(IncidentCause::Ssl));
        server.abort();

        let untrusted = certificate("localhost", 60);
        let (port, server) = spawn_server(untrusted.certificate, untrusted.key, false).await;
        let result = TlsChecker::new()
            .check(&monitor(port, 21, 2))
            .await
            .unwrap();
        assert!(!result.success);
        assert_eq!(result.cause, Some(IncidentCause::Ssl));
        server.abort();
    }

    #[tokio::test]
    async fn tls_timeout_is_reported() {
        let certificate = certificate("localhost", 60);
        let checker = TlsChecker::with_root(certificate.ca.clone());
        let (port, server) = spawn_server(certificate.certificate, certificate.key, true).await;
        let result = checker.check(&monitor(port, 21, 1)).await.unwrap();
        assert!(!result.success);
        assert_eq!(result.cause, Some(IncidentCause::Timeout));
        assert!(result.error.unwrap().contains("timed out"));
        server.abort();
    }
}
