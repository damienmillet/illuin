use crate::{grpc::GrpcChecker, Checker};
use illuin_core::{
    CheckResult, GrpcMonitorConfig, IncidentCause, Monitor, MonitorConfig, MonitorType,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use time::OffsetDateTime;
use tokio::{
    net::TcpListener,
    sync::oneshot,
    task::JoinHandle,
    time::{timeout, Duration},
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{
    transport::{Identity, Server, ServerTlsConfig},
    Code, Request, Response, Status,
};
use tonic_health::pb::{
    health_server::{Health, HealthServer},
    HealthCheckRequest, HealthCheckResponse,
};
use uuid::Uuid;

#[derive(Clone)]
struct TestCertificate {
    ca_pem: String,
    certificate_pem: String,
    key_pem: String,
}

fn test_certificate(host: &str) -> TestCertificate {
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
        ca_pem: ca.pem(),
        certificate_pem: certificate.pem(),
        key_pem: server_key.serialize_pem(),
    }
}

#[derive(Clone)]
struct FixtureHealth {
    expected_service: String,
    status: i32,
    rpc_error: Option<Code>,
    delay: Duration,
}

#[tonic::async_trait]
impl Health for FixtureHealth {
    async fn check(
        &self,
        request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        if request.get_ref().service != self.expected_service {
            return Err(Status::invalid_argument("unexpected service metadata"));
        }
        if let Some(code) = self.rpc_error {
            return Err(Status::new(code, "super-secret-metadata"));
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        Ok(Response::new(HealthCheckResponse {
            status: self.status,
        }))
    }

    type WatchStream = ReceiverStream<Result<HealthCheckResponse, Status>>;

    async fn watch(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        Err(Status::unimplemented("watch is not used by this fixture"))
    }
}

#[derive(Clone)]
struct FixtureOptions {
    service: String,
    status: i32,
    rpc_error: Option<Code>,
    delay: Duration,
    tls: Option<TestCertificate>,
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            service: String::new(),
            status: 1,
            rpc_error: None,
            delay: Duration::ZERO,
            tls: None,
        }
    }
}

struct RunningFixture {
    port: u16,
    shutdown: Option<oneshot::Sender<()>>,
    handle: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl RunningFixture {
    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        timeout(Duration::from_secs(4), &mut self.handle)
            .await
            .expect("gRPC fixture timed out")
            .expect("gRPC fixture panicked")
            .expect("gRPC fixture failed");
    }
}

async fn spawn_fixture(options: FixtureOptions) -> RunningFixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let incoming = TcpListenerStream::new(listener);
    let FixtureOptions {
        service,
        status,
        rpc_error,
        delay,
        tls,
    } = options;
    let health = FixtureHealth {
        expected_service: service,
        status,
        rpc_error,
        delay,
    };
    let (shutdown, shutdown_receiver) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let builder = Server::builder();
        let mut builder = match tls {
            Some(certificate) => builder
                .tls_config(ServerTlsConfig::new().identity(Identity::from_pem(
                    certificate.certificate_pem,
                    certificate.key_pem,
                )))
                .unwrap(),
            None => builder,
        };
        builder
            .add_service(HealthServer::new(health))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown_receiver.await;
            })
            .await
    });
    RunningFixture {
        port,
        shutdown: Some(shutdown),
        handle,
    }
}

fn base_config(port: u16) -> GrpcMonitorConfig {
    GrpcMonitorConfig {
        host: "127.0.0.1".to_string(),
        port,
        service: String::new(),
        tls: false,
    }
}

fn monitor(config: GrpcMonitorConfig) -> Monitor {
    Monitor {
        id: Uuid::new_v4(),
        name: "gRPC test".to_string(),
        monitor_type: MonitorType::Grpc,
        config: MonitorConfig::Grpc(config),
        interval_seconds: 60,
        timeout_seconds: 1,
        retries: 1,
        enabled: true,
        group: None,
        tags: Vec::new(),
    }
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

#[tokio::test]
async fn grpc_overall_and_named_services_use_standard_health_check() {
    for service in ["", "example.health"] {
        let fixture = spawn_fixture(FixtureOptions {
            service: service.to_string(),
            ..FixtureOptions::default()
        })
        .await;
        let mut config = base_config(fixture.port);
        config.service = service.to_string();
        let result = GrpcChecker::new().check(&monitor(config)).await.unwrap();
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.cause, None);
        assert_eq!(
            result.details.extra.get("grpc_status").map(String::as_str),
            Some("SERVING")
        );
        assert_eq!(
            result
                .details
                .extra
                .get("service_name_configured")
                .map(String::as_str),
            Some(if service.is_empty() { "false" } else { "true" })
        );
        assert_eq!(
            result.details.extra.get("tls_required").map(String::as_str),
            Some("false")
        );
        fixture.stop().await;
    }
}

#[tokio::test]
async fn grpc_non_serving_statuses_and_rpc_errors_are_explicit_and_redacted() {
    for (status, message) in [
        (0, "UNKNOWN"),
        (2, "NOT_SERVING"),
        (3, "SERVICE_UNKNOWN"),
        (99, "unknown status"),
    ] {
        let fixture = spawn_fixture(FixtureOptions {
            service: "example.health".to_string(),
            status,
            ..FixtureOptions::default()
        })
        .await;
        let mut config = base_config(fixture.port);
        config.service = "example.health".to_string();
        let result = GrpcChecker::new().check(&monitor(config)).await.unwrap();
        assert_failure(&result, IncidentCause::Unknown, message);
        assert!(!result.error.unwrap().contains("super-secret"));
        fixture.stop().await;
    }

    for (code, cause, message) in [
        (Code::NotFound, IncidentCause::Unknown, "service is unknown"),
        (
            Code::Unavailable,
            IncidentCause::ConnectionRefused,
            "unavailable",
        ),
        (Code::DeadlineExceeded, IncidentCause::Timeout, "deadline"),
        (
            Code::Unimplemented,
            IncidentCause::Unknown,
            "not implemented",
        ),
    ] {
        let fixture = spawn_fixture(FixtureOptions {
            service: "example.health".to_string(),
            rpc_error: Some(code),
            ..FixtureOptions::default()
        })
        .await;
        let mut config = base_config(fixture.port);
        config.service = "example.health".to_string();
        let result = GrpcChecker::new().check(&monitor(config)).await.unwrap();
        assert_failure(&result, cause, message);
        assert!(!result.error.unwrap().contains("super-secret-metadata"));
        fixture.stop().await;
    }
}

#[tokio::test]
async fn grpc_unavailable_server_and_deadline_are_distinguished() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    for tls in [false, true] {
        let mut config = base_config(port);
        config.tls = tls;
        let result = GrpcChecker::new().check(&monitor(config)).await.unwrap();
        assert_failure(&result, IncidentCause::ConnectionRefused, "unavailable");
        assert!(!result.error.unwrap().contains("127.0.0.1"));
    }

    let fixture = spawn_fixture(FixtureOptions {
        delay: Duration::from_millis(1500),
        ..FixtureOptions::default()
    })
    .await;
    let result = GrpcChecker::new()
        .check(&monitor(base_config(fixture.port)))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Timeout, "gRPC");
    fixture.stop().await;
}

#[tokio::test]
async fn grpc_tls_is_required_and_verified_when_enabled() {
    let certificate = test_certificate("127.0.0.1");
    let fixture = spawn_fixture(FixtureOptions {
        tls: Some(certificate.clone()),
        ..FixtureOptions::default()
    })
    .await;
    let mut config = base_config(fixture.port);
    config.tls = true;
    let result = GrpcChecker::with_root(certificate.ca_pem.clone())
        .check(&monitor(config))
        .await
        .unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(
        result.details.extra.get("tls_required").map(String::as_str),
        Some("true")
    );
    fixture.stop().await;

    let fixture = spawn_fixture(FixtureOptions {
        tls: Some(certificate.clone()),
        ..FixtureOptions::default()
    })
    .await;
    let mut config = base_config(fixture.port);
    config.tls = true;
    let result = GrpcChecker::new().check(&monitor(config)).await.unwrap();
    assert_failure(&result, IncidentCause::Ssl, "TLS");
    assert!(!result.error.unwrap().contains("super-secret"));
    fixture.stop().await;

    let wrong_name = test_certificate("other.example");
    let fixture = spawn_fixture(FixtureOptions {
        tls: Some(wrong_name.clone()),
        ..FixtureOptions::default()
    })
    .await;
    let mut config = base_config(fixture.port);
    config.tls = true;
    let result = GrpcChecker::with_root(wrong_name.ca_pem.clone())
        .check(&monitor(config))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Ssl, "TLS");
    fixture.stop().await;
}
