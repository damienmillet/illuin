use super::*;
use crate::{postgres::PostgresChecker, Checker};
use anyhow::{bail, ensure};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

async fn read_startup<S>(stream: &mut S) -> anyhow::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let length = stream.read_i32().await?;
    ensure!((8..=1_048_576).contains(&length), "invalid startup length");
    let mut body = vec![0; length as usize - 4];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn read_message<S>(stream: &mut S) -> anyhow::Result<(u8, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tag = stream.read_u8().await?;
    let length = stream.read_i32().await?;
    ensure!((4..=1_048_576).contains(&length), "invalid message length");
    let mut body = vec![0; length as usize - 4];
    stream.read_exact(&mut body).await?;
    Ok((tag, body))
}

async fn write_message<S>(stream: &mut S, tag: u8, body: &[u8]) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_u8(tag).await?;
    stream.write_i32(body.len() as i32 + 4).await?;
    stream.write_all(body).await?;
    Ok(())
}

fn push_i16(body: &mut Vec<u8>, value: i16) {
    body.extend_from_slice(&value.to_be_bytes());
}

fn push_i32(body: &mut Vec<u8>, value: i32) {
    body.extend_from_slice(&value.to_be_bytes());
}

fn error_body(code: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (field, value) in [
        (b'S', "ERROR"),
        (b'V', "ERROR"),
        (b'C', code),
        (b'M', message),
    ] {
        body.push(field);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    body
}

async fn write_error<S>(stream: &mut S, code: &str, message: &str) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_message(stream, b'E', &error_body(code, message)).await?;
    write_message(stream, b'Z', b"I").await
}

fn validate_startup(body: &[u8]) -> anyhow::Result<()> {
    ensure!(body.len() >= 4, "short startup packet");
    ensure!(
        body[..4] == 196608i32.to_be_bytes(),
        "unsupported startup protocol"
    );
    let values = body[4..]
        .split(|byte| *byte == 0)
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    ensure!(
        values
            .windows(2)
            .any(|pair| pair[0] == &b"user"[..] && pair[1] == &b"monitor"[..]),
        "missing startup user"
    );
    ensure!(
        values
            .windows(2)
            .any(|pair| pair[0] == &b"database"[..] && pair[1] == &b"app"[..]),
        "missing startup database"
    );
    Ok(())
}

async fn write_authentication_success<S>(stream: &mut S) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_message(stream, b'R', &0i32.to_be_bytes()).await?;
    for (name, value) in [
        ("server_version", "16.0"),
        ("client_encoding", "UTF8"),
        ("DateStyle", "ISO, MDY"),
        ("integer_datetimes", "on"),
    ] {
        let mut body = Vec::new();
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
        write_message(stream, b'S', &body).await?;
    }
    let mut key = Vec::new();
    push_i32(&mut key, 1);
    push_i32(&mut key, 1);
    write_message(stream, b'K', &key).await?;
    write_message(stream, b'Z', b"I").await
}

async fn write_query_success<S>(stream: &mut S) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut description = Vec::new();
    push_i16(&mut description, 1);
    description.extend_from_slice(b"?column?\0");
    push_i32(&mut description, 0);
    push_i16(&mut description, 0);
    push_i32(&mut description, 23);
    push_i16(&mut description, 4);
    push_i32(&mut description, -1);
    push_i16(&mut description, 0);
    write_message(stream, b'T', &description).await?;

    let mut row = Vec::new();
    push_i16(&mut row, 1);
    push_i32(&mut row, 1);
    row.push(b'1');
    write_message(stream, b'D', &row).await?;
    write_message(stream, b'C', b"SELECT 1\0").await?;
    write_message(stream, b'Z', b"I").await
}

async fn session<S>(stream: &mut S, startup: Vec<u8>, mode: FixtureMode) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_startup(&startup)?;
    if mode == FixtureMode::BadAuth {
        return write_error(
            stream,
            "28P01",
            "password authentication failed with super-secret",
        )
        .await;
    }
    write_authentication_success(stream).await?;
    for _ in 0..10 {
        let (tag, body) = read_message(stream).await?;
        match tag {
            b'Q' => {
                ensure!(body == b"SELECT 1\0", "unexpected SQL query");
                if mode == FixtureMode::QueryFailure {
                    return write_error(stream, "42601", "intentional query failure").await;
                }
                write_query_success(stream).await?;
            }
            b'X' => return Ok(()),
            _ => bail!("unexpected PostgreSQL client message"),
        }
    }
    bail!("too many PostgreSQL client messages")
}

#[allow(deprecated)]
async fn spawn_fixture(
    mode: FixtureMode,
    tls: bool,
    certificate: TestCertificate,
) -> (u16, JoinHandle<anyhow::Result<()>>) {
    let acceptor = if tls {
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.certificate], certificate.key)
            .unwrap();
        Some(TlsAcceptor::from(Arc::new(config)))
    } else {
        None
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        if mode == FixtureMode::Timeout {
            tokio::time::sleep(Duration::from_secs(3)).await;
            return Ok(());
        }
        let startup = read_startup(&mut stream).await?;
        if tls {
            ensure!(
                startup == [4, 210, 22, 47],
                "expected PostgreSQL SSLRequest"
            );
            stream.write_all(b"S").await?;
            if mode == FixtureMode::TlsFailure {
                return Ok(());
            }
            let mut stream = acceptor.unwrap().accept(stream).await?;
            let startup = read_startup(&mut stream).await?;
            session(&mut stream, startup, mode).await
        } else {
            session(&mut stream, startup, mode).await
        }
    });
    (port, handle)
}

#[tokio::test]
async fn postgres_success_executes_only_select_one() {
    let _env = EnvGuard::new("ILLUIN_TEST_PG_SUCCESS", "super-secret");
    let certificate = certificate("localhost");
    let checker = PostgresChecker::with_root(certificate.ca.clone());
    let (port, server) = spawn_fixture(FixtureMode::Success, false, certificate).await;
    let result = checker
        .check(&monitor(
            SqlDialect::Postgres,
            port,
            false,
            "ILLUIN_TEST_PG_SUCCESS",
        ))
        .await
        .unwrap();
    assert_success(&result, SqlDialect::Postgres, false);
    assert_server(server).await;
}

#[tokio::test]
async fn postgres_auth_query_and_timeout_failures_are_categorized() {
    for (index, mode, cause, message) in [
        (
            0,
            FixtureMode::BadAuth,
            IncidentCause::Unknown,
            "authentication",
        ),
        (
            1,
            FixtureMode::QueryFailure,
            IncidentCause::Unknown,
            "query",
        ),
        (2, FixtureMode::Timeout, IncidentCause::Timeout, "timed out"),
    ] {
        let name = format!("ILLUIN_TEST_PG_FAILURE_{index}");
        let _env = EnvGuard::new(&name, "super-secret");
        let certificate = certificate("localhost");
        let checker = PostgresChecker::with_root(certificate.ca.clone());
        let (port, server) = spawn_fixture(mode, false, certificate).await;
        let mut monitor = monitor(SqlDialect::Postgres, port, false, &name);
        monitor.timeout_seconds = 1;
        let result = checker.check(&monitor).await.unwrap();
        assert_failure(&result, cause, message);
        assert!(!result.error.unwrap().contains("super-secret"));
        if mode == FixtureMode::Timeout {
            server.abort();
        } else {
            assert_server(server).await;
        }
    }
}

#[tokio::test]
async fn postgres_tls_success_and_failures_are_verified() {
    for (index, mode, certificate_host, succeeds) in [
        (0, FixtureMode::Success, "127.0.0.1", true),
        (1, FixtureMode::TlsFailure, "127.0.0.1", false),
        (2, FixtureMode::Success, "other.example", false),
    ] {
        let name = format!("ILLUIN_TEST_PG_TLS_{index}");
        let _env = EnvGuard::new(&name, "super-secret");
        let certificate = certificate(certificate_host);
        let checker = PostgresChecker::with_root(certificate.ca.clone());
        let (port, server) = spawn_fixture(mode, true, certificate).await;
        let result = checker
            .check(&monitor(SqlDialect::Postgres, port, true, &name))
            .await
            .unwrap();
        if succeeds {
            assert_success(&result, SqlDialect::Postgres, true);
            assert_server(server).await;
        } else {
            assert_failure(&result, IncidentCause::Ssl, "TLS");
            assert!(!result.error.unwrap().contains("super-secret"));
            server.abort();
        }
    }
}

#[tokio::test]
async fn postgres_tls_required_never_falls_back_to_plaintext() {
    let _env = EnvGuard::new("ILLUIN_TEST_PG_TLS_REQUIRED", "super-secret");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fallback_attempted = Arc::new(AtomicBool::new(false));
    let server_fallback = fallback_attempted.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let startup = read_startup(&mut stream).await?;
        ensure!(startup == [4, 210, 22, 47], "expected SSLRequest");
        stream.write_all(b"N").await?;
        if let Ok(startup) = read_startup(&mut stream).await {
            server_fallback.store(true, Ordering::SeqCst);
            session(&mut stream, startup, FixtureMode::Success).await?;
        }
        Ok(())
    });

    let result = PostgresChecker::new()
        .check(&monitor(
            SqlDialect::Postgres,
            port,
            true,
            "ILLUIN_TEST_PG_TLS_REQUIRED",
        ))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Ssl, "TLS");
    assert_server(server).await;
    assert!(!fallback_attempted.load(Ordering::SeqCst));
}

#[tokio::test]
async fn postgres_connection_and_configuration_errors_are_redacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let _env = EnvGuard::new("ILLUIN_TEST_PG_CONNECTION", "super-secret");
    let result = PostgresChecker::new()
        .check(&monitor(
            SqlDialect::Postgres,
            port,
            false,
            "ILLUIN_TEST_PG_CONNECTION",
        ))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::ConnectionRefused, "connection");

    std::env::remove_var("ILLUIN_TEST_PG_MISSING");
    let result = PostgresChecker::new()
        .check(&monitor(
            SqlDialect::Postgres,
            5432,
            false,
            "ILLUIN_TEST_PG_MISSING",
        ))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Unknown, "password");

    let mut invalid = monitor(
        SqlDialect::Postgres,
        5432,
        false,
        "ILLUIN_TEST_PG_CONNECTION",
    );
    invalid.config = MonitorConfig::Postgres(SqlMonitorConfig {
        host: "user:super-secret@example.com".to_string(),
        port: 5432,
        database: "app".to_string(),
        username: "monitor".to_string(),
        password_env: "ILLUIN_TEST_PG_CONNECTION".to_string(),
        tls: false,
    });
    let result = PostgresChecker::new().check(&invalid).await.unwrap();
    assert_failure(&result, IncidentCause::Unknown, "host");
    assert!(!result.error.unwrap().contains("super-secret"));
}
