use super::*;
use crate::{mysql::MysqlChecker, Checker};
use anyhow::{bail, ensure};
use std::sync::Arc;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SSL: u32 = 0x0000_0800;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_CONNECT_ATTRS: u32 = 0x0010_0000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;
const CAPABILITIES: u32 = CLIENT_LONG_PASSWORD
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41
    | CLIENT_SSL
    | CLIENT_TRANSACTIONS
    | CLIENT_SECURE_CONNECTION
    | CLIENT_PLUGIN_AUTH
    | CLIENT_CONNECT_ATTRS
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;

async fn read_packet<S>(stream: &mut S) -> anyhow::Result<(u8, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let length = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    ensure!(length <= 1_048_576, "packet too large");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    Ok((header[3], payload))
}

async fn write_packet<S>(stream: &mut S, sequence: u8, payload: &[u8]) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let length = payload.len() as u32;
    let header = [
        length as u8,
        (length >> 8) as u8,
        (length >> 16) as u8,
        sequence,
    ];
    stream.write_all(&header).await?;
    stream.write_all(payload).await?;
    Ok(())
}

fn push_lenenc_int(body: &mut Vec<u8>, value: u64) {
    assert!(value < 251);
    body.push(value as u8);
}

fn push_lenenc_str(body: &mut Vec<u8>, value: &str) {
    push_lenenc_int(body, value.len() as u64);
    body.extend_from_slice(value.as_bytes());
}

fn read_lenenc_int(payload: &[u8], position: &mut usize) -> anyhow::Result<u64> {
    let byte = *payload
        .get(*position)
        .ok_or_else(|| anyhow::anyhow!("missing lenenc"))?;
    *position += 1;
    ensure!(byte < 251, "unsupported lenenc value");
    Ok(u64::from(byte))
}

fn read_cstring<'a>(payload: &'a [u8], position: &mut usize) -> anyhow::Result<&'a [u8]> {
    let remaining = payload
        .get(*position..)
        .ok_or_else(|| anyhow::anyhow!("missing string"))?;
    let length = remaining
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| anyhow::anyhow!("unterminated string"))?;
    let value = &remaining[..length];
    *position += length + 1;
    Ok(value)
}

fn initial_handshake() -> Vec<u8> {
    let mut body = vec![0x0a];
    body.extend_from_slice(b"8.0.0\0");
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(b"12345678");
    body.push(0);
    body.extend_from_slice(&(CAPABILITIES as u16).to_le_bytes());
    body.push(33);
    body.extend_from_slice(&2u16.to_le_bytes());
    body.extend_from_slice(&((CAPABILITIES >> 16) as u16).to_le_bytes());
    body.push(21);
    body.extend_from_slice(&[0; 10]);
    body.extend_from_slice(b"abcdefghijkl\0");
    body.extend_from_slice(b"mysql_native_password\0");
    body
}

fn validate_handshake_response(payload: &[u8]) -> anyhow::Result<u32> {
    ensure!(payload.len() >= 32, "short handshake response");
    let capabilities = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    ensure!(
        capabilities & CLIENT_PROTOCOL_41 != 0,
        "protocol 4.1 required"
    );
    let mut position = 32;
    let username = read_cstring(payload, &mut position)?;
    ensure!(username == b"monitor", "unexpected MySQL username");
    if capabilities & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
        let length = read_lenenc_int(payload, &mut position)? as usize;
        position = position
            .checked_add(length)
            .ok_or_else(|| anyhow::anyhow!("invalid auth response"))?;
    } else if capabilities & CLIENT_SECURE_CONNECTION != 0 {
        let length = usize::from(
            *payload
                .get(position)
                .ok_or_else(|| anyhow::anyhow!("missing auth length"))?,
        );
        position += 1 + length;
    } else {
        read_cstring(payload, &mut position)?;
    }
    ensure!(position <= payload.len(), "invalid auth response length");
    if capabilities & CLIENT_CONNECT_WITH_DB != 0 {
        let database = read_cstring(payload, &mut position)?;
        ensure!(database == b"app", "unexpected MySQL database");
    }
    Ok(capabilities)
}

async fn write_error<S>(
    stream: &mut S,
    sequence: u8,
    code: u16,
    state: &str,
    message: &str,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut body = vec![0xff];
    body.extend_from_slice(&code.to_le_bytes());
    body.push(b'#');
    body.extend_from_slice(state.as_bytes());
    body.extend_from_slice(message.as_bytes());
    write_packet(stream, sequence, &body).await
}

async fn write_ok<S>(stream: &mut S, sequence: u8) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_packet(
        stream,
        sequence,
        &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00],
    )
    .await
}

async fn write_eof<S>(stream: &mut S, sequence: u8) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_packet(stream, sequence, &[0xfe, 0x00, 0x00, 0x02, 0x00]).await
}

async fn write_query_success<S>(stream: &mut S, request_sequence: u8) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let sequence = request_sequence.wrapping_add(1);
    write_packet(stream, sequence, &[1]).await?;
    let mut column = Vec::new();
    for value in ["def", "app", "", "", "1", ""] {
        push_lenenc_str(&mut column, value);
    }
    column.push(0x0c);
    column.extend_from_slice(&33u16.to_le_bytes());
    column.extend_from_slice(&1u32.to_le_bytes());
    column.push(0x03);
    column.extend_from_slice(&0u16.to_le_bytes());
    column.push(0);
    column.extend_from_slice(&[0, 0]);
    write_packet(stream, sequence.wrapping_add(1), &column).await?;
    write_eof(stream, sequence.wrapping_add(2)).await?;
    write_packet(stream, sequence.wrapping_add(3), &[1, b'1']).await?;
    write_eof(stream, sequence.wrapping_add(4)).await
}

async fn session<S>(
    stream: &mut S,
    response_sequence: u8,
    response: &[u8],
    mode: FixtureMode,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_handshake_response(response)?;
    if mode == FixtureMode::BadAuth {
        return write_error(
            stream,
            response_sequence.wrapping_add(1),
            1045,
            "28000",
            "Access denied with super-secret",
        )
        .await;
    }
    write_ok(stream, response_sequence.wrapping_add(1)).await?;
    for _ in 0..10 {
        let (sequence, payload) = read_packet(stream).await?;
        match payload.first() {
            Some(0x01) => return Ok(()),
            Some(0x03) => {
                ensure!(
                    payload.get(1..) == Some(b"SELECT 1"),
                    "unexpected MySQL query"
                );
                if mode == FixtureMode::QueryFailure {
                    return write_error(
                        stream,
                        sequence.wrapping_add(1),
                        1064,
                        "42000",
                        "intentional query failure",
                    )
                    .await;
                }
                write_query_success(stream, sequence).await?;
            }
            _ => bail!("unexpected MySQL command"),
        }
    }
    bail!("too many MySQL commands")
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
        write_packet(&mut stream, 0, &initial_handshake()).await?;
        let (sequence, response) = read_packet(&mut stream).await?;
        if tls {
            ensure!(response.len() == 32, "expected MySQL SSLRequest");
            let capabilities =
                u32::from_le_bytes([response[0], response[1], response[2], response[3]]);
            ensure!(capabilities & CLIENT_SSL != 0, "client did not request TLS");
            if mode == FixtureMode::TlsFailure {
                return Ok(());
            }
            let mut stream = acceptor.unwrap().accept(stream).await?;
            let (sequence, response) = read_packet(&mut stream).await?;
            session(&mut stream, sequence, &response, mode).await
        } else {
            session(&mut stream, sequence, &response, mode).await
        }
    });
    (port, handle)
}

#[tokio::test]
async fn mysql_success_executes_only_select_one() {
    let _env = EnvGuard::new("ILLUIN_TEST_MY_SUCCESS", "super-secret");
    let certificate = certificate("localhost");
    let checker = MysqlChecker::with_root(certificate.ca.clone());
    let (port, server) = spawn_fixture(FixtureMode::Success, false, certificate).await;
    let result = checker
        .check(&monitor(
            SqlDialect::Mysql,
            port,
            false,
            "ILLUIN_TEST_MY_SUCCESS",
        ))
        .await
        .unwrap();
    assert_success(&result, SqlDialect::Mysql, false);
    assert_server(server).await;
}

#[tokio::test]
async fn mysql_auth_query_and_timeout_failures_are_categorized() {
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
        let name = format!("ILLUIN_TEST_MY_FAILURE_{index}");
        let _env = EnvGuard::new(&name, "super-secret");
        let certificate = certificate("localhost");
        let checker = MysqlChecker::with_root(certificate.ca.clone());
        let (port, server) = spawn_fixture(mode, false, certificate).await;
        let mut monitor = monitor(SqlDialect::Mysql, port, false, &name);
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
async fn mysql_tls_success_and_failures_are_verified() {
    for (index, mode, certificate_host, succeeds) in [
        (0, FixtureMode::Success, "127.0.0.1", true),
        (1, FixtureMode::TlsFailure, "127.0.0.1", false),
        (2, FixtureMode::Success, "other.example", false),
    ] {
        let name = format!("ILLUIN_TEST_MY_TLS_{index}");
        let _env = EnvGuard::new(&name, "super-secret");
        let certificate = certificate(certificate_host);
        let checker = MysqlChecker::with_root(certificate.ca.clone());
        let (port, server) = spawn_fixture(mode, true, certificate).await;
        let result = checker
            .check(&monitor(SqlDialect::Mysql, port, true, &name))
            .await
            .unwrap();
        if succeeds {
            assert_success(&result, SqlDialect::Mysql, true);
            assert_server(server).await;
        } else {
            assert_failure(&result, IncidentCause::Ssl, "TLS");
            assert!(!result.error.unwrap().contains("super-secret"));
            server.abort();
        }
    }
}

#[tokio::test]
async fn mysql_connection_and_configuration_errors_are_redacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let _env = EnvGuard::new("ILLUIN_TEST_MY_CONNECTION", "super-secret");
    let result = MysqlChecker::new()
        .check(&monitor(
            SqlDialect::Mysql,
            port,
            false,
            "ILLUIN_TEST_MY_CONNECTION",
        ))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::ConnectionRefused, "connection");

    std::env::remove_var("ILLUIN_TEST_MY_MISSING");
    let result = MysqlChecker::new()
        .check(&monitor(
            SqlDialect::Mysql,
            3306,
            false,
            "ILLUIN_TEST_MY_MISSING",
        ))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Unknown, "password");

    let mut invalid = monitor(SqlDialect::Mysql, 3306, false, "ILLUIN_TEST_MY_CONNECTION");
    invalid.config = MonitorConfig::Mysql(SqlMonitorConfig {
        host: "user:super-secret@example.com".to_string(),
        port: 3306,
        database: "app".to_string(),
        username: "monitor".to_string(),
        password_env: "ILLUIN_TEST_MY_CONNECTION".to_string(),
        tls: false,
    });
    let result = MysqlChecker::new().check(&invalid).await.unwrap();
    assert_failure(&result, IncidentCause::Unknown, "host");
    assert!(!result.error.unwrap().contains("super-secret"));
}
