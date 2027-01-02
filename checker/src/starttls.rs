use crate::Checker;
use async_trait::async_trait;
use illuin_core::{
    CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig, StartTlsProtocol,
};
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

const MAX_LINE_BYTES: usize = 8192;
const MAX_BER_BYTES: usize = 65536;
const MAX_RESPONSE_LINES: usize = 100;
const LDAP_STARTTLS_OID: &[u8] = b"1.3.6.1.4.1.1466.20037";
const LDAP_STARTTLS_REQUEST: [u8; 31] = [
    0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, 0x31, 0x2e, 0x33, 0x2e, 0x36, 0x2e, 0x31,
    0x2e, 0x34, 0x2e, 0x31, 0x2e, 0x31, 0x34, 0x36, 0x36, 0x2e, 0x32, 0x30, 0x30, 0x33, 0x37,
];

pub struct StartTlsChecker {
    roots: Arc<RootCertStore>,
}

impl StartTlsChecker {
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
        protocol: StartTlsProtocol,
        server_name: Option<&str>,
    ) -> Result<CheckResult, CheckFailure> {
        let mut details = CheckDetails::default();
        details.extra.insert(
            "starttls_protocol".to_string(),
            protocol.as_str().to_string(),
        );

        let dns_start = Instant::now();
        let addresses = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| {
                CheckFailure::new(
                    IncidentCause::Dns,
                    format!(
                        "DNS resolution failed for {} STARTTLS monitor",
                        protocol.as_str().to_uppercase()
                    ),
                )
            })?
            .collect::<Vec<_>>();
        details.dns_ms = Some(dns_start.elapsed().as_millis() as u64);
        if addresses.is_empty() {
            return Err(CheckFailure::new(
                IncidentCause::Dns,
                format!(
                    "DNS resolution returned no addresses for {} STARTTLS monitor",
                    protocol.as_str().to_uppercase()
                ),
            ));
        }

        let connect_start = Instant::now();
        let mut stream = TcpStream::connect(addresses.as_slice())
            .await
            .map_err(|_| {
                CheckFailure::new(
                    IncidentCause::ConnectionRefused,
                    format!(
                        "TCP connection failed for {} STARTTLS monitor",
                        protocol.as_str().to_uppercase()
                    ),
                )
            })?;
        details.connect_ms = Some(connect_start.elapsed().as_millis() as u64);

        negotiate(&mut stream, protocol)
            .await
            .map_err(|error| CheckFailure::negotiation(protocol, error))?;

        let tls_start = Instant::now();
        let server_name = ServerName::try_from(server_name.unwrap_or(host).to_string())
            .map_err(|_| CheckFailure::tls(protocol))?;
        let config = ClientConfig::builder()
            .with_root_certificates(self.roots.as_ref().clone())
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let _stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|_| CheckFailure::tls(protocol))?;
        details.tls_ms = Some(tls_start.elapsed().as_millis() as u64);

        Ok(CheckResult::success(monitor.id, 0, details))
    }
}

impl Default for StartTlsChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct CheckFailure {
    cause: IncidentCause,
    message: String,
}

impl CheckFailure {
    fn new(cause: IncidentCause, message: String) -> Self {
        Self { cause, message }
    }

    fn negotiation(protocol: StartTlsProtocol, error: NegotiationFailure) -> Self {
        Self::new(
            IncidentCause::Unknown,
            format!(
                "{} STARTTLS negotiation failed: {}",
                protocol.as_str().to_uppercase(),
                error.as_str()
            ),
        )
    }

    fn tls(protocol: StartTlsProtocol) -> Self {
        Self::new(
            IncidentCause::Ssl,
            format!(
                "{} TLS handshake failed after STARTTLS",
                protocol.as_str().to_uppercase()
            ),
        )
    }
}

#[async_trait]
impl Checker for StartTlsChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let (host, port, protocol, server_name) = match &monitor.config {
            MonitorConfig::StartTls {
                host,
                port,
                protocol,
                server_name,
            } => (host.as_str(), *port, *protocol, server_name.as_deref()),
            _ => anyhow::bail!("Invalid config type for STARTTLS checker"),
        };
        if !valid_host(host) || server_name.is_some_and(|value| !valid_host(value)) || port == 0 {
            return Ok(CheckResult::failure(
                monitor.id,
                0,
                "Invalid STARTTLS host or port configuration".to_string(),
                IncidentCause::Unknown,
                CheckDetails::default(),
            ));
        }

        let start = Instant::now();
        match tokio::time::timeout(
            Duration::from_secs(monitor.timeout_seconds),
            self.check_inner(monitor, host, port, protocol, server_name),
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
                error.message,
                error.cause,
                CheckDetails::default(),
            )),
            Err(_) => Ok(CheckResult::failure(
                monitor.id,
                start.elapsed().as_millis() as u64,
                format!(
                    "STARTTLS check timed out after {} seconds",
                    monitor.timeout_seconds
                ),
                IncidentCause::Timeout,
                CheckDetails::default(),
            )),
        }
    }
}

fn valid_host(value: &str) -> bool {
    !value.trim().is_empty()
        && !value.contains("://")
        && !value.contains('@')
        && !value.chars().any(char::is_whitespace)
}

#[derive(Debug, Clone, Copy)]
enum NegotiationFailure {
    Io,
    Greeting,
    Capability,
    Command,
    Response,
    Malformed,
}

impl NegotiationFailure {
    fn as_str(self) -> &'static str {
        match self {
            Self::Io => "transport read or write failed",
            Self::Greeting => "invalid server greeting",
            Self::Capability => "server does not advertise STARTTLS",
            Self::Command => "server rejected the STARTTLS command",
            Self::Response => "unexpected server response",
            Self::Malformed => "malformed or oversized server response",
        }
    }
}

impl From<std::io::Error> for NegotiationFailure {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

type NegotiationResult<T> = Result<T, NegotiationFailure>;

async fn read_line(stream: &mut TcpStream) -> NegotiationResult<String> {
    let mut bytes = Vec::new();
    loop {
        let byte = stream.read_u8().await?;
        if byte == b'\n' {
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            return String::from_utf8(bytes).map_err(|_| NegotiationFailure::Malformed);
        }
        bytes.push(byte);
        if bytes.len() > MAX_LINE_BYTES {
            return Err(NegotiationFailure::Malformed);
        }
    }
}

async fn write_line(stream: &mut TcpStream, line: &str) -> NegotiationResult<()> {
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\r\n").await?;
    Ok(())
}

fn response_code(line: &str) -> Option<u16> {
    line.get(..3)?.parse::<u16>().ok()
}

fn expect_code(line: &str, expected: u16, failure: NegotiationFailure) -> NegotiationResult<()> {
    if response_code(line) == Some(expected) {
        Ok(())
    } else {
        Err(failure)
    }
}

async fn read_numeric_response(
    stream: &mut TcpStream,
    expected: u16,
    failure: NegotiationFailure,
) -> NegotiationResult<Vec<String>> {
    let mut lines = Vec::new();
    for _ in 0..MAX_RESPONSE_LINES {
        let line = read_line(stream).await?;
        expect_code(&line, expected, failure)?;
        match line.as_bytes().get(3) {
            Some(b' ') => return Ok(lines.into_iter().chain([line]).collect()),
            Some(b'-') => lines.push(line),
            _ => return Err(NegotiationFailure::Malformed),
        }
    }
    Err(NegotiationFailure::Malformed)
}

async fn negotiate_smtp(stream: &mut TcpStream) -> NegotiationResult<()> {
    read_numeric_response(stream, 220, NegotiationFailure::Greeting).await?;
    write_line(stream, "EHLO illuin.local").await?;
    let capabilities = read_numeric_response(stream, 250, NegotiationFailure::Response).await?;
    if !capabilities.iter().any(|line| {
        line.get(4..)
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("STARTTLS"))
    }) {
        return Err(NegotiationFailure::Capability);
    }
    write_line(stream, "STARTTLS").await?;
    read_numeric_response(stream, 220, NegotiationFailure::Command).await?;
    Ok(())
}

async fn negotiate_imap(stream: &mut TcpStream) -> NegotiationResult<()> {
    let greeting = read_line(stream).await?;
    if !greeting.starts_with("* OK") {
        return Err(NegotiationFailure::Greeting);
    }
    write_line(stream, "a001 CAPABILITY").await?;
    let mut supported = false;
    let mut completed = false;
    for _ in 0..MAX_RESPONSE_LINES {
        let line = read_line(stream).await?;
        if let Some(capabilities) = line.strip_prefix("* CAPABILITY ") {
            supported |= capabilities
                .split_whitespace()
                .any(|value| value.eq_ignore_ascii_case("STARTTLS"));
        } else if let Some(result) = line.strip_prefix("a001 ") {
            if !result.starts_with("OK") {
                return Err(NegotiationFailure::Command);
            }
            completed = true;
            break;
        }
    }
    if !completed {
        return Err(NegotiationFailure::Malformed);
    }
    if !supported {
        return Err(NegotiationFailure::Capability);
    }

    write_line(stream, "a002 STARTTLS").await?;
    for _ in 0..MAX_RESPONSE_LINES {
        let line = read_line(stream).await?;
        if let Some(result) = line.strip_prefix("a002 ") {
            return if result.starts_with("OK") {
                Ok(())
            } else {
                Err(NegotiationFailure::Command)
            };
        }
    }
    Err(NegotiationFailure::Malformed)
}

async fn negotiate_pop3(stream: &mut TcpStream) -> NegotiationResult<()> {
    if !read_line(stream).await?.starts_with("+OK") {
        return Err(NegotiationFailure::Greeting);
    }
    write_line(stream, "CAPA").await?;
    let mut supported = false;
    let mut terminated = false;
    for _ in 0..MAX_RESPONSE_LINES {
        let line = read_line(stream).await?;
        if line == "." {
            terminated = true;
            break;
        }
        supported |= line.trim().eq_ignore_ascii_case("STLS");
    }
    if !terminated {
        return Err(NegotiationFailure::Malformed);
    }
    if !supported {
        return Err(NegotiationFailure::Capability);
    }
    write_line(stream, "STLS").await?;
    if read_line(stream).await?.starts_with("+OK") {
        Ok(())
    } else {
        Err(NegotiationFailure::Command)
    }
}

async fn negotiate_ftp(stream: &mut TcpStream) -> NegotiationResult<()> {
    read_numeric_response(stream, 220, NegotiationFailure::Greeting).await?;
    write_line(stream, "AUTH TLS").await?;
    read_numeric_response(stream, 234, NegotiationFailure::Command).await?;
    Ok(())
}

async fn negotiate_postgres(stream: &mut TcpStream) -> NegotiationResult<()> {
    stream.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await?;
    match stream.read_u8().await? {
        b'S' => Ok(()),
        b'N' => Err(NegotiationFailure::Capability),
        _ => Err(NegotiationFailure::Response),
    }
}

async fn read_ber_message(stream: &mut TcpStream) -> NegotiationResult<Vec<u8>> {
    let tag = stream.read_u8().await?;
    let first_length = stream.read_u8().await?;
    let mut message = vec![tag, first_length];
    let length = if first_length & 0x80 == 0 {
        usize::from(first_length)
    } else {
        let count = usize::from(first_length & 0x7f);
        if count == 0 || count > 4 {
            return Err(NegotiationFailure::Malformed);
        }
        let mut length = 0usize;
        for _ in 0..count {
            let byte = stream.read_u8().await?;
            message.push(byte);
            length = (length << 8) | usize::from(byte);
        }
        length
    };
    if length > MAX_BER_BYTES {
        return Err(NegotiationFailure::Malformed);
    }
    let content_start = message.len();
    message.resize(content_start + length, 0);
    stream.read_exact(&mut message[content_start..]).await?;
    Ok(message)
}

fn ber_value(input: &[u8]) -> NegotiationResult<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(NegotiationFailure::Malformed);
    }
    let tag = input[0];
    let first_length = input[1];
    let (length, header_length) = if first_length & 0x80 == 0 {
        (usize::from(first_length), 2)
    } else {
        let count = usize::from(first_length & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(NegotiationFailure::Malformed);
        }
        let mut length = 0usize;
        for byte in &input[2..2 + count] {
            length = (length << 8) | usize::from(*byte);
        }
        (length, 2 + count)
    };
    let content_end = header_length
        .checked_add(length)
        .ok_or(NegotiationFailure::Malformed)?;
    if content_end > input.len() || length > MAX_BER_BYTES {
        return Err(NegotiationFailure::Malformed);
    }
    Ok((
        tag,
        &input[header_length..content_end],
        &input[content_end..],
    ))
}

fn parse_ldap_response(message: &[u8]) -> NegotiationResult<()> {
    let (tag, content, rest) = ber_value(message)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(NegotiationFailure::Malformed);
    }
    let (tag, message_id, rest) = ber_value(content)?;
    if tag != 0x02 || message_id != [1] {
        return Err(NegotiationFailure::Malformed);
    }
    let (tag, response, rest) = ber_value(rest)?;
    if tag != 0x78 || !rest.is_empty() {
        return Err(NegotiationFailure::Malformed);
    }
    let (tag, result, mut remaining) = ber_value(response)?;
    if tag != 0x0a || result.len() != 1 {
        return Err(NegotiationFailure::Malformed);
    }
    if result[0] != 0 {
        return Err(NegotiationFailure::Command);
    }
    while !remaining.is_empty() {
        let (tag, value, rest) = ber_value(remaining)?;
        match tag {
            0x04 => {}
            0x8b if value == LDAP_STARTTLS_OID => {}
            0x8a => {}
            _ => return Err(NegotiationFailure::Malformed),
        }
        remaining = rest;
    }
    Ok(())
}

async fn negotiate_ldap(stream: &mut TcpStream) -> NegotiationResult<()> {
    stream.write_all(&LDAP_STARTTLS_REQUEST).await?;
    let message = read_ber_message(stream).await?;
    parse_ldap_response(&message)
}

async fn negotiate(stream: &mut TcpStream, protocol: StartTlsProtocol) -> NegotiationResult<()> {
    match protocol {
        StartTlsProtocol::Smtp => negotiate_smtp(stream).await,
        StartTlsProtocol::Imap => negotiate_imap(stream).await,
        StartTlsProtocol::Pop3 => negotiate_pop3(stream).await,
        StartTlsProtocol::Ftp => negotiate_ftp(stream).await,
        StartTlsProtocol::Postgres => negotiate_postgres(stream).await,
        StartTlsProtocol::Ldap => negotiate_ldap(stream).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use illuin_core::{MonitorConfig, MonitorType, StartTlsProtocol};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer},
        ServerConfig,
    };
    use std::time::Duration;
    use time::OffsetDateTime;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };
    use tokio_rustls::TlsAcceptor;
    use uuid::Uuid;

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

    fn monitor(protocol: StartTlsProtocol, port: u16, timeout_seconds: u64) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: format!("{protocol} STARTTLS"),
            monitor_type: MonitorType::StartTls,
            config: MonitorConfig::StartTls {
                host: "127.0.0.1".to_string(),
                port,
                protocol,
                server_name: Some("localhost".to_string()),
            },
            interval_seconds: 60,
            timeout_seconds,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FixtureMode {
        Success,
        Refuse,
        TlsFailure,
        Timeout,
    }

    async fn read_line(stream: &mut TcpStream) -> anyhow::Result<String> {
        let mut bytes = Vec::new();
        loop {
            let byte = stream.read_u8().await?;
            if byte == b'\n' {
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
                return String::from_utf8(bytes)
                    .map_err(|_| anyhow::anyhow!("response is not UTF-8"));
            }
            bytes.push(byte);
            if bytes.len() > 8192 {
                bail!("response line is too long");
            }
        }
    }

    async fn write_line(stream: &mut TcpStream, line: &str) -> anyhow::Result<()> {
        stream.write_all(line.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
        Ok(())
    }

    async fn read_test_ber(stream: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
        let tag = stream.read_u8().await?;
        let first_length = stream.read_u8().await?;
        let mut message = vec![tag, first_length];
        let length = if first_length & 0x80 == 0 {
            usize::from(first_length)
        } else {
            let count = usize::from(first_length & 0x7f);
            if count == 0 || count > 4 {
                bail!("invalid BER length");
            }
            let mut length = 0usize;
            for _ in 0..count {
                let byte = stream.read_u8().await?;
                message.push(byte);
                length = (length << 8) | usize::from(byte);
            }
            length
        };
        if length > 65536 {
            bail!("BER message is too long");
        }
        let content_start = message.len();
        message.resize(content_start + length, 0);
        stream.read_exact(&mut message[content_start..]).await?;
        Ok(message)
    }

    fn ldap_response(result_code: u8) -> Vec<u8> {
        vec![
            0x30,
            0x0c,
            0x02,
            0x01,
            0x01,
            0x78,
            0x07,
            0x0a,
            0x01,
            result_code,
            0x04,
            0x00,
            0x04,
            0x00,
        ]
    }

    async fn negotiate_server(
        stream: &mut TcpStream,
        protocol: StartTlsProtocol,
        mode: FixtureMode,
    ) -> anyhow::Result<bool> {
        match protocol {
            StartTlsProtocol::Smtp => {
                write_line(stream, "220 localhost ESMTP").await?;
                let greeting = read_line(stream).await?;
                if !greeting.starts_with("EHLO ") {
                    bail!("expected EHLO");
                }
                if mode == FixtureMode::Refuse {
                    write_line(stream, "250 localhost").await?;
                    return Ok(false);
                }
                write_line(stream, "250-localhost").await?;
                write_line(stream, "250-STARTTLS").await?;
                write_line(stream, "250 OK").await?;
                if read_line(stream).await? != "STARTTLS" {
                    bail!("expected STARTTLS");
                }
                write_line(stream, "220 Ready for TLS").await?;
            }
            StartTlsProtocol::Imap => {
                write_line(stream, "* OK ready").await?;
                if read_line(stream).await? != "a001 CAPABILITY" {
                    bail!("expected CAPABILITY");
                }
                if mode == FixtureMode::Refuse {
                    write_line(stream, "* CAPABILITY IMAP4rev1").await?;
                    write_line(stream, "a001 OK done").await?;
                    return Ok(false);
                }
                write_line(stream, "* CAPABILITY IMAP4rev1 STARTTLS").await?;
                write_line(stream, "a001 OK done").await?;
                if read_line(stream).await? != "a002 STARTTLS" {
                    bail!("expected STARTTLS");
                }
                write_line(stream, "a002 OK begin").await?;
            }
            StartTlsProtocol::Pop3 => {
                write_line(stream, "+OK ready").await?;
                if read_line(stream).await? != "CAPA" {
                    bail!("expected CAPA");
                }
                write_line(stream, "+OK capabilities").await?;
                if mode != FixtureMode::Refuse {
                    write_line(stream, "STLS").await?;
                }
                write_line(stream, ".").await?;
                if mode == FixtureMode::Refuse {
                    return Ok(false);
                }
                if read_line(stream).await? != "STLS" {
                    bail!("expected STLS");
                }
                write_line(stream, "+OK begin").await?;
            }
            StartTlsProtocol::Ftp => {
                write_line(stream, "220 ready").await?;
                if read_line(stream).await? != "AUTH TLS" {
                    bail!("expected AUTH TLS");
                }
                if mode == FixtureMode::Refuse {
                    write_line(stream, "502 not implemented").await?;
                    return Ok(false);
                }
                write_line(stream, "234 begin").await?;
            }
            StartTlsProtocol::Postgres => {
                let mut request = [0u8; 8];
                stream.read_exact(&mut request).await?;
                if request != [0, 0, 0, 8, 4, 210, 22, 47] {
                    bail!("invalid SSLRequest");
                }
                let response = if mode == FixtureMode::Refuse {
                    b'N'
                } else {
                    b'S'
                };
                stream.write_all(&[response]).await?;
                if mode == FixtureMode::Refuse {
                    return Ok(false);
                }
            }
            StartTlsProtocol::Ldap => {
                let request = read_test_ber(stream).await?;
                if request
                    != [
                        0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, 0x31, 0x2e, 0x33,
                        0x2e, 0x36, 0x2e, 0x31, 0x2e, 0x34, 0x2e, 0x31, 0x2e, 0x31, 0x34, 0x36,
                        0x36, 0x2e, 0x32, 0x30, 0x30, 0x33, 0x37,
                    ]
                {
                    bail!("invalid StartTLS request");
                }
                let result = if mode == FixtureMode::Refuse { 1 } else { 0 };
                stream.write_all(&ldap_response(result)).await?;
                if mode == FixtureMode::Refuse {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    #[allow(deprecated)]
    async fn spawn_fixture(
        protocol: StartTlsProtocol,
        mode: FixtureMode,
        certificate: TestCertificate,
    ) -> (u16, JoinHandle<anyhow::Result<()>>) {
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.certificate], certificate.key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            if mode == FixtureMode::Timeout {
                tokio::time::sleep(Duration::from_secs(2)).await;
                return Ok(());
            }
            if !negotiate_server(&mut stream, protocol, mode).await? {
                return Ok(());
            }
            if mode == FixtureMode::TlsFailure {
                return Ok(());
            }
            acceptor.accept(stream).await?;
            Ok(())
        });
        (port, handle)
    }

    async fn assert_server(server: JoinHandle<anyhow::Result<()>>) {
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("fixture timed out")
            .expect("fixture panicked")
            .expect("fixture failed");
    }

    #[tokio::test]
    async fn all_six_protocols_complete_starttls() {
        for protocol in StartTlsProtocol::ALL {
            let certificate = certificate("localhost");
            let checker = StartTlsChecker::with_root(certificate.ca.clone());
            let (port, server) = spawn_fixture(protocol, FixtureMode::Success, certificate).await;
            let result = checker.check(&monitor(protocol, port, 2)).await.unwrap();
            assert!(result.success, "{protocol}: {:?}", result.error);
            assert_eq!(result.cause, None);
            assert_eq!(
                result
                    .details
                    .extra
                    .get("starttls_protocol")
                    .map(String::as_str),
                Some(protocol.as_str())
            );
            assert!(result.details.tls_ms.is_some());
            assert_server(server).await;
        }
    }

    #[tokio::test]
    async fn negotiation_refusals_are_distinct_for_every_protocol() {
        for protocol in StartTlsProtocol::ALL {
            let certificate = certificate("localhost");
            let checker = StartTlsChecker::with_root(certificate.ca.clone());
            let (port, server) = spawn_fixture(protocol, FixtureMode::Refuse, certificate).await;
            let result = checker.check(&monitor(protocol, port, 2)).await.unwrap();
            assert!(!result.success, "{protocol}");
            assert_eq!(result.cause, Some(IncidentCause::Unknown), "{protocol}");
            assert!(
                result
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("negotiation")),
                "{protocol}: {:?}",
                result.error
            );
            assert_server(server).await;
        }
    }

    #[tokio::test]
    async fn tls_failures_after_negotiation_use_ssl_cause() {
        for protocol in StartTlsProtocol::ALL {
            let certificate = certificate("localhost");
            let checker = StartTlsChecker::with_root(certificate.ca.clone());
            let (port, server) =
                spawn_fixture(protocol, FixtureMode::TlsFailure, certificate).await;
            let result = checker.check(&monitor(protocol, port, 2)).await.unwrap();
            assert!(!result.success, "{protocol}");
            assert_eq!(result.cause, Some(IncidentCause::Ssl), "{protocol}");
            assert!(result.error.unwrap().contains("TLS handshake"));
            assert_server(server).await;
        }
    }

    #[tokio::test]
    async fn invalid_certificates_are_rejected_for_every_protocol() {
        for protocol in StartTlsProtocol::ALL {
            let certificate = certificate("other.example");
            let checker = StartTlsChecker::with_root(certificate.ca.clone());
            let (port, server) = spawn_fixture(protocol, FixtureMode::Success, certificate).await;
            let result = checker.check(&monitor(protocol, port, 2)).await.unwrap();
            assert!(!result.success, "{protocol}");
            assert_eq!(result.cause, Some(IncidentCause::Ssl), "{protocol}");
            server.abort();
        }
    }

    #[tokio::test]
    async fn timeouts_are_reported_for_every_protocol() {
        for protocol in StartTlsProtocol::ALL {
            let certificate = certificate("localhost");
            let checker = StartTlsChecker::with_root(certificate.ca.clone());
            let (port, server) = spawn_fixture(protocol, FixtureMode::Timeout, certificate).await;
            let result = checker.check(&monitor(protocol, port, 1)).await.unwrap();
            assert!(!result.success, "{protocol}");
            assert_eq!(result.cause, Some(IncidentCause::Timeout), "{protocol}");
            assert!(result.error.unwrap().contains("timed out"));
            server.abort();
        }
    }

    #[tokio::test]
    async fn connection_refusal_is_distinct() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let result = StartTlsChecker::new()
            .check(&monitor(StartTlsProtocol::Smtp, port, 1))
            .await
            .unwrap();
        assert!(!result.success);
        assert_eq!(result.cause, Some(IncidentCause::ConnectionRefused));
        assert!(result.error.unwrap().contains("connection"));
    }

    #[tokio::test]
    async fn sensitive_host_input_is_rejected_without_echo() {
        let mut monitor = monitor(StartTlsProtocol::Smtp, 587, 1);
        monitor.config = MonitorConfig::StartTls {
            host: "user:super-secret@example.com".to_string(),
            port: 587,
            protocol: StartTlsProtocol::Smtp,
            server_name: None,
        };
        let result = StartTlsChecker::new().check(&monitor).await.unwrap();
        assert!(!result.success);
        let error = result.error.unwrap();
        assert!(error.contains("host"));
        assert!(!error.contains("super-secret"));
        assert!(!error.contains("user:"));
    }
}
