//! HTTP/HTTPS checker.

use crate::Checker;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use bytes::Bytes;
use http::{
    header::{
        HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, COOKIE, LOCATION, PROXY_AUTHORIZATION,
        REFERER, WWW_AUTHENTICATE,
    },
    HeaderMap, Method, Request, Response, StatusCode, Uri,
};
use http_body_util::{BodyExt, Empty};
use hyper::{
    body::Incoming,
    rt::{Read, ReadBufCursor, Write},
};
use hyper_util::{
    client::legacy::{
        connect::{Connected, Connection},
        Client,
    },
    rt::{TokioExecutor, TokioIo},
};
use illuin_core::{CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig, MonitorState};
use percent_encoding::percent_decode_str;
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use std::{
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::net::TcpStream;
use tokio_rustls::{client::TlsStream, TlsConnector};
use tower::Service;
use url::Url;

const MAX_REDIRECTS: usize = 10;

type RequestBody = Empty<Bytes>;
type HttpClient = Client<TimingConnector, RequestBody>;
type HttpResponse = Response<Incoming>;

/// HTTP/HTTPS checker implementation.
pub struct HttpChecker {
    roots: Arc<RootCertStore>,
}

impl HttpChecker {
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

    fn build_client(&self, timings: Arc<Mutex<TimingState>>) -> HttpClient {
        #[allow(deprecated)]
        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(self.roots.as_ref().clone())
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TimingConnector {
            timings,
            tls_config: Arc::new(tls_config),
        };
        Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(connector)
    }

    async fn send(
        client: &mut HttpClient,
        timings: &Arc<Mutex<TimingState>>,
        url: &str,
        follow_redirects: bool,
        basic_auth_user: Option<&String>,
        basic_auth_password: Option<&String>,
        headers: &[(String, String)],
    ) -> Result<HttpResponse, SendError> {
        let mut current_url =
            Url::parse(url).map_err(|error| SendError::InvalidRequest(error.to_string()))?;
        if !matches!(current_url.scheme(), "http" | "https") {
            return Err(SendError::InvalidRequest(
                "URL scheme is not allowed".to_string(),
            ));
        }
        let url_auth = extract_authority(&mut current_url);
        let mut base_headers = HeaderMap::new();
        if let Some((username, password)) = url_auth {
            base_headers.append(AUTHORIZATION, basic_auth(&username, password.as_deref()));
        }
        if let (Some(username), Some(password)) = (basic_auth_user, basic_auth_password) {
            base_headers.append(AUTHORIZATION, basic_auth(username, Some(password)));
        }
        for (key, value) in headers {
            let key = HeaderName::try_from(key)
                .map_err(|error| SendError::InvalidRequest(error.to_string()))?;
            let value = HeaderValue::try_from(value)
                .map_err(|error| SendError::InvalidRequest(error.to_string()))?;
            base_headers.append(key, value);
        }
        if !base_headers.contains_key(ACCEPT) {
            base_headers.insert(ACCEPT, HeaderValue::from_static("*/*"));
        }

        let mut previous_url: Option<Url> = None;
        let mut redirects = 0;
        loop {
            let mut request_headers = base_headers.clone();
            if let Some(previous) = &previous_url {
                remove_sensitive_headers(&mut request_headers, &current_url, previous);
                if let Some(referer) = make_referer(&current_url, previous) {
                    request_headers.insert(REFERER, referer);
                }
            }
            let mut request = Request::builder()
                .method(Method::GET)
                .uri(request_uri(&current_url)?)
                .body(Empty::new())
                .map_err(|error| SendError::InvalidRequest(error.to_string()))?;
            *request.headers_mut() = request_headers;

            lock_timings(timings).begin_request();
            let response = client.call(request).await.map_err(SendError::Connect)?;

            if !follow_redirects || !is_redirect(response.status()) {
                return Ok(response);
            }
            let Some(next_url) = response
                .headers()
                .get(LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|location| current_url.join(location).ok())
            else {
                return Ok(response);
            };
            if !matches!(next_url.scheme(), "http" | "https") {
                return Err(SendError::InvalidRequest(
                    "URL scheme is not allowed".to_string(),
                ));
            }
            if redirects >= MAX_REDIRECTS {
                return Err(SendError::TooManyRedirects);
            }
            redirects += 1;
            drop(response);
            previous_url = Some(current_url);
            current_url = next_url;
        }
    }
}

impl Default for HttpChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Checker for HttpChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let (
            url,
            expected_status,
            keyword,
            keyword_inverted,
            json_path,
            json_expected,
            follow_redirects,
            basic_auth_user,
            basic_auth_password,
            headers,
            version_header,
            version_json_path,
            expected_version,
        ) = match &monitor.config {
            MonitorConfig::Http {
                url,
                expected_status,
                keyword,
                keyword_inverted,
                json_path,
                json_expected,
                follow_redirects,
                basic_auth_user,
                basic_auth_password,
                headers,
                version_header,
                version_json_path,
                expected_version,
            } => (
                url,
                expected_status,
                keyword,
                keyword_inverted,
                json_path,
                json_expected,
                follow_redirects,
                basic_auth_user,
                basic_auth_password,
                headers,
                version_header,
                version_json_path,
                expected_version,
            ),
            _ => anyhow::bail!("Invalid config type for HTTP checker"),
        };

        if !matches!(
            (version_header, version_json_path, expected_version),
            (None, None, None) | (Some(_), None, Some(_)) | (None, Some(_), Some(_))
        ) {
            return Ok(CheckResult::failure(
                monitor.id,
                0,
                "invalid HTTP version configuration".to_string(),
                IncidentCause::Unknown,
                CheckDetails::default(),
            ));
        }

        let timings = Arc::new(Mutex::new(TimingState::default()));
        let mut client = self.build_client(timings.clone());
        let start = Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(monitor.timeout_seconds);
        let response = match tokio::time::timeout_at(
            deadline,
            Self::send(
                &mut client,
                &timings,
                url,
                *follow_redirects,
                basic_auth_user.as_ref(),
                basic_auth_password.as_ref(),
                headers,
            ),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                let cause = match error {
                    SendError::Connect(_) => IncidentCause::ConnectionRefused,
                    _ => IncidentCause::Unknown,
                };
                return Ok(CheckResult::failure(
                    monitor.id,
                    start.elapsed().as_millis() as u64,
                    error.to_string(),
                    cause,
                    timing_details(&timings),
                ));
            }
            Err(_) => {
                return Ok(CheckResult::failure(
                    monitor.id,
                    start.elapsed().as_millis() as u64,
                    "HTTP check timed out".to_string(),
                    IncidentCause::Timeout,
                    timing_details(&timings),
                ));
            }
        };

        let latency = start.elapsed().as_millis() as u64;
        let details = timing_details(&timings);
        let status = response.status().as_u16();

        if let Some(expected) = expected_status {
            if status != *expected {
                return Ok(CheckResult::failure(
                    monitor.id,
                    latency,
                    format!("Expected status {}, got {}", expected, status),
                    IncidentCause::HttpCode,
                    details,
                ));
            }
        } else if !response.status().is_success() {
            return Ok(CheckResult::failure(
                monitor.id,
                latency,
                format!("Unexpected status {}", status),
                IncidentCause::HttpCode,
                details,
            ));
        }

        let version_header_value = match version_header {
            Some(name) => match HeaderName::try_from(name) {
                Ok(name) => Some(response.headers().get(name).cloned()),
                Err(_) => {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        "invalid HTTP version configuration".to_string(),
                        IncidentCause::Unknown,
                        details,
                    ));
                }
            },
            None => None,
        };

        let body = match tokio::time::timeout_at(deadline, response.into_body().collect()).await {
            Ok(Ok(body)) => String::from_utf8_lossy(&body.to_bytes()).into_owned(),
            _ => String::new(),
        };

        if let Some(kw) = keyword {
            let contains = body.contains(kw.as_str());
            if *keyword_inverted {
                if contains {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        format!("Keyword '{}' found but inversion is set", kw),
                        IncidentCause::KeywordMismatch,
                        details,
                    ));
                }
            } else if !contains {
                return Ok(CheckResult::failure(
                    monitor.id,
                    latency,
                    format!("Keyword '{}' not found", kw),
                    IncidentCause::KeywordMismatch,
                    details,
                ));
            }
        }

        if let (Some(path), Some(expected)) = (json_path, json_expected) {
            let json: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        format!("Invalid JSON: {}", e),
                        IncidentCause::JsonAssertion,
                        details,
                    ));
                }
            };

            match get_json_path(&json, path) {
                Some(v) => {
                    let actual = match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    if actual != *expected {
                        return Ok(CheckResult::failure(
                            monitor.id,
                            latency,
                            format!(
                                "JSON path '{}': expected '{}', got '{}'",
                                path, expected, actual
                            ),
                            IncidentCause::JsonAssertion,
                            details,
                        ));
                    }
                }
                None => {
                    return Ok(CheckResult::failure(
                        monitor.id,
                        latency,
                        format!("JSON path '{}' not found", path),
                        IncidentCause::JsonAssertion,
                        details,
                    ));
                }
            }
        }

        if let Some(expected) = expected_version {
            let expected = expected.trim();
            match extract_service_version(
                version_header.is_some(),
                version_header_value,
                version_json_path.as_deref(),
                &body,
            ) {
                VersionExtraction::Observed(observed) if observed == expected => {
                    return Ok(service_version_result(
                        monitor,
                        latency,
                        details,
                        expected,
                        "match",
                        Some(&observed),
                        None,
                    ));
                }
                VersionExtraction::Observed(observed) => {
                    return Ok(service_version_result(
                        monitor,
                        latency,
                        details,
                        expected,
                        "mismatch",
                        Some(&observed),
                        Some("Service version mismatch"),
                    ));
                }
                VersionExtraction::Missing => {
                    return Ok(service_version_result(
                        monitor,
                        latency,
                        details,
                        expected,
                        "missing",
                        None,
                        Some("Service version data is missing"),
                    ));
                }
                VersionExtraction::Empty => {
                    return Ok(service_version_result(
                        monitor,
                        latency,
                        details,
                        expected,
                        "empty",
                        Some(""),
                        Some("Service version is empty"),
                    ));
                }
                VersionExtraction::Malformed => {
                    return Ok(service_version_result(
                        monitor,
                        latency,
                        details,
                        expected,
                        "malformed",
                        None,
                        Some("Service version JSON is malformed"),
                    ));
                }
                VersionExtraction::Invalid => {
                    return Ok(service_version_result(
                        monitor,
                        latency,
                        details,
                        expected,
                        "invalid",
                        None,
                        Some("Service version data is invalid"),
                    ));
                }
            }
        }

        Ok(CheckResult::success(monitor.id, latency, details))
    }
}

enum VersionExtraction {
    Observed(String),
    Missing,
    Empty,
    Malformed,
    Invalid,
}

fn extract_service_version(
    header_configured: bool,
    header_value: Option<Option<HeaderValue>>,
    json_path: Option<&str>,
    body: &str,
) -> VersionExtraction {
    if header_configured {
        return match header_value.flatten() {
            None => VersionExtraction::Missing,
            Some(value) => match value.to_str() {
                Ok(value) if value.trim().is_empty() => VersionExtraction::Empty,
                Ok(value) => VersionExtraction::Observed(value.trim().to_string()),
                Err(_) => VersionExtraction::Invalid,
            },
        };
    }

    let Some(path) = json_path else {
        return VersionExtraction::Invalid;
    };
    let json: serde_json::Value = match serde_json::from_str(body) {
        Ok(json) => json,
        Err(_) => return VersionExtraction::Malformed,
    };
    match get_json_path(&json, path) {
        None => VersionExtraction::Missing,
        Some(serde_json::Value::String(value)) if value.trim().is_empty() => {
            VersionExtraction::Empty
        }
        Some(serde_json::Value::String(value)) => {
            VersionExtraction::Observed(value.trim().to_string())
        }
        Some(_) => VersionExtraction::Invalid,
    }
}

fn service_version_result(
    monitor: &Monitor,
    latency_ms: u64,
    mut details: CheckDetails,
    expected: &str,
    status: &str,
    observed: Option<&str>,
    error: Option<&str>,
) -> CheckResult {
    details
        .extra
        .insert("service_version_expected".to_string(), expected.to_string());
    details
        .extra
        .insert("service_version_status".to_string(), status.to_string());
    if let Some(observed) = observed {
        details
            .extra
            .insert("service_version_observed".to_string(), observed.to_string());
    }
    if let Some(error) = error {
        return CheckResult {
            monitor_id: monitor.id,
            timestamp: jiff::Timestamp::now(),
            success: true,
            latency_ms,
            error: Some(error.to_string()),
            cause: Some(IncidentCause::VersionMismatch),
            details: CheckDetails {
                state: Some(MonitorState::Degraded),
                ..details
            },
        };
    }
    CheckResult::success(monitor.id, latency_ms, details)
}

#[derive(Default)]
struct TimingState {
    dns_ms: Option<u64>,
    connect_ms: Option<u64>,
    tls_ms: Option<u64>,
    ttfb_ms: Option<u64>,
    connected_at: Option<Instant>,
    request_started: Option<Instant>,
    awaiting_first_byte: bool,
}

impl TimingState {
    fn begin_connection(&mut self) {
        self.dns_ms = None;
        self.connect_ms = None;
        self.tls_ms = None;
        self.ttfb_ms = None;
        self.connected_at = None;
        self.awaiting_first_byte = false;
    }

    fn begin_request(&mut self) {
        self.ttfb_ms = None;
        self.request_started = Some(Instant::now());
        self.awaiting_first_byte = true;
    }

    fn record_connected(&mut self, connected_at: Instant) {
        self.connected_at = Some(connected_at);
        self.awaiting_first_byte = true;
    }

    fn record_first_byte(&mut self) {
        if !self.awaiting_first_byte || self.ttfb_ms.is_some() {
            return;
        }
        let request_started = self.request_started.unwrap_or_else(Instant::now);
        let started = self
            .connected_at
            .filter(|connected| *connected >= request_started)
            .unwrap_or(request_started);
        self.ttfb_ms = Some(started.elapsed().as_millis() as u64);
        self.awaiting_first_byte = false;
    }

    fn details(&self) -> CheckDetails {
        CheckDetails {
            dns_ms: self.dns_ms,
            connect_ms: self.connect_ms,
            tls_ms: self.tls_ms,
            ttfb_ms: self.ttfb_ms,
            ..CheckDetails::default()
        }
    }
}

fn lock_timings(timings: &Arc<Mutex<TimingState>>) -> MutexGuard<'_, TimingState> {
    timings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn timing_details(timings: &Arc<Mutex<TimingState>>) -> CheckDetails {
    lock_timings(timings).details()
}

#[derive(Clone)]
struct TimingConnector {
    timings: Arc<Mutex<TimingState>>,
    tls_config: Arc<ClientConfig>,
}

impl TimingConnector {
    async fn connect(&self, uri: Uri) -> io::Result<ConnectionStream> {
        lock_timings(&self.timings).begin_connection();
        let https = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported URL scheme",
                ));
            }
        };
        let host = uri
            .host()
            .map(|host| {
                host.strip_prefix('[')
                    .and_then(|host| host.strip_suffix(']'))
                    .unwrap_or(host)
            })
            .filter(|host| !host.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing URL host"))?;
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let addresses = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            let started = Instant::now();
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
            lock_timings(&self.timings).dns_ms = Some(started.elapsed().as_millis() as u64);
            addresses
        };

        let connect_started = Instant::now();
        let tcp = TcpStream::connect(addresses.as_slice()).await?;
        let connected_at = Instant::now();
        {
            let mut timings = lock_timings(&self.timings);
            timings.connect_ms = Some(connect_started.elapsed().as_millis() as u64);
            timings.record_connected(connected_at);
        }
        let _ = tcp.set_nodelay(true);

        if !https {
            return Ok(ConnectionStream::new(
                StreamKind::Http(TokioIo::new(tcp)),
                self.timings.clone(),
            ));
        }

        let server_name = ServerName::try_from(host.to_string())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let tls_started = Instant::now();
        let stream = TlsConnector::from(self.tls_config.clone())
            .connect(server_name, tcp)
            .await?;
        let connected_at = Instant::now();
        {
            let mut timings = lock_timings(&self.timings);
            timings.tls_ms = Some(tls_started.elapsed().as_millis() as u64);
            timings.record_connected(connected_at);
        }
        Ok(ConnectionStream::new(
            StreamKind::Https(Box::new(TokioIo::new(stream))),
            self.timings.clone(),
        ))
    }
}

impl Service<Uri> for TimingConnector {
    type Response = ConnectionStream;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move { connector.connect(uri).await })
    }
}

struct ConnectionStream {
    kind: StreamKind,
    timings: Arc<Mutex<TimingState>>,
}

enum StreamKind {
    Http(TokioIo<TcpStream>),
    Https(Box<TokioIo<TlsStream<TcpStream>>>),
}

impl ConnectionStream {
    fn new(kind: StreamKind, timings: Arc<Mutex<TimingState>>) -> Self {
        Self { kind, timings }
    }
}

impl Connection for ConnectionStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl Read for ConnectionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = match &mut this.kind {
            StreamKind::Http(stream) => Pin::new(stream).poll_read(cx, buf),
            StreamKind::Https(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        };
        if let Poll::Ready(Ok(())) = &result {
            lock_timings(&this.timings).record_first_byte();
        }
        result
    }
}

impl Write for ConnectionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().kind {
            StreamKind::Http(stream) => Pin::new(stream).poll_write(cx, buf),
            StreamKind::Https(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().kind {
            StreamKind::Http(stream) => Pin::new(stream).poll_flush(cx),
            StreamKind::Https(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().kind {
            StreamKind::Http(stream) => Pin::new(stream).poll_shutdown(cx),
            StreamKind::Https(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.kind {
            StreamKind::Http(stream) => stream.is_write_vectored(),
            StreamKind::Https(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().kind {
            StreamKind::Http(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            StreamKind::Https(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }
}

#[derive(Debug)]
enum SendError {
    Connect(hyper_util::client::legacy::Error),
    InvalidRequest(String),
    TooManyRedirects,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(error) => error.fmt(f),
            Self::InvalidRequest(error) => f.write_str(error),
            Self::TooManyRedirects => f.write_str("too many redirects"),
        }
    }
}

impl std::error::Error for SendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(error) => Some(error),
            _ => None,
        }
    }
}

fn extract_authority(url: &mut Url) -> Option<(String, Option<String>)> {
    if !url.has_authority() {
        return None;
    }
    let username = percent_decode_str(url.username())
        .decode_utf8()
        .ok()?
        .into_owned();
    let password = url.password().and_then(|password| {
        percent_decode_str(password)
            .decode_utf8()
            .ok()
            .map(|password| password.into_owned())
    });
    if username.is_empty() && password.is_none() {
        return None;
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    Some((username, password))
}

fn basic_auth(username: &str, password: Option<&str>) -> HeaderValue {
    let credentials = format!("{}:{}", username, password.unwrap_or_default());
    let mut value =
        HeaderValue::from_str(&format!("Basic {}", BASE64_STANDARD.encode(credentials)))
            .expect("base64 is a valid header value");
    value.set_sensitive(true);
    value
}

fn request_uri(url: &Url) -> Result<Uri, SendError> {
    let mut sanitized = url.clone();
    sanitized.set_fragment(None);
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    sanitized
        .as_str()
        .parse()
        .map_err(|_| SendError::InvalidRequest("Invalid URL".to_string()))
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn remove_sensitive_headers(headers: &mut HeaderMap, next: &Url, previous: &Url) {
    let cross_host = next.host_str() != previous.host_str()
        || next.port_or_known_default() != previous.port_or_known_default();
    if cross_host {
        headers.remove(AUTHORIZATION);
        headers.remove(COOKIE);
        headers.remove("cookie2");
        headers.remove(PROXY_AUTHORIZATION);
        headers.remove(WWW_AUTHENTICATE);
    }
}

fn make_referer(next: &Url, previous: &Url) -> Option<HeaderValue> {
    if next.scheme() == "http" && previous.scheme() == "https" {
        return None;
    }
    let mut referer = previous.clone();
    let _ = referer.set_username("");
    let _ = referer.set_password(None);
    referer.set_fragment(None);
    HeaderValue::from_str(referer.as_str()).ok()
}

/// Extract a value from a JSON object using a simple dot-notation path.
fn get_json_path<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let parts: Vec<&str> = path.split('.').collect();
    let mut current = value;
    for part in parts {
        current = current.get(part)?;
    }
    Some(current)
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
    use std::time::Duration;
    use time::OffsetDateTime;
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::TcpListener,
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

    fn monitor(url: String) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Local HTTP".to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url,
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: None,
                basic_auth_password: None,
                headers: Vec::new(),
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 2,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    fn response(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn version_monitor(
        url: String,
        version_header: Option<&str>,
        version_json_path: Option<&str>,
        expected_version: Option<&str>,
    ) -> Monitor {
        let mut monitor = monitor(url);
        let MonitorConfig::Http {
            version_header: header,
            version_json_path: path,
            expected_version: expected,
            ..
        } = &mut monitor.config
        else {
            unreachable!();
        };
        *header = version_header.map(str::to_string);
        *path = version_json_path.map(str::to_string);
        *expected = expected_version.map(str::to_string);
        monitor
    }

    fn version_response(status: &str, body: &str, version: Option<&str>) -> Vec<u8> {
        let header = version
            .map(|value| format!("X-Service-Version: {value}\r\n"))
            .unwrap_or_default();
        format!(
            "HTTP/1.1 {status}\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn version_detail<'a>(result: &'a CheckResult, key: &str) -> Option<&'a str> {
        result.details.extra.get(key).map(String::as_str)
    }

    async fn read_request<S>(stream: &mut S) -> Vec<u8>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let read = stream.read(&mut buffer).await.unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        request
    }

    async fn spawn_http_server(
        response: Vec<u8>,
        response_delay: Duration,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Receiver<Vec<u8>>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (request_tx, request_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            let _ = request_tx.send(request);
            tokio::time::sleep(response_delay).await;
            stream.write_all(&response).await.unwrap();
        });
        (address, request_rx, handle)
    }

    #[allow(deprecated)]
    async fn spawn_https_server(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        handshake_delay: Duration,
        response_delay: Duration,
    ) -> (SocketAddr, JoinHandle<()>) {
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(handshake_delay).await;
            let mut stream = acceptor.accept(stream).await.unwrap();
            read_request(&mut stream).await;
            tokio::time::sleep(response_delay).await;
            stream.write_all(&response("200 OK", "ok")).await.unwrap();
        });
        (address, handle)
    }

    fn header_value(request: &[u8], name: &str) -> Option<String> {
        String::from_utf8_lossy(request).lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
    }

    #[tokio::test]
    async fn http_timings_are_measured_and_tls_is_null() {
        let (address, _request, server) =
            spawn_http_server(response("200 OK", "ok"), Duration::from_millis(120)).await;
        let result = HttpChecker::new()
            .check(&monitor(format!(
                "http://localhost:{}/health",
                address.port()
            )))
            .await
            .unwrap();

        assert!(result.success, "{:?}", result.error);
        assert!(result.details.dns_ms.is_some());
        assert!(result.details.connect_ms.is_some());
        assert_eq!(result.details.tls_ms, None);
        assert!(result.details.ttfb_ms.unwrap() >= 90);
        assert!(result.latency_ms >= result.details.ttfb_ms.unwrap());
        let details = serde_json::to_value(&result.details).unwrap();
        assert!(details["tls_ms"].is_null());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ip_http_url_leaves_dns_null() {
        let (address, _request, server) =
            spawn_http_server(response("200 OK", "ok"), Duration::ZERO).await;
        let result = HttpChecker::new()
            .check(&monitor(format!("http://{address}/health")))
            .await
            .unwrap();

        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.details.dns_ms, None);
        assert!(result.details.connect_ms.is_some());
        assert_eq!(result.details.tls_ms, None);
        assert!(result.details.ttfb_ms.is_some());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn https_timings_include_the_tls_handshake() {
        let certificate = certificate("localhost");
        let checker = HttpChecker::with_root(certificate.ca.clone());
        let (address, server) = spawn_https_server(
            certificate.certificate,
            certificate.key,
            Duration::from_millis(120),
            Duration::from_millis(120),
        )
        .await;
        let result = checker
            .check(&monitor(format!(
                "https://localhost:{}/health",
                address.port()
            )))
            .await
            .unwrap();

        assert!(result.success, "{:?}", result.error);
        assert!(result.details.dns_ms.is_some());
        assert!(result.details.connect_ms.is_some());
        assert!(result.details.tls_ms.unwrap() >= 90);
        assert!(result.details.ttfb_ms.unwrap() >= 90);
        assert!(result.latency_ms >= result.details.ttfb_ms.unwrap());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_version_header_match_and_mismatch_preserve_http_results() {
        let (address, _request, server) = spawn_http_server(
            version_response("200 OK", "ok", Some("1.2.3")),
            Duration::ZERO,
        )
        .await;
        let result = HttpChecker::new()
            .check(&version_monitor(
                format!("http://{address}/health"),
                Some("X-Service-Version"),
                None,
                Some("1.2.3"),
            ))
            .await
            .unwrap();
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.details.state, None);
        assert_eq!(result.cause, None);
        assert_eq!(
            version_detail(&result, "service_version_status"),
            Some("match")
        );
        assert_eq!(
            version_detail(&result, "service_version_observed"),
            Some("1.2.3")
        );
        assert_eq!(
            version_detail(&result, "service_version_expected"),
            Some("1.2.3")
        );
        assert!(result.details.connect_ms.is_some());
        server.await.unwrap();

        let (address, _request, server) = spawn_http_server(
            version_response("200 OK", "super-secret-body", Some("2.0.0")),
            Duration::ZERO,
        )
        .await;
        let result = HttpChecker::new()
            .check(&version_monitor(
                format!("http://{address}/health"),
                Some("X-Service-Version"),
                None,
                Some("1.2.3"),
            ))
            .await
            .unwrap();
        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            result.details.state,
            Some(illuin_core::MonitorState::Degraded)
        );
        assert_eq!(result.cause, Some(IncidentCause::VersionMismatch));
        assert_eq!(
            version_detail(&result, "service_version_status"),
            Some("mismatch")
        );
        assert_eq!(
            version_detail(&result, "service_version_observed"),
            Some("2.0.0")
        );
        assert!(!result.error.unwrap().contains("super-secret-body"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_version_header_missing_empty_and_invalid_values_are_degraded() {
        for (header, expected_status, expected_observed) in
            [(None, "missing", None), (Some(" "), "empty", Some(""))]
        {
            let (address, _request, server) = spawn_http_server(
                version_response("200 OK", "super-secret-body", header),
                Duration::ZERO,
            )
            .await;
            let result = HttpChecker::new()
                .check(&version_monitor(
                    format!("http://{address}/health"),
                    Some("X-Service-Version"),
                    None,
                    Some("1.2.3"),
                ))
                .await
                .unwrap();
            assert!(result.success, "{:?}", result.error);
            assert_eq!(
                result.details.state,
                Some(illuin_core::MonitorState::Degraded)
            );
            assert_eq!(result.cause, Some(IncidentCause::VersionMismatch));
            assert_eq!(
                version_detail(&result, "service_version_status"),
                Some(expected_status)
            );
            assert_eq!(
                version_detail(&result, "service_version_observed"),
                expected_observed
            );
            assert!(!result.error.unwrap().contains("super-secret-body"));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn http_version_nested_json_handles_match_mismatch_and_bad_data() {
        for (body, expected, expected_status, expected_observed) in [
            (
                r#"{"service":{"build":{"version":"2.3.4"}}}"#,
                "2.3.4",
                "match",
                Some("2.3.4"),
            ),
            (
                r#"{"service":{"build":{"version":"2.3.4"}},"secret":"super-secret-body"}"#,
                "9.0.0",
                "mismatch",
                Some("2.3.4"),
            ),
            (r#"{"service":{"build":{}}}"#, "2.3.4", "missing", None),
            ("{not-json-super-secret-body", "2.3.4", "malformed", None),
            (
                r#"{"service":{"build":{"version":42}}}"#,
                "2.3.4",
                "invalid",
                None,
            ),
            (
                r#"{"service":{"build":{"version":" "}}}"#,
                "2.3.4",
                "empty",
                Some(""),
            ),
        ] {
            let (address, _request, server) =
                spawn_http_server(response("200 OK", body), Duration::ZERO).await;
            let result = HttpChecker::new()
                .check(&version_monitor(
                    format!("http://{address}/health"),
                    None,
                    Some("service.build.version"),
                    Some(expected),
                ))
                .await
                .unwrap();
            assert!(result.success, "{:?}", result.error);
            assert_eq!(
                version_detail(&result, "service_version_status"),
                Some(expected_status)
            );
            assert_eq!(
                version_detail(&result, "service_version_observed"),
                expected_observed
            );
            if expected_status == "match" {
                assert_eq!(result.details.state, None);
                assert_eq!(result.cause, None);
            } else {
                assert_eq!(
                    result.details.state,
                    Some(illuin_core::MonitorState::Degraded)
                );
                assert_eq!(result.cause, Some(IncidentCause::VersionMismatch));
                assert!(!result.error.unwrap().contains("super-secret-body"));
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn http_version_failures_are_preceded_by_ordinary_http_failures() {
        let (address, _request, server) = spawn_http_server(
            version_response(
                "503 Service Unavailable",
                "super-secret-body",
                Some("2.0.0"),
            ),
            Duration::ZERO,
        )
        .await;
        let result = HttpChecker::new()
            .check(&version_monitor(
                format!("http://{address}/health"),
                Some("X-Service-Version"),
                None,
                Some("1.2.3"),
            ))
            .await
            .unwrap();
        assert!(!result.success);
        assert_eq!(result.cause, Some(IncidentCause::HttpCode));
        assert_eq!(result.details.state, None);
        assert_eq!(version_detail(&result, "service_version_status"), None);
        server.await.unwrap();

        let (address, _request, server) = spawn_http_server(
            response(
                "200 OK",
                r#"{"version":"9.0.0","secret":"super-secret-body"}"#,
            ),
            Duration::ZERO,
        )
        .await;
        let result = HttpChecker::new()
            .check(&monitor(format!("http://{address}/health")))
            .await
            .unwrap();
        assert!(result.success, "{:?}", result.error);
        assert_eq!(version_detail(&result, "service_version_status"), None);
        assert_eq!(version_detail(&result, "service_version_observed"), None);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cross_origin_redirects_remove_authorization() {
        let (target, target_request, target_server) =
            spawn_http_server(response("200 OK", "ok"), Duration::ZERO).await;
        let redirect = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{target}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        let (address, initial_request, initial_server) =
            spawn_http_server(redirect, Duration::ZERO).await;
        let mut monitor = monitor(format!("http://{address}/start"));
        let MonitorConfig::Http {
            basic_auth_user,
            basic_auth_password,
            ..
        } = &mut monitor.config
        else {
            unreachable!();
        };
        *basic_auth_user = Some("secret-user".to_string());
        *basic_auth_password = Some("secret-password".to_string());

        let result = HttpChecker::new().check(&monitor).await.unwrap();

        assert!(result.success, "{:?}", result.error);
        let initial_request = initial_request.await.unwrap();
        let target_request = target_request.await.unwrap();
        assert!(header_value(&initial_request, "authorization").is_some());
        assert_eq!(header_value(&target_request, "authorization"), None);
        initial_server.await.unwrap();
        target_server.await.unwrap();
    }
}
