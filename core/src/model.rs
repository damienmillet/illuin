//! Core domain types: Monitor, Check, Incident, State.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use uuid::Uuid;

/// Type of monitor check.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MonitorType {
    Http,
    Tcp,
    Icmp,
    // M1 types (reserved for future use)
    Push,
    Dns,
    Tls,
    // M2 types
    #[serde(rename = "starttls")]
    StartTls,
    Postgres,
    Mysql,
    Udp,
    Grpc,
    Ntp,
}

impl fmt::Display for MonitorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MonitorType::Http => write!(f, "http"),
            MonitorType::Tcp => write!(f, "tcp"),
            MonitorType::Icmp => write!(f, "icmp"),
            MonitorType::Push => write!(f, "push"),
            MonitorType::Dns => write!(f, "dns"),
            MonitorType::Tls => write!(f, "tls"),
            MonitorType::StartTls => write!(f, "starttls"),
            MonitorType::Postgres => write!(f, "postgres"),
            MonitorType::Mysql => write!(f, "mysql"),
            MonitorType::Udp => write!(f, "udp"),
            MonitorType::Grpc => write!(f, "grpc"),
            MonitorType::Ntp => write!(f, "ntp"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum StartTlsProtocol {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Postgres,
    Ldap,
}

impl StartTlsProtocol {
    pub const ALL: [Self; 6] = [
        Self::Smtp,
        Self::Imap,
        Self::Pop3,
        Self::Ftp,
        Self::Postgres,
        Self::Ldap,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Ftp => "ftp",
            Self::Postgres => "postgres",
            Self::Ldap => "ldap",
        }
    }
}

impl fmt::Display for StartTlsProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for StartTlsProtocol {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.as_str() == value)
            .ok_or_else(|| {
                format!("invalid STARTTLS protocol '{value}'; expected smtp, imap, pop3, ftp, postgres, or ldap")
            })
    }
}

/// State of a monitor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum MonitorState {
    #[default]
    Up,
    Down,
    Degraded,
    Maintenance,
}

impl fmt::Display for MonitorState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MonitorState::Up => write!(f, "up"),
            MonitorState::Down => write!(f, "down"),
            MonitorState::Degraded => write!(f, "degraded"),
            MonitorState::Maintenance => write!(f, "maintenance"),
        }
    }
}

impl MonitorState {
    /// Returns true if the monitor is considered operational.
    pub fn is_operational(&self) -> bool {
        matches!(self, MonitorState::Up | MonitorState::Degraded)
    }

    /// Returns true if the monitor is in a down state.
    pub fn is_down(&self) -> bool {
        matches!(self, MonitorState::Down)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceRecurrence {
    #[default]
    None,
    Daily,
    Weekly,
}

impl MaintenanceRecurrence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaintenanceWindow {
    #[serde(default)]
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub monitor_id: Option<Uuid>,
    #[serde(default)]
    pub group: Option<String>,
    pub start: jiff::Timestamp,
    pub end: jiff::Timestamp,
    #[serde(default)]
    pub recurrence: MaintenanceRecurrence,
    pub timezone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaintenanceState {
    pub monitor_id: Uuid,
    pub window_id: Uuid,
    pub previous_state: MonitorState,
}

/// Root cause of an incident.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IncidentCause {
    Timeout,
    Dns,
    ConnectionRefused,
    Ssl,
    HttpCode,
    KeywordMismatch,
    JsonAssertion,
    BannerMismatch,
    PacketLoss,
    Jitter,
    ClockDrift,
    VersionMismatch,
    ResponseMismatch,
    Unknown,
}

impl fmt::Display for IncidentCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IncidentCause::Timeout => write!(f, "timeout"),
            IncidentCause::Dns => write!(f, "dns"),
            IncidentCause::ConnectionRefused => write!(f, "connection_refused"),
            IncidentCause::Ssl => write!(f, "ssl"),
            IncidentCause::HttpCode => write!(f, "http_code"),
            IncidentCause::KeywordMismatch => write!(f, "keyword_mismatch"),
            IncidentCause::JsonAssertion => write!(f, "json_assertion"),
            IncidentCause::BannerMismatch => write!(f, "banner_mismatch"),
            IncidentCause::PacketLoss => write!(f, "packet_loss"),
            IncidentCause::Jitter => write!(f, "jitter"),
            IncidentCause::ClockDrift => write!(f, "clock_drift"),
            IncidentCause::VersionMismatch => write!(f, "version_mismatch"),
            IncidentCause::ResponseMismatch => write!(f, "response_mismatch"),
            IncidentCause::Unknown => write!(f, "unknown"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MonitorStatusFilter {
    Up,
    Down,
    Degraded,
    Maintenance,
    Paused,
}

impl MonitorStatusFilter {
    pub const ALL: [Self; 5] = [
        Self::Up,
        Self::Down,
        Self::Degraded,
        Self::Maintenance,
        Self::Paused,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Degraded => "degraded",
            Self::Maintenance => "maintenance",
            Self::Paused => "paused",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|status| status.as_str() == value)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MonitorFilter {
    pub q: Option<String>,
    pub group: Option<String>,
    pub status: Option<MonitorStatusFilter>,
}

impl MonitorFilter {
    pub fn matches_metadata(&self, monitor: &Monitor) -> bool {
        if let Some(expected) = &self.group {
            if monitor.group.as_deref().unwrap_or("") != expected {
                return false;
            }
        }
        if let Some(query) = &self.q {
            let query = query.trim().to_lowercase();
            if !query.is_empty() {
                let name = monitor.name.to_lowercase();
                let group = monitor.group.as_deref().unwrap_or("").to_lowercase();
                let tags = monitor
                    .tags
                    .iter()
                    .any(|tag| tag.to_lowercase().contains(&query));
                if !name.contains(&query) && !group.contains(&query) && !tags {
                    return false;
                }
            }
        }
        true
    }

    pub fn matches_status(&self, monitor: &Monitor, state: MonitorState) -> bool {
        let Some(expected) = self.status else {
            return true;
        };
        if !monitor.enabled {
            return expected == MonitorStatusFilter::Paused;
        }
        match expected {
            MonitorStatusFilter::Up => state == MonitorState::Up,
            MonitorStatusFilter::Down => state == MonitorState::Down,
            MonitorStatusFilter::Degraded => state == MonitorState::Degraded,
            MonitorStatusFilter::Maintenance => state == MonitorState::Maintenance,
            MonitorStatusFilter::Paused => false,
        }
    }
}

/// A monitor configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Monitor {
    pub id: Uuid,
    pub name: String,
    pub monitor_type: MonitorType,
    pub config: MonitorConfig,
    pub interval_seconds: u64,
    pub timeout_seconds: u64,
    pub retries: u32,
    pub enabled: bool,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FieldError {
    pub field: &'static str,
    pub message: String,
}

impl FieldError {
    pub(crate) fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

impl Monitor {
    /// Creates a new monitor with default values.
    pub fn new(name: String, monitor_type: MonitorType, config: MonitorConfig) -> Self {
        Self {
            id: Uuid::new_v4(),
            name,
            monitor_type,
            config,
            interval_seconds: 60,
            timeout_seconds: 30,
            retries: 3,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    /// Validates the monitor configuration.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let errors = self
            .validate_fields()
            .into_iter()
            .map(|error| error.message)
            .collect::<Vec<_>>();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    pub(crate) fn validate_fields(&self) -> Vec<FieldError> {
        let mut errors = Vec::new();

        if self.name.trim().is_empty() {
            errors.push(FieldError::new("name", "Monitor name cannot be empty"));
        }

        if self.interval_seconds == 0 {
            errors.push(FieldError::new(
                "interval_seconds",
                "Interval must be at least 1 second",
            ));
        }

        if self.interval_seconds > 86400 {
            errors.push(FieldError::new(
                "interval_seconds",
                "Interval cannot exceed 24 hours (86400 seconds)",
            ));
        }

        if !matches!(&self.config, MonitorConfig::Push { .. }) {
            if self.timeout_seconds == 0 {
                errors.push(FieldError::new(
                    "timeout_seconds",
                    "Timeout must be at least 1 second",
                ));
            }

            if self.timeout_seconds > self.interval_seconds {
                errors.push(FieldError::new(
                    "timeout_seconds",
                    "Timeout cannot exceed interval",
                ));
            }
        }

        if self.retries == 0 {
            errors.push(FieldError::new("retries", "Retries must be at least 1"));
        }

        // Validate monitor-type-specific config
        match &self.config {
            MonitorConfig::Http {
                url,
                version_header,
                version_json_path,
                expected_version,
                ..
            } => {
                if url.trim().is_empty() {
                    errors.push(FieldError::new("url", "HTTP URL cannot be empty"));
                }
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    errors.push(FieldError::new(
                        "url",
                        "HTTP URL must start with http:// or https://",
                    ));
                }
                let extractor_count = usize::from(version_header.is_some())
                    + usize::from(version_json_path.is_some());
                if extractor_count > 1 {
                    errors.push(FieldError::new(
                        "version_header",
                        "HTTP version tracking accepts only one of version_header or version_json_path",
                    ));
                }
                if extractor_count == 0 && expected_version.is_some() {
                    errors.push(FieldError::new(
                        "expected_version",
                        "HTTP expected_version requires version_header or version_json_path",
                    ));
                }
                if extractor_count == 1 && expected_version.is_none() {
                    errors.push(FieldError::new(
                        "expected_version",
                        "HTTP expected_version is required when version tracking is enabled",
                    ));
                }
                if version_header
                    .as_deref()
                    .is_some_and(|header| !valid_http_header_name(header))
                {
                    errors.push(FieldError::new(
                        "version_header",
                        "HTTP version_header must be a valid HTTP header name",
                    ));
                }
                if version_json_path
                    .as_deref()
                    .is_some_and(|path| !valid_version_json_path(path))
                {
                    errors.push(FieldError::new(
                        "version_json_path",
                        "HTTP version_json_path must use non-empty dot-separated object fields",
                    ));
                }
                if expected_version
                    .as_deref()
                    .is_some_and(|version| version.trim().is_empty())
                {
                    errors.push(FieldError::new(
                        "expected_version",
                        "HTTP expected_version cannot be empty",
                    ));
                }
            }
            MonitorConfig::Tcp { host, port, .. } => {
                if host.trim().is_empty() {
                    errors.push(FieldError::new("host", "TCP host cannot be empty"));
                }
                if *port == 0 {
                    errors.push(FieldError::new("port", "TCP port cannot be 0"));
                }
            }
            MonitorConfig::Icmp {
                host,
                packet_count,
                loss_tolerance_percent,
                ..
            } => {
                if host.trim().is_empty() {
                    errors.push(FieldError::new("host", "ICMP host cannot be empty"));
                }
                if *packet_count == 0 {
                    errors.push(FieldError::new(
                        "packet_count",
                        "ICMP packet count must be at least 1",
                    ));
                }
                if *loss_tolerance_percent > 100 {
                    errors.push(FieldError::new(
                        "loss_tolerance_percent",
                        "ICMP loss tolerance cannot exceed 100%",
                    ));
                }
            }
            MonitorConfig::Tls { host, port, .. } => {
                if host.trim().is_empty() {
                    errors.push(FieldError::new("host", "TLS host cannot be empty"));
                }
                if host.contains("://") {
                    errors.push(FieldError::new(
                        "host",
                        "TLS host must not include a URL scheme",
                    ));
                }
                if *port == 0 {
                    errors.push(FieldError::new("port", "TLS port cannot be 0"));
                }
            }
            MonitorConfig::StartTls {
                host,
                port,
                server_name,
                ..
            } => {
                if host.trim().is_empty() {
                    errors.push(FieldError::new("host", "STARTTLS host cannot be empty"));
                }
                if host.contains("://")
                    || host.contains('@')
                    || host.chars().any(char::is_whitespace)
                {
                    errors.push(FieldError::new(
                        "host",
                        "STARTTLS host must be a hostname or IP address without a scheme, userinfo, or whitespace",
                    ));
                }
                if *port == 0 {
                    errors.push(FieldError::new("port", "STARTTLS port cannot be 0"));
                }
                if let Some(server_name) = server_name {
                    if server_name.trim().is_empty()
                        || server_name.contains("://")
                        || server_name.contains('@')
                        || server_name.chars().any(char::is_whitespace)
                    {
                        errors.push(FieldError::new(
                            "server_name",
                            "STARTTLS server name must be a hostname or IP address without a scheme, userinfo, or whitespace",
                        ));
                    }
                }
            }
            MonitorConfig::Postgres(config) | MonitorConfig::Mysql(config) => {
                if config.host.trim().is_empty() {
                    errors.push(FieldError::new("host", "SQL host cannot be empty"));
                }
                if config.host.contains("://")
                    || config.host.contains('@')
                    || config.host.chars().any(char::is_whitespace)
                {
                    errors.push(FieldError::new(
                        "host",
                        "SQL host must be a hostname or IP address without a scheme, userinfo, or whitespace",
                    ));
                }
                if config.port == 0 {
                    errors.push(FieldError::new("port", "SQL port cannot be 0"));
                }
                if config.database.trim().is_empty() {
                    errors.push(FieldError::new("database", "SQL database cannot be empty"));
                }
                if config.username.trim().is_empty() {
                    errors.push(FieldError::new("username", "SQL username cannot be empty"));
                }
                if config.password_env.trim().is_empty()
                    || config.password_env.chars().any(|character| {
                        character == '=' || character == '\0' || character.is_whitespace()
                    })
                {
                    errors.push(FieldError::new(
                        "password_env",
                        "SQL password_env must be a valid environment variable name",
                    ));
                }
            }
            MonitorConfig::Udp(config) => {
                if config.host.trim().is_empty() {
                    errors.push(FieldError::new("host", "UDP host cannot be empty"));
                }
                if config.host.contains("://")
                    || config.host.contains('@')
                    || config.host.chars().any(char::is_whitespace)
                {
                    errors.push(FieldError::new(
                        "host",
                        "UDP host must be a hostname or IP address without a scheme, userinfo, or whitespace",
                    ));
                }
                if config.port == 0 {
                    errors.push(FieldError::new("port", "UDP port cannot be 0"));
                }
                if config.payload.is_empty() {
                    errors.push(FieldError::new("payload", "UDP payload cannot be empty"));
                }
                if config.expected_response.as_deref() == Some("") {
                    errors.push(FieldError::new(
                        "expected_response",
                        "UDP expected_response cannot be empty",
                    ));
                }
                if config.max_response_bytes == 0 || config.max_response_bytes > 65_507 {
                    errors.push(FieldError::new(
                        "max_response_bytes",
                        "UDP max_response_bytes must be between 1 and 65507",
                    ));
                }
                match (config.send_only, &config.expected_response) {
                    (true, Some(_)) => errors.push(FieldError::new(
                        "expected_response",
                        "UDP expected_response must be omitted when send_only is true",
                    )),
                    (false, None) => errors.push(FieldError::new(
                        "expected_response",
                        "UDP expected_response is required when send_only is false",
                    )),
                    _ => {}
                }
                if config.payload_encoding.decode(&config.payload).is_err() {
                    errors.push(FieldError::new(
                        "payload",
                        "UDP payload must be contiguous even-length hexadecimal without separators",
                    ));
                }
                if config
                    .expected_response
                    .as_deref()
                    .is_some_and(|response| config.response_encoding.decode(response).is_err())
                {
                    errors.push(FieldError::new(
                        "expected_response",
                        "UDP expected_response must be contiguous even-length hexadecimal without separators",
                    ));
                }
            }
            MonitorConfig::Grpc(config) => {
                if config.host.trim().is_empty() {
                    errors.push(FieldError::new("host", "gRPC host cannot be empty"));
                }
                if config.host.contains("://")
                    || config.host.contains('@')
                    || config.host.chars().any(char::is_whitespace)
                {
                    errors.push(FieldError::new(
                        "host",
                        "gRPC host must be a hostname or IP address without a scheme, userinfo, or whitespace",
                    ));
                }
                if config.port == 0 {
                    errors.push(FieldError::new("port", "gRPC port cannot be 0"));
                }
                if config.service.chars().any(char::is_whitespace) {
                    errors.push(FieldError::new(
                        "service",
                        "gRPC service must be empty or a name without whitespace",
                    ));
                }
            }
            MonitorConfig::Ntp(config) => {
                if config.host.trim().is_empty() {
                    errors.push(FieldError::new("host", "NTP host cannot be empty"));
                }
                if config.host.contains("://")
                    || config.host.contains('@')
                    || config.host.chars().any(char::is_whitespace)
                {
                    errors.push(FieldError::new(
                        "host",
                        "NTP host must be a hostname or IP address without a scheme, userinfo, or whitespace",
                    ));
                }
                if config.port == 0 {
                    errors.push(FieldError::new("port", "NTP port cannot be 0"));
                }
                if !config.max_offset_ms.is_finite() || config.max_offset_ms < 0.0 {
                    errors.push(FieldError::new(
                        "max_offset_ms",
                        "NTP max_offset_ms must be a finite, non-negative number",
                    ));
                }
            }
            MonitorConfig::Dns {
                host,
                record_type,
                expected_value,
                resolver,
            } => {
                if host.trim().is_empty() {
                    errors.push(FieldError::new("host", "DNS host cannot be empty"));
                }
                if let Some(resolver) = resolver {
                    if resolver.parse::<SocketAddr>().is_err() {
                        errors.push(FieldError::new(
                            "resolver",
                            "DNS resolver must be a valid IP:port socket address",
                        ));
                    }
                }
                if let Some(expected) = expected_value {
                    match record_type {
                        DnsRecordType::A => {
                            if expected.parse::<Ipv4Addr>().is_err() {
                                errors.push(FieldError::new(
                                    "expected_value",
                                    "Expected A record value must be a valid IPv4 address",
                                ));
                            }
                        }
                        DnsRecordType::Aaaa => {
                            if expected.parse::<Ipv6Addr>().is_err() {
                                errors.push(FieldError::new(
                                    "expected_value",
                                    "Expected AAAA record value must be a valid IPv6 address",
                                ));
                            }
                        }
                        DnsRecordType::Cname => {
                            if expected.trim().is_empty() {
                                errors.push(FieldError::new(
                                    "expected_value",
                                    "Expected CNAME record value cannot be empty",
                                ));
                            }
                        }
                        DnsRecordType::Txt => {}
                    }
                }
            }
            MonitorConfig::Push { grace_seconds } => {
                if *grace_seconds > 86400 {
                    errors.push(FieldError::new(
                        "grace_seconds",
                        "Push grace period cannot exceed 24 hours (86400 seconds)",
                    ));
                }
            }
        }

        errors
    }
}

fn valid_http_header_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn valid_version_json_path(value: &str) -> bool {
    !value.is_empty()
        && value
            .split('.')
            .all(|segment| !segment.is_empty() && !segment.chars().any(char::is_control))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub enum DnsRecordType {
    #[serde(rename = "A")]
    A,
    #[serde(rename = "AAAA")]
    Aaaa,
    #[serde(rename = "CNAME")]
    Cname,
    #[serde(rename = "TXT")]
    Txt,
}

impl DnsRecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Txt => "TXT",
        }
    }
}

impl fmt::Display for DnsRecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SqlMonitorConfig {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password_env: String,
    #[serde(default)]
    pub tls: bool,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UdpEncoding {
    #[default]
    Text,
    Hex,
}

impl UdpEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Hex => "hex",
        }
    }

    pub fn decode(self, value: &str) -> Result<Vec<u8>, &'static str> {
        match self {
            Self::Text => Ok(value.as_bytes().to_vec()),
            Self::Hex => {
                if value.len() % 2 != 0 {
                    return Err("hex value must contain an even number of digits");
                }
                value
                    .as_bytes()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| {
                        let high = hex_nibble(pair[0])
                            .ok_or("hex value contains a non-hexadecimal digit")?;
                        let low = hex_nibble(pair[1])
                            .ok_or("hex value contains a non-hexadecimal digit")?;
                        Ok((high << 4) | low)
                    })
                    .collect()
            }
        }
    }
}

impl fmt::Display for UdpEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for UdpEncoding {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "text" => Ok(Self::Text),
            "hex" => Ok(Self::Hex),
            _ => Err("UDP encoding must be text or hex".to_string()),
        }
    }
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UdpMonitorConfig {
    pub host: String,
    pub port: u16,
    pub payload: String,
    #[serde(default)]
    pub payload_encoding: UdpEncoding,
    pub expected_response: Option<String>,
    #[serde(default)]
    pub response_encoding: UdpEncoding,
    #[serde(default = "default_udp_max_response_bytes")]
    pub max_response_bytes: u16,
    #[serde(default)]
    pub send_only: bool,
}

fn default_udp_max_response_bytes() -> u16 {
    1024
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrpcMonitorConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NtpMonitorConfig {
    pub host: String,
    #[serde(default = "default_ntp_port")]
    pub port: u16,
    #[serde(default = "default_ntp_max_offset_ms")]
    pub max_offset_ms: f64,
}

fn default_ntp_port() -> u16 {
    123
}

fn default_ntp_max_offset_ms() -> f64 {
    100.0
}

/// Monitor-type-specific configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MonitorConfig {
    Http {
        url: String,
        #[serde(default = "default_http_status")]
        expected_status: Option<u16>,
        keyword: Option<String>,
        #[serde(default)]
        keyword_inverted: bool,
        json_path: Option<String>,
        json_expected: Option<String>,
        #[serde(default = "default_true")]
        follow_redirects: bool,
        basic_auth_user: Option<String>,
        basic_auth_password: Option<String>,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        version_header: Option<String>,
        #[serde(default)]
        version_json_path: Option<String>,
        #[serde(default)]
        expected_version: Option<String>,
    },
    Tcp {
        host: String,
        port: u16,
        banner_expected: Option<String>,
        #[serde(default = "default_tcp_timeout")]
        read_timeout_seconds: u64,
    },
    Icmp {
        host: String,
        #[serde(default = "default_packet_count")]
        packet_count: u32,
        #[serde(default = "default_loss_tolerance")]
        loss_tolerance_percent: u8,
        #[serde(default)]
        jitter_tolerance_ms: Option<u64>,
    },
    Tls {
        host: String,
        port: u16,
        #[serde(default = "default_tls_warning_days")]
        warning_days: u32,
    },
    #[serde(rename = "starttls")]
    StartTls {
        host: String,
        port: u16,
        protocol: StartTlsProtocol,
        #[serde(default)]
        server_name: Option<String>,
    },
    Postgres(SqlMonitorConfig),
    Mysql(SqlMonitorConfig),
    Udp(UdpMonitorConfig),
    Grpc(GrpcMonitorConfig),
    Ntp(NtpMonitorConfig),
    Dns {
        host: String,
        record_type: DnsRecordType,
        expected_value: Option<String>,
        resolver: Option<String>,
    },
    Push {
        #[serde(default = "default_push_grace")]
        grace_seconds: u64,
    },
}

fn default_http_status() -> Option<u16> {
    Some(200)
}
fn default_true() -> bool {
    true
}
fn default_tcp_timeout() -> u64 {
    5
}
fn default_packet_count() -> u32 {
    3
}
fn default_loss_tolerance() -> u8 {
    0
}
fn default_push_grace() -> u64 {
    30
}
fn default_tls_warning_days() -> u32 {
    21
}

/// Result of a single check execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub monitor_id: Uuid,
    pub timestamp: jiff::Timestamp,
    pub success: bool,
    pub latency_ms: u64,
    pub error: Option<String>,
    pub cause: Option<IncidentCause>,
    pub details: CheckDetails,
}

impl CheckResult {
    /// Creates a successful check result.
    pub fn success(monitor_id: Uuid, latency_ms: u64, details: CheckDetails) -> Self {
        Self {
            monitor_id,
            timestamp: jiff::Timestamp::now(),
            success: true,
            latency_ms,
            error: None,
            cause: None,
            details,
        }
    }

    /// Creates a failed check result.
    pub fn failure(
        monitor_id: Uuid,
        latency_ms: u64,
        error: String,
        cause: IncidentCause,
        details: CheckDetails,
    ) -> Self {
        Self {
            monitor_id,
            timestamp: jiff::Timestamp::now(),
            success: false,
            latency_ms,
            error: Some(error),
            cause: Some(cause),
            details,
        }
    }
}

/// Detailed timing breakdown for a check.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CheckDetails {
    pub dns_ms: Option<u64>,
    pub connect_ms: Option<u64>,
    pub tls_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<MonitorState>,
    #[serde(default)]
    pub extra: std::collections::HashMap<String, String>,
}

/// An incident record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: Uuid,
    pub monitor_id: Uuid,
    pub state: MonitorState,
    pub cause: IncidentCause,
    pub message: String,
    pub started_at: jiff::Timestamp,
    pub resolved_at: Option<jiff::Timestamp>,
    pub acknowledged: bool,
    #[serde(default)]
    pub notifications_sent: u32,
}

impl Incident {
    /// Creates a new incident.
    pub fn new(monitor_id: Uuid, cause: IncidentCause, message: String) -> Self {
        Self {
            id: Uuid::new_v4(),
            monitor_id,
            state: MonitorState::Down,
            cause,
            message,
            started_at: jiff::Timestamp::now(),
            resolved_at: None,
            acknowledged: false,
            notifications_sent: 0,
        }
    }

    /// Marks the incident as resolved.
    pub fn resolve(&mut self) {
        self.resolved_at = Some(jiff::Timestamp::now());
        self.state = MonitorState::Up;
    }

    /// Returns true if the incident is still ongoing.
    pub fn is_ongoing(&self) -> bool {
        self.resolved_at.is_none()
    }

    /// Returns the duration of the incident so far, in seconds.
    pub fn duration_seconds(&self) -> f64 {
        let end = self.resolved_at.unwrap_or_else(jiff::Timestamp::now);
        (end.as_second() - self.started_at.as_second()) as f64
    }
}

pub const LATENCY_PERIODS_HOURS: [u32; 4] = [24, 168, 720, 2160];

pub fn is_supported_latency_period(period_hours: u32) -> bool {
    LATENCY_PERIODS_HOURS.contains(&period_hours)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LatencyPhaseSummary {
    pub sample_count: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
}

impl LatencyPhaseSummary {
    fn from_latencies(mut latencies: Vec<u64>) -> Option<Self> {
        if latencies.is_empty() {
            return None;
        }
        latencies.sort_unstable();
        Some(Self {
            sample_count: latencies.len() as u64,
            p50_ms: nearest_rank(&latencies, 50)?,
            p95_ms: nearest_rank(&latencies, 95)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LatencySummary {
    pub monitor_id: Uuid,
    pub period_hours: u32,
    pub sample_count: u64,
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<LatencyPhaseSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<LatencyPhaseSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<LatencyPhaseSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttfb: Option<LatencyPhaseSummary>,
}

impl LatencySummary {
    pub fn from_latencies(monitor_id: Uuid, period_hours: u32, latencies: Vec<u64>) -> Self {
        Self::from_samples(monitor_id, period_hours, latencies, Default::default())
    }

    pub fn from_samples(
        monitor_id: Uuid,
        period_hours: u32,
        mut latencies: Vec<u64>,
        phases: [Vec<u64>; 4],
    ) -> Self {
        latencies.sort_unstable();
        let sample_count = latencies.len() as u64;
        let p50_ms = nearest_rank(&latencies, 50);
        let p95_ms = nearest_rank(&latencies, 95);
        let [dns, connect, tls, ttfb] = phases;
        Self {
            monitor_id,
            period_hours,
            sample_count,
            p50_ms,
            p95_ms,
            dns: LatencyPhaseSummary::from_latencies(dns),
            connect: LatencyPhaseSummary::from_latencies(connect),
            tls: LatencyPhaseSummary::from_latencies(tls),
            ttfb: LatencyPhaseSummary::from_latencies(ttfb),
        }
    }
}

fn nearest_rank(sorted_latencies: &[u64], percentile: usize) -> Option<u64> {
    if sorted_latencies.is_empty() {
        return None;
    }
    let rank = (sorted_latencies.len() * percentile).div_ceil(100);
    sorted_latencies.get(rank - 1).copied()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HourlyAggregate {
    pub monitor_id: Uuid,
    pub hour_start: jiff::Timestamp,
    pub total_checks: u64,
    pub successful_checks: u64,
    pub downtime_seconds: u64,
    pub latency_sample_count: u64,
    pub latency_average_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionReport {
    pub aggregated_hours: u64,
    pub purged_checks: u64,
}

/// Uptime summary for a monitor over a period.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeSummary {
    pub monitor_id: Uuid,
    pub period_hours: u32,
    pub uptime_percent: f64,
    pub total_checks: u64,
    pub successful_checks: u64,
    pub incident_count: u32,
    pub total_downtime_seconds: u64,
}

pub const STATUS_TIMELINE_BUCKET_COUNT: usize = 90;
pub const STATUS_TIMELINE_BUCKET_SECONDS: u64 = 16 * 60;
pub const STATUS_TIMELINE_PERIOD_SECONDS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StatusTimelineBucketState {
    Up,
    Down,
    NoData,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusTimelineBucket {
    pub start: jiff::Timestamp,
    pub end: jiff::Timestamp,
    pub state: StatusTimelineBucketState,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatusTimeline {
    pub buckets: Vec<StatusTimelineBucket>,
    pub up_buckets: usize,
    pub down_buckets: usize,
    pub no_data_buckets: usize,
    pub uptime_percent: Option<f64>,
}

impl StatusTimeline {
    pub fn from_bucket_states(
        end: jiff::Timestamp,
        states: Vec<StatusTimelineBucketState>,
    ) -> Option<Self> {
        if states.len() != STATUS_TIMELINE_BUCKET_COUNT {
            return None;
        }
        let start = end
            .checked_sub(Duration::from_secs(STATUS_TIMELINE_PERIOD_SECONDS))
            .ok()?;
        let mut buckets = Vec::with_capacity(STATUS_TIMELINE_BUCKET_COUNT);
        let mut up_buckets = 0;
        let mut down_buckets = 0;
        let mut no_data_buckets = 0;
        for (index, state) in states.into_iter().enumerate() {
            let bucket_start = start
                .checked_add(Duration::from_secs(
                    index as u64 * STATUS_TIMELINE_BUCKET_SECONDS,
                ))
                .ok()?;
            let bucket_end = start
                .checked_add(Duration::from_secs(
                    (index as u64 + 1) * STATUS_TIMELINE_BUCKET_SECONDS,
                ))
                .ok()?;
            match state {
                StatusTimelineBucketState::Up => up_buckets += 1,
                StatusTimelineBucketState::Down => down_buckets += 1,
                StatusTimelineBucketState::NoData => no_data_buckets += 1,
            }
            buckets.push(StatusTimelineBucket {
                start: bucket_start,
                end: bucket_end,
                state,
            });
        }
        let classified_buckets = up_buckets + down_buckets;
        let uptime_percent = (classified_buckets > 0).then(|| {
            let percentage = up_buckets as f64 / classified_buckets as f64 * 100.0;
            (percentage * 100.0).round() / 100.0
        });
        Some(Self {
            buckets,
            up_buckets,
            down_buckets,
            no_data_buckets,
            uptime_percent,
        })
    }
}

/// A curated public status page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusPage {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub public: bool,
    pub created_at: jiff::Timestamp,
}

impl StatusPage {
    pub fn new(name: String, slug: String, description: Option<String>, public: bool) -> Self {
        Self {
            id: Uuid::new_v4(),
            name,
            slug,
            description,
            public,
            created_at: jiff::Timestamp::now(),
        }
    }

    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if self.name.trim().is_empty() {
            errors.push("name must not be empty".to_string());
        }
        if self.slug.is_empty() || self.slug.len() > 64 {
            errors.push("slug must contain between 1 and 64 characters".to_string());
        } else if !self
            .slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            || !self
                .slug
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            || !self
                .slug
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            errors.push(
                "slug must use lowercase letters, digits, and interior hyphens only".to_string(),
            );
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

/// An ordered monitor association on a status page.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusPageMonitor {
    pub status_page_id: Uuid,
    pub monitor_id: Uuid,
    pub display_order: u32,
}

/// Role of a dashboard user.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    Owner,
    Admin,
    #[default]
    Viewer,
}

impl UserRole {
    pub const ALL: [Self; 3] = [Self::Owner, Self::Admin, Self::Viewer];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Viewer => "viewer",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.as_str() == value)
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }

    pub fn can_manage_users(self) -> bool {
        self == Self::Owner
    }
}

impl fmt::Display for UserRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for UserRole {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
            .ok_or_else(|| format!("invalid role '{value}'; expected owner, admin, or viewer"))
    }
}

/// A dashboard user account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub password_hash: String,
    pub role: UserRole,
    pub created_at: jiff::Timestamp,
}

impl User {
    /// Creates a new user with the given username and password hash.
    pub fn new(username: String, password_hash: String, role: UserRole) -> Self {
        Self {
            id: Uuid::new_v4(),
            username,
            password_hash,
            role,
            created_at: jiff::Timestamp::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_page_validates_public_slugs() {
        let valid = StatusPage::new(
            "Production".to_string(),
            "production-eu-1".to_string(),
            None,
            true,
        );
        assert!(valid.validate().is_ok());

        for slug in [
            "",
            "-production",
            "production-",
            "Production",
            "prod_eu",
            "a".repeat(65).as_str(),
        ] {
            let page = StatusPage::new("Production".to_string(), slug.to_string(), None, true);
            assert!(page.validate().is_err(), "slug should be invalid: {slug}");
        }
    }

    #[test]
    fn status_timeline_has_90_contiguous_utc_buckets() {
        for (end, expected_start) in [
            ("2028-03-01T00:00:00Z", "2028-02-29T00:00:00Z"),
            ("2027-03-28T12:00:00Z", "2027-03-27T12:00:00Z"),
            ("2027-10-31T12:00:00Z", "2027-10-30T12:00:00Z"),
        ] {
            let end = end.parse::<jiff::Timestamp>().unwrap();
            let expected_start = expected_start.parse::<jiff::Timestamp>().unwrap();
            let timeline = StatusTimeline::from_bucket_states(
                end,
                vec![StatusTimelineBucketState::NoData; STATUS_TIMELINE_BUCKET_COUNT],
            )
            .unwrap();
            assert_eq!(timeline.buckets.len(), 90);
            assert_eq!(timeline.buckets[0].start, expected_start);
            assert_eq!(timeline.buckets[89].end, end);
            assert_eq!(timeline.no_data_buckets, 90);
            assert_eq!(timeline.uptime_percent, None);
            for bucket in &timeline.buckets {
                assert_eq!(
                    bucket.end.as_nanosecond() - bucket.start.as_nanosecond(),
                    i128::from(STATUS_TIMELINE_BUCKET_SECONDS) * 1_000_000_000
                );
            }
            for pair in timeline.buckets.windows(2) {
                assert_eq!(pair[0].end, pair[1].start);
            }
        }
    }

    #[test]
    fn status_timeline_summary_uses_classified_buckets_and_rounding() {
        let end = "2027-01-02T00:00:00Z".parse().unwrap();
        let mut states = vec![StatusTimelineBucketState::Down; 90];
        states[..30].fill(StatusTimelineBucketState::Up);
        let timeline = StatusTimeline::from_bucket_states(end, states).unwrap();
        assert_eq!(timeline.up_buckets, 30);
        assert_eq!(timeline.down_buckets, 60);
        assert_eq!(timeline.no_data_buckets, 0);
        assert_eq!(timeline.uptime_percent, Some(33.33));
        assert!(
            StatusTimeline::from_bucket_states(end, vec![StatusTimelineBucketState::Up; 89],)
                .is_none()
        );
    }

    #[test]
    fn test_monitor_type_serde() {
        let t = MonitorType::Http;
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, "\"http\"");
        let back: MonitorType = serde_json::from_str(&json).unwrap();
        assert_eq!(back, MonitorType::Http);
    }

    #[test]
    fn test_monitor_type_display() {
        assert_eq!(MonitorType::Http.to_string(), "http");
        assert_eq!(MonitorType::Tcp.to_string(), "tcp");
        assert_eq!(MonitorType::Icmp.to_string(), "icmp");
    }

    #[test]
    fn test_monitor_state_serde() {
        let s = MonitorState::Up;
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"up\"");
        let back: MonitorState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, MonitorState::Up);
    }

    #[test]
    fn test_monitor_state_operational() {
        assert!(MonitorState::Up.is_operational());
        assert!(MonitorState::Degraded.is_operational());
        assert!(!MonitorState::Down.is_operational());
        assert!(!MonitorState::Maintenance.is_operational());
    }

    #[test]
    fn test_monitor_state_down() {
        assert!(MonitorState::Down.is_down());
        assert!(!MonitorState::Up.is_down());
    }

    #[test]
    fn test_incident_cause_display() {
        assert_eq!(IncidentCause::Timeout.to_string(), "timeout");
        assert_eq!(IncidentCause::Dns.to_string(), "dns");
        assert_eq!(
            IncidentCause::ConnectionRefused.to_string(),
            "connection_refused"
        );
        assert_eq!(IncidentCause::Jitter.to_string(), "jitter");
        assert_eq!(IncidentCause::ClockDrift.to_string(), "clock_drift");
        assert_eq!(
            IncidentCause::VersionMismatch.to_string(),
            "version_mismatch"
        );
        assert_eq!(
            IncidentCause::ResponseMismatch.to_string(),
            "response_mismatch"
        );
    }

    #[test]
    fn test_monitor_new() {
        let config = MonitorConfig::Http {
            url: "https://example.com".to_string(),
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
        };
        let monitor = Monitor::new("Test".to_string(), MonitorType::Http, config);
        assert_eq!(monitor.name, "Test");
        assert_eq!(monitor.interval_seconds, 60);
        assert_eq!(monitor.timeout_seconds, 30);
        assert_eq!(monitor.retries, 3);
        assert!(monitor.enabled);
    }

    #[test]
    fn test_monitor_validate_valid() {
        let config = MonitorConfig::Http {
            url: "https://example.com".to_string(),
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
        };
        let monitor = Monitor::new("Test".to_string(), MonitorType::Http, config);
        assert!(monitor.validate().is_ok());
    }

    fn http_version_config(
        version_header: Option<&str>,
        version_json_path: Option<&str>,
        expected_version: Option<&str>,
    ) -> MonitorConfig {
        MonitorConfig::Http {
            url: "https://example.com".to_string(),
            expected_status: Some(200),
            keyword: None,
            keyword_inverted: false,
            json_path: None,
            json_expected: None,
            follow_redirects: true,
            basic_auth_user: None,
            basic_auth_password: None,
            headers: Vec::new(),
            version_header: version_header.map(str::to_string),
            version_json_path: version_json_path.map(str::to_string),
            expected_version: expected_version.map(str::to_string),
        }
    }

    #[test]
    fn http_version_tracking_requires_one_complete_safe_extractor() {
        for config in [
            http_version_config(None, None, None),
            http_version_config(Some("X-Service-Version"), None, Some("1.2.3")),
            http_version_config(None, Some("service.build.version"), Some("1.2.3")),
        ] {
            Monitor::new("HTTP".to_string(), MonitorType::Http, config)
                .validate()
                .unwrap();
        }

        for config in [
            http_version_config(
                Some("X-Service-Version"),
                Some("service.version"),
                Some("1.2.3"),
            ),
            http_version_config(Some("X-Service-Version"), None, None),
            http_version_config(None, None, Some("1.2.3")),
            http_version_config(Some(""), None, Some("1.2.3")),
            http_version_config(Some("X Bad Header"), None, Some("1.2.3")),
            http_version_config(None, Some(""), Some("1.2.3")),
            http_version_config(None, Some("service..version"), Some("1.2.3")),
            http_version_config(None, Some("service.version"), Some(" ")),
        ] {
            assert!(Monitor::new("HTTP".to_string(), MonitorType::Http, config)
                .validate()
                .is_err());
        }
    }

    #[test]
    fn test_monitor_validate_empty_name() {
        let config = MonitorConfig::Http {
            url: "https://example.com".to_string(),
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
        };
        let mut monitor = Monitor::new("".to_string(), MonitorType::Http, config);
        monitor.name = "".to_string();
        let result = monitor.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().iter().any(|e| e.contains("name")));
    }

    #[test]
    fn test_monitor_validate_invalid_url() {
        let config = MonitorConfig::Http {
            url: "not-a-url".to_string(),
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
        };
        let monitor = Monitor::new("Test".to_string(), MonitorType::Http, config);
        let result = monitor.validate();
        assert!(result.is_err());
    }

    #[test]
    fn test_monitor_validate_timeout_exceeds_interval() {
        let config = MonitorConfig::Http {
            url: "https://example.com".to_string(),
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
        };
        let mut monitor = Monitor::new("Test".to_string(), MonitorType::Http, config);
        monitor.interval_seconds = 10;
        monitor.timeout_seconds = 30;
        let result = monitor.validate();
        assert!(result.is_err());
    }

    #[test]
    fn test_check_result_success() {
        let id = Uuid::new_v4();
        let result = CheckResult::success(id, 42, CheckDetails::default());
        assert!(result.success);
        assert_eq!(result.monitor_id, id);
        assert_eq!(result.latency_ms, 42);
        assert!(result.error.is_none());
        assert!(result.cause.is_none());
    }

    #[test]
    fn test_check_result_failure() {
        let id = Uuid::new_v4();
        let result = CheckResult::failure(
            id,
            100,
            "Connection timeout".to_string(),
            IncidentCause::Timeout,
            CheckDetails::default(),
        );
        assert!(!result.success);
        assert_eq!(result.error, Some("Connection timeout".to_string()));
        assert_eq!(result.cause, Some(IncidentCause::Timeout));
    }

    #[test]
    fn test_latency_summary_uses_nearest_rank() {
        let id = Uuid::new_v4();
        let summary = LatencySummary::from_latencies(id, 24, vec![40, 10, 30, 20]);
        assert_eq!(summary.sample_count, 4);
        assert_eq!(summary.p50_ms, Some(20));
        assert_eq!(summary.p95_ms, Some(40));

        let twenty = LatencySummary::from_latencies(id, 24, (1..=20).rev().collect());
        assert_eq!(twenty.p50_ms, Some(10));
        assert_eq!(twenty.p95_ms, Some(19));

        let twenty_one = LatencySummary::from_latencies(id, 24, (1..=21).rev().collect());
        assert_eq!(twenty_one.p50_ms, Some(11));
        assert_eq!(twenty_one.p95_ms, Some(20));
    }

    #[test]
    fn test_latency_summary_handles_empty_and_single_samples() {
        let id = Uuid::new_v4();
        let empty = LatencySummary::from_latencies(id, 24, Vec::new());
        assert_eq!(empty.sample_count, 0);
        assert_eq!(empty.p50_ms, None);
        assert_eq!(empty.p95_ms, None);
        assert_eq!(
            serde_json::to_value(&empty).unwrap()["p50_ms"],
            serde_json::Value::Null
        );

        let single = LatencySummary::from_latencies(id, 24, vec![42]);
        assert_eq!(single.sample_count, 1);
        assert_eq!(single.p50_ms, Some(42));
        assert_eq!(single.p95_ms, Some(42));
        assert!(LATENCY_PERIODS_HOURS
            .into_iter()
            .all(is_supported_latency_period));
        assert!(!is_supported_latency_period(1));
    }

    #[test]
    fn test_incident_lifecycle() {
        let monitor_id = Uuid::new_v4();
        let mut incident = Incident::new(
            monitor_id,
            IncidentCause::Timeout,
            "Check timed out".to_string(),
        );
        assert!(incident.is_ongoing());
        assert!(!incident.acknowledged);
        assert_eq!(incident.notifications_sent, 0);

        incident.resolve();
        assert!(!incident.is_ongoing());
        assert!(incident.resolved_at.is_some());
        assert_eq!(incident.state, MonitorState::Up);
    }

    #[test]
    fn test_incident_duration() {
        let monitor_id = Uuid::new_v4();
        let incident = Incident::new(monitor_id, IncidentCause::Timeout, "Test".to_string());
        let duration = incident.duration_seconds();
        assert!(duration >= 0.0);
    }

    #[test]
    fn test_monitor_config_http_serde() {
        let config = MonitorConfig::Http {
            url: "https://example.com".to_string(),
            expected_status: Some(200),
            keyword: Some("ok".to_string()),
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
        };
        let json = serde_json::to_string(&config).unwrap();
        let back: MonitorConfig = serde_json::from_str(&json).unwrap();
        match back {
            MonitorConfig::Http { url, .. } => assert_eq!(url, "https://example.com"),
            _ => panic!("Expected Http config"),
        }
    }

    #[test]
    fn test_monitor_config_push_serde_defaults() {
        let config: MonitorConfig = serde_json::from_str(r#"{"type":"push"}"#).unwrap();
        match config {
            MonitorConfig::Push { grace_seconds } => assert_eq!(grace_seconds, 30),
            _ => panic!("Expected Push config"),
        }
    }

    #[test]
    fn test_monitor_config_icmp_jitter_serde() {
        let legacy: MonitorConfig =
            serde_json::from_str(r#"{"type":"icmp","host":"192.0.2.1"}"#).unwrap();
        match legacy {
            MonitorConfig::Icmp {
                packet_count,
                loss_tolerance_percent,
                jitter_tolerance_ms,
                ..
            } => {
                assert_eq!(packet_count, 3);
                assert_eq!(loss_tolerance_percent, 0);
                assert_eq!(jitter_tolerance_ms, None);
            }
            _ => panic!("Expected Icmp config"),
        }

        let config: MonitorConfig =
            serde_json::from_str(r#"{"type":"icmp","host":"192.0.2.1","jitter_tolerance_ms":25}"#)
                .unwrap();
        match config {
            MonitorConfig::Icmp {
                jitter_tolerance_ms,
                ..
            } => assert_eq!(jitter_tolerance_ms, Some(25)),
            _ => panic!("Expected Icmp config"),
        }
    }

    #[test]
    fn test_push_validation_checks_grace_without_requiring_timeout() {
        let mut monitor = Monitor::new(
            "Push".to_string(),
            MonitorType::Push,
            MonitorConfig::Push { grace_seconds: 30 },
        );
        monitor.timeout_seconds = 0;
        assert!(monitor.validate().is_ok());

        monitor.config = MonitorConfig::Push {
            grace_seconds: 86401,
        };
        assert!(monitor
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| error.contains("grace period")));
    }

    #[test]
    fn test_monitor_config_dns_serde() {
        let config: MonitorConfig = serde_json::from_str(
            r#"{"type":"dns","host":"example.com","record_type":"AAAA","expected_value":"2001:db8::1","resolver":"127.0.0.1:5353"}"#,
        )
        .unwrap();
        match config {
            MonitorConfig::Dns {
                host,
                record_type,
                expected_value,
                resolver,
            } => {
                assert_eq!(host, "example.com");
                assert_eq!(record_type, DnsRecordType::Aaaa);
                assert_eq!(expected_value.as_deref(), Some("2001:db8::1"));
                assert_eq!(resolver.as_deref(), Some("127.0.0.1:5353"));
            }
            _ => panic!("Expected Dns config"),
        }
    }

    #[test]
    fn test_dns_validation_checks_host_resolver_and_expected_value() {
        let mut monitor = Monitor::new(
            "DNS".to_string(),
            MonitorType::Dns,
            MonitorConfig::Dns {
                host: "example.com".to_string(),
                record_type: DnsRecordType::A,
                expected_value: Some("192.0.2.1".to_string()),
                resolver: None,
            },
        );
        assert!(monitor.validate().is_ok());

        monitor.config = MonitorConfig::Dns {
            host: String::new(),
            record_type: DnsRecordType::A,
            expected_value: Some("not-an-ip".to_string()),
            resolver: Some("localhost".to_string()),
        };
        let errors = monitor.validate().unwrap_err();
        assert!(errors.iter().any(|error| error.contains("host")));
        assert!(errors.iter().any(|error| error.contains("IP:port")));
        assert!(errors.iter().any(|error| error.contains("IPv4")));
    }

    #[test]
    fn test_monitor_config_tls_defaults_and_validation() {
        let config: MonitorConfig =
            serde_json::from_str(r#"{"type":"tls","host":"localhost","port":443}"#).unwrap();
        match &config {
            MonitorConfig::Tls {
                host,
                port,
                warning_days,
            } => {
                assert_eq!(host, "localhost");
                assert_eq!(*port, 443);
                assert_eq!(*warning_days, 21);
            }
            _ => panic!("Expected Tls config"),
        }

        let mut monitor = Monitor::new("TLS".to_string(), MonitorType::Tls, config);
        assert!(monitor.validate().is_ok());
        monitor.config = MonitorConfig::Tls {
            host: "https://localhost".to_string(),
            port: 0,
            warning_days: 21,
        };
        let errors = monitor.validate().unwrap_err();
        assert!(errors.iter().any(|error| error.contains("scheme")));
        assert!(errors.iter().any(|error| error.contains("port")));
    }

    #[test]
    fn starttls_config_serde_and_validation() {
        let config: MonitorConfig = serde_json::from_str(
            r#"{"type":"starttls","host":"localhost","port":587,"protocol":"smtp"}"#,
        )
        .unwrap();
        match &config {
            MonitorConfig::StartTls {
                host,
                port,
                protocol,
                server_name,
            } => {
                assert_eq!(host, "localhost");
                assert_eq!(*port, 587);
                assert_eq!(*protocol, StartTlsProtocol::Smtp);
                assert_eq!(*server_name, None);
            }
            _ => panic!("Expected StartTls config"),
        }

        let monitor = Monitor::new("SMTP".to_string(), MonitorType::StartTls, config);
        assert!(monitor.validate().is_ok());

        let invalid = Monitor::new(
            "Invalid".to_string(),
            MonitorType::StartTls,
            MonitorConfig::StartTls {
                host: "user:super-secret@example.com".to_string(),
                port: 0,
                protocol: StartTlsProtocol::Smtp,
                server_name: Some("https://localhost".to_string()),
            },
        );
        let errors = invalid.validate().unwrap_err();
        assert!(errors.iter().any(|error| error.contains("host")));
        assert!(errors.iter().any(|error| error.contains("port")));
        assert!(errors.iter().any(|error| error.contains("server name")));
        assert!(!errors.join("; ").contains("super-secret"));
    }

    #[test]
    fn starttls_protocols_have_stable_public_names() {
        for (protocol, name) in [
            (StartTlsProtocol::Smtp, "smtp"),
            (StartTlsProtocol::Imap, "imap"),
            (StartTlsProtocol::Pop3, "pop3"),
            (StartTlsProtocol::Ftp, "ftp"),
            (StartTlsProtocol::Postgres, "postgres"),
            (StartTlsProtocol::Ldap, "ldap"),
        ] {
            assert_eq!(protocol.as_str(), name);
            assert_eq!(protocol.to_string(), name);
            assert_eq!(name.parse::<StartTlsProtocol>().unwrap(), protocol);
            assert_eq!(
                serde_json::to_string(&protocol).unwrap(),
                format!("\"{name}\"")
            );
        }
        assert!("invalid".parse::<StartTlsProtocol>().is_err());
        assert_eq!(MonitorType::StartTls.to_string(), "starttls");
        assert_eq!(
            serde_json::to_string(&MonitorType::StartTls).unwrap(),
            "\"starttls\""
        );
    }

    #[test]
    fn sql_configs_use_environment_credentials_and_reject_custom_queries() {
        for monitor_type in ["postgres", "mysql"] {
            let input = format!(
                r#"{{"type":"{monitor_type}","host":"localhost","port":5432,"database":"app","username":"monitor","password_env":"ILLUIN_TEST_DB_PASSWORD","tls":true}}"#
            );
            let config: MonitorConfig = serde_json::from_str(&input).unwrap();
            match &config {
                MonitorConfig::Postgres(config) | MonitorConfig::Mysql(config) => {
                    assert_eq!(config.host, "localhost");
                    assert_eq!(config.port, 5432);
                    assert_eq!(config.database, "app");
                    assert_eq!(config.username, "monitor");
                    assert_eq!(config.password_env, "ILLUIN_TEST_DB_PASSWORD");
                    assert!(config.tls);
                }
                _ => panic!("Expected SQL config"),
            }
            let serialized = serde_json::to_string(&config).unwrap();
            assert!(serialized.contains("password_env"));
            assert!(!serialized.contains("\"password\""));
            assert!(!serialized.contains("secret-value"));

            let with_query =
                input.replace("\"tls\":true", "\"tls\":true,\"query\":\"DELETE FROM app\"");
            assert!(serde_json::from_str::<MonitorConfig>(&with_query).is_err());
            let with_password =
                input.replace("\"tls\":true", "\"tls\":true,\"password\":\"secret-value\"");
            let error = serde_json::from_str::<MonitorConfig>(&with_password).unwrap_err();
            assert!(!error.to_string().contains("secret-value"));
        }
    }

    fn grpc_config() -> GrpcMonitorConfig {
        GrpcMonitorConfig {
            host: "127.0.0.1".to_string(),
            port: 50051,
            service: "example.health".to_string(),
            tls: false,
        }
    }

    #[test]
    fn grpc_config_defaults_and_validation_are_safe() {
        let parsed: MonitorConfig =
            serde_json::from_str(r#"{"type":"grpc","host":"127.0.0.1","port":50051}"#).unwrap();
        let MonitorConfig::Grpc(config) = parsed else {
            panic!("expected gRPC config");
        };
        assert_eq!(config.service, "");
        assert!(!config.tls);
        Monitor::new(
            "gRPC".to_string(),
            MonitorType::Grpc,
            MonitorConfig::Grpc(config),
        )
        .validate()
        .unwrap();

        for (config, field) in [
            (
                GrpcMonitorConfig {
                    host: "user:super-secret@example.com".to_string(),
                    ..grpc_config()
                },
                "host",
            ),
            (
                GrpcMonitorConfig {
                    port: 0,
                    ..grpc_config()
                },
                "port",
            ),
            (
                GrpcMonitorConfig {
                    service: "super secret".to_string(),
                    ..grpc_config()
                },
                "service",
            ),
        ] {
            let errors = Monitor::new(
                "gRPC".to_string(),
                MonitorType::Grpc,
                MonitorConfig::Grpc(config),
            )
            .validate()
            .unwrap_err();
            assert!(errors.iter().any(|error| error.contains(field)));
            assert!(!errors.join("; ").contains("super-secret"));
        }

        assert!(serde_json::from_str::<MonitorConfig>(
            r#"{"type":"grpc","host":"127.0.0.1","port":50051,"danger_accept_invalid_certs":true}"#
        )
        .is_err());
    }

    fn ntp_config() -> NtpMonitorConfig {
        NtpMonitorConfig {
            host: "127.0.0.1".to_string(),
            port: 123,
            max_offset_ms: 100.0,
        }
    }

    #[test]
    fn ntp_config_defaults_and_validation_are_safe() {
        let parsed: MonitorConfig =
            serde_json::from_str(r#"{"type":"ntp","host":"127.0.0.1"}"#).unwrap();
        let MonitorConfig::Ntp(config) = parsed else {
            panic!("expected NTP config");
        };
        assert_eq!(config.port, 123);
        assert_eq!(config.max_offset_ms, 100.0);
        Monitor::new(
            "NTP".to_string(),
            MonitorType::Ntp,
            MonitorConfig::Ntp(config),
        )
        .validate()
        .unwrap();

        for (config, field) in [
            (
                NtpMonitorConfig {
                    host: "user:super-secret@example.com".to_string(),
                    ..ntp_config()
                },
                "host",
            ),
            (
                NtpMonitorConfig {
                    port: 0,
                    ..ntp_config()
                },
                "port",
            ),
            (
                NtpMonitorConfig {
                    max_offset_ms: -0.1,
                    ..ntp_config()
                },
                "max_offset_ms",
            ),
            (
                NtpMonitorConfig {
                    max_offset_ms: f64::NAN,
                    ..ntp_config()
                },
                "max_offset_ms",
            ),
            (
                NtpMonitorConfig {
                    max_offset_ms: f64::INFINITY,
                    ..ntp_config()
                },
                "max_offset_ms",
            ),
        ] {
            let errors = Monitor::new(
                "NTP".to_string(),
                MonitorType::Ntp,
                MonitorConfig::Ntp(config),
            )
            .validate()
            .unwrap_err();
            assert!(errors.iter().any(|error| error.contains(field)));
            assert!(!errors.join("; ").contains("super-secret"));
        }

        assert!(serde_json::from_str::<MonitorConfig>(
            r#"{"type":"ntp","host":"127.0.0.1","clock_command":"date -s super-secret"}"#
        )
        .is_err());
    }

    fn udp_config() -> UdpMonitorConfig {
        UdpMonitorConfig {
            host: "127.0.0.1".to_string(),
            port: 9000,
            payload: "4869".to_string(),
            payload_encoding: UdpEncoding::Hex,
            expected_response: Some("4f4b".to_string()),
            response_encoding: UdpEncoding::Hex,
            max_response_bytes: 1024,
            send_only: false,
        }
    }

    #[test]
    fn udp_config_decodes_text_and_hex_with_safe_defaults() {
        let parsed: MonitorConfig = serde_json::from_str(
            r#"{"type":"udp","host":"127.0.0.1","port":9000,"payload":"48690a","payload_encoding":"hex","expected_response":"4f4b","response_encoding":"hex"}"#,
        )
        .unwrap();
        let MonitorConfig::Udp(config) = parsed else {
            panic!("expected UDP config");
        };
        assert_eq!(config.max_response_bytes, 1024);
        assert!(!config.send_only);
        assert_eq!(
            config.payload_encoding.decode(&config.payload).unwrap(),
            b"Hi\n"
        );
        assert_eq!(
            config
                .response_encoding
                .decode(config.expected_response.as_deref().unwrap())
                .unwrap(),
            b"OK"
        );
        assert_eq!(UdpEncoding::Text.decode("Hi").unwrap(), b"Hi");
        assert!(UdpEncoding::Hex.decode("super-secret").is_err());
    }

    #[test]
    fn udp_validation_requires_an_unambiguous_mode_and_valid_hex() {
        let send_only = UdpMonitorConfig {
            expected_response: None,
            send_only: true,
            ..udp_config()
        };
        Monitor::new(
            "UDP".to_string(),
            MonitorType::Udp,
            MonitorConfig::Udp(send_only),
        )
        .validate()
        .unwrap();

        let cases = [
            (
                UdpMonitorConfig {
                    expected_response: None,
                    ..udp_config()
                },
                "expected_response",
            ),
            (
                UdpMonitorConfig {
                    send_only: true,
                    ..udp_config()
                },
                "expected_response",
            ),
            (
                UdpMonitorConfig {
                    payload: String::new(),
                    ..udp_config()
                },
                "payload",
            ),
            (
                UdpMonitorConfig {
                    payload: "super-secret-payload".to_string(),
                    ..udp_config()
                },
                "payload",
            ),
            (
                UdpMonitorConfig {
                    expected_response: Some(String::new()),
                    ..udp_config()
                },
                "expected_response",
            ),
            (
                UdpMonitorConfig {
                    expected_response: Some("super-secret-response".to_string()),
                    ..udp_config()
                },
                "expected_response",
            ),
            (
                UdpMonitorConfig {
                    max_response_bytes: 0,
                    ..udp_config()
                },
                "max_response_bytes",
            ),
            (
                UdpMonitorConfig {
                    max_response_bytes: 65_508,
                    ..udp_config()
                },
                "max_response_bytes",
            ),
        ];
        for (config, field) in cases {
            let errors = Monitor::new(
                "UDP".to_string(),
                MonitorType::Udp,
                MonitorConfig::Udp(config),
            )
            .validate()
            .unwrap_err();
            assert!(
                errors.iter().any(|error| error.contains(field)),
                "{field}: {errors:?}"
            );
            assert!(!errors.join("; ").contains("super-secret"));
        }
    }

    #[test]
    fn sql_validation_rejects_invalid_fields_without_reflecting_secrets() {
        for (monitor_type, config) in [
            (
                MonitorType::Postgres,
                MonitorConfig::Postgres(SqlMonitorConfig {
                    host: "user:super-secret@example.com".to_string(),
                    port: 0,
                    database: String::new(),
                    username: String::new(),
                    password_env: String::new(),
                    tls: false,
                }),
            ),
            (
                MonitorType::Mysql,
                MonitorConfig::Mysql(SqlMonitorConfig {
                    host: "user:super-secret@example.com".to_string(),
                    port: 0,
                    database: String::new(),
                    username: String::new(),
                    password_env: String::new(),
                    tls: false,
                }),
            ),
        ] {
            let errors = Monitor::new("SQL".to_string(), monitor_type, config)
                .validate()
                .unwrap_err();
            for field in ["host", "port", "database", "username", "password_env"] {
                assert!(
                    errors.iter().any(|error| error.contains(field)),
                    "{field}: {errors:?}"
                );
            }
            assert!(!errors.join("; ").contains("super-secret"));
        }
    }
}
