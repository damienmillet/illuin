//! Versioned, secret-free JSON backup and transactional restore.

use crate::sqlite::{parse_stored_timestamp, serde_err, SqliteStorage};
use anyhow::{anyhow, ensure, Context};
use illuin_core::{
    CheckDetails, Config, GrpcMonitorConfig, HourlyAggregate, IncidentCause, MaintenanceRecurrence,
    MaintenanceState, MaintenanceWindow, Monitor, MonitorConfig, MonitorState, MonitorType,
    NtpMonitorConfig, SqlMonitorConfig, StartTlsProtocol, StatusPage, StatusPageMonitor,
};
use rusqlite::Connection;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use url::Url;
use uuid::Uuid;

pub const BACKUP_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub format_version: u32,
    pub settings: BackupSettings,
    pub monitors: Vec<BackupMonitor>,
    pub maintenance_windows: Vec<MaintenanceWindow>,
    pub maintenance_states: Vec<MaintenanceState>,
    pub status_pages: Vec<BackupStatusPage>,
    pub incidents: Vec<BackupIncident>,
    pub checks: Vec<BackupCheck>,
    pub aggregates: Vec<HourlyAggregate>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BackupSettings {
    pub retention_days: Option<u32>,
    pub reminder_interval_seconds: Option<u64>,
    pub server_host: Option<String>,
    pub server_port: Option<u16>,
}

impl BackupSettings {
    pub fn include_config_defaults(&mut self, config: &Config) {
        if self.retention_days.is_none() {
            self.retention_days = Some(config.database.retention_days);
        }
        if self.reminder_interval_seconds.is_none() {
            self.reminder_interval_seconds = Some(config.reminders.interval_seconds);
        }
        if self.server_host.is_none() {
            self.server_host = Some(config.server.host.clone());
        }
        if self.server_port.is_none() {
            self.server_port = Some(config.server.port);
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.retention_days.is_none_or(|value| value > 0),
            "retention_days must be at least 1"
        );
        ensure!(
            self.reminder_interval_seconds.is_none_or(|value| value > 0),
            "reminder_interval_seconds must be at least 1"
        );
        ensure!(
            self.server_host
                .as_deref()
                .is_none_or(|value| !value.trim().is_empty()),
            "server_host cannot be empty"
        );
        ensure!(
            self.server_port.is_none_or(|value| value != 0),
            "server_port cannot be 0"
        );
        Ok(())
    }

    fn rows(&self) -> Vec<(&'static str, String)> {
        let mut rows = Vec::new();
        if let Some(value) = self.retention_days {
            rows.push(("retention_days", value.to_string()));
        }
        if let Some(value) = self.reminder_interval_seconds {
            rows.push(("reminder_interval_seconds", value.to_string()));
        }
        if let Some(value) = &self.server_host {
            rows.push(("server_host", value.clone()));
        }
        if let Some(value) = self.server_port {
            rows.push(("server_port", value.to_string()));
        }
        rows
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BackupMonitor {
    pub id: Uuid,
    pub name: String,
    pub monitor_type: MonitorType,
    pub config: BackupMonitorConfig,
    pub interval_seconds: u64,
    pub timeout_seconds: u64,
    pub retries: u32,
    pub enabled: bool,
    pub state: MonitorState,
    pub group: Option<String>,
    pub tags: Vec<String>,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackupMonitorConfig {
    Http {
        url: String,
        expected_status: Option<u16>,
        keyword: Option<String>,
        keyword_inverted: bool,
        json_path: Option<String>,
        json_expected: Option<String>,
        follow_redirects: bool,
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
        read_timeout_seconds: u64,
    },
    Icmp {
        host: String,
        packet_count: u32,
        loss_tolerance_percent: u8,
        #[serde(default)]
        jitter_tolerance_ms: Option<u64>,
    },
    Tls {
        host: String,
        port: u16,
        warning_days: u32,
    },
    #[serde(rename = "starttls")]
    StartTls {
        host: String,
        port: u16,
        protocol: StartTlsProtocol,
        server_name: Option<String>,
    },
    Postgres(SqlMonitorConfig),
    Mysql(SqlMonitorConfig),
    Grpc(GrpcMonitorConfig),
    Ntp(NtpMonitorConfig),
    Dns {
        host: String,
        record_type: illuin_core::DnsRecordType,
        expected_value: Option<String>,
        resolver: Option<String>,
    },
    Push {
        grace_seconds: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BackupStatusPage {
    pub page: StatusPage,
    pub associations: Vec<StatusPageMonitor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BackupIncident {
    pub id: Uuid,
    pub monitor_id: Uuid,
    pub state: MonitorState,
    pub cause: IncidentCause,
    pub started_at: jiff::Timestamp,
    pub resolved_at: Option<jiff::Timestamp>,
    pub acknowledged: bool,
    pub notifications_sent: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BackupCheck {
    pub id: i64,
    pub monitor_id: Uuid,
    pub timestamp: jiff::Timestamp,
    pub success: bool,
    pub latency_ms: u64,
    pub cause: Option<IncidentCause>,
    pub details: BackupCheckDetails,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BackupCheckDetails {
    pub dns_ms: Option<u64>,
    pub connect_ms: Option<u64>,
    pub tls_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub state: Option<MonitorState>,
}

fn reject_excluded_fields(value: &Value) -> anyhow::Result<()> {
    const EXCLUDED: &[&str] = &[
        "users",
        "sessions",
        "password",
        "password_hash",
        "basic_auth_user",
        "basic_auth_password",
        "headers",
        "payload",
        "expected_response",
        "token",
        "token_hash",
        "api_tokens",
        "push_tokens",
        "notification_deliveries",
        "credentials",
        "secret",
        "error",
        "message",
        "extra",
    ];
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                ensure!(
                    !EXCLUDED.contains(&key.as_str()),
                    "Excluded or credential-bearing field '{key}' is not allowed in backups"
                );
                reject_excluded_fields(value)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                reject_excluded_fields(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

impl Backup {
    pub fn from_json(input: &str) -> anyhow::Result<Self> {
        let value: Value = serde_json::from_str(input).context("Invalid backup JSON")?;
        reject_excluded_fields(&value)?;
        let version = value
            .get("format_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("Backup format_version is missing or invalid"))?;
        ensure!(
            version == u64::from(BACKUP_FORMAT_VERSION),
            "Unsupported backup format version {version}"
        );
        let backup: Self = serde_json::from_value(value).context("Invalid backup records")?;
        backup.validate()?;
        Ok(backup)
    }

    pub fn to_json(&self) -> anyhow::Result<String> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.format_version == BACKUP_FORMAT_VERSION,
            "Unsupported backup format version {}",
            self.format_version
        );
        self.settings.validate()?;
        let mut monitor_ids = HashSet::new();
        for monitor in &self.monitors {
            ensure!(!monitor.id.is_nil(), "Monitor ID cannot be nil");
            ensure!(
                monitor_ids.insert(monitor.id),
                "Duplicate monitor ID {}",
                monitor.id
            );
            monitor
                .validate()
                .map_err(|error| anyhow!("Invalid monitor {}: {error}", monitor.id))?;
        }

        let mut window_ids = HashSet::new();
        for window in &self.maintenance_windows {
            ensure!(!window.id.is_nil(), "Maintenance window ID cannot be nil");
            ensure!(
                window_ids.insert(window.id),
                "Duplicate maintenance window ID {}",
                window.id
            );
            window.validate().map_err(|errors| {
                anyhow!(
                    "Invalid maintenance window {}: {}",
                    window.id,
                    errors.join("; ")
                )
            })?;
            if let Some(monitor_id) = window.monitor_id {
                ensure!(
                    monitor_ids.contains(&monitor_id),
                    "Maintenance window {} references an unknown monitor",
                    window.id
                );
            }
        }

        let mut maintenance_monitors = HashSet::new();
        for state in &self.maintenance_states {
            ensure!(
                monitor_ids.contains(&state.monitor_id),
                "Maintenance state references an unknown monitor"
            );
            ensure!(
                window_ids.contains(&state.window_id),
                "Maintenance state references an unknown window"
            );
            ensure!(
                maintenance_monitors.insert(state.monitor_id),
                "Duplicate maintenance state for monitor {}",
                state.monitor_id
            );
        }

        let mut page_ids = HashSet::new();
        let mut page_slugs = HashSet::new();
        for backup_page in &self.status_pages {
            let page = &backup_page.page;
            ensure!(!page.id.is_nil(), "Status page ID cannot be nil");
            ensure!(
                page_ids.insert(page.id),
                "Duplicate status page ID {}",
                page.id
            );
            ensure!(
                page_slugs.insert(page.slug.clone()),
                "Duplicate status page slug {}",
                page.slug
            );
            page.validate().map_err(|errors| {
                anyhow!("Invalid status page {}: {}", page.id, errors.join("; "))
            })?;
            let mut associations = HashSet::new();
            let mut orders = HashSet::new();
            for association in &backup_page.associations {
                ensure!(
                    association.status_page_id == page.id,
                    "Status page association has the wrong page ID"
                );
                ensure!(
                    monitor_ids.contains(&association.monitor_id),
                    "Status page {} references an unknown monitor",
                    page.id
                );
                ensure!(
                    associations.insert(association.monitor_id),
                    "Duplicate monitor association on status page {}",
                    page.id
                );
                ensure!(
                    orders.insert(association.display_order),
                    "Duplicate display order on status page {}",
                    page.id
                );
            }
        }

        let mut incident_ids = HashSet::new();
        for incident in &self.incidents {
            ensure!(!incident.id.is_nil(), "Incident ID cannot be nil");
            ensure!(
                incident_ids.insert(incident.id),
                "Duplicate incident ID {}",
                incident.id
            );
            ensure!(
                monitor_ids.contains(&incident.monitor_id),
                "Incident {} references an unknown monitor",
                incident.id
            );
            ensure!(
                incident
                    .resolved_at
                    .is_none_or(|resolved| resolved >= incident.started_at),
                "Incident {} resolves before it starts",
                incident.id
            );
        }

        let mut check_ids = HashSet::new();
        for check in &self.checks {
            ensure!(check.id > 0, "Check ID must be positive");
            ensure!(
                check_ids.insert(check.id),
                "Duplicate check ID {}",
                check.id
            );
            ensure!(
                monitor_ids.contains(&check.monitor_id),
                "Check {} references an unknown monitor",
                check.id
            );
        }

        let mut aggregate_keys = HashSet::new();
        for aggregate in &self.aggregates {
            ensure!(
                monitor_ids.contains(&aggregate.monitor_id),
                "Aggregate references an unknown monitor"
            );
            ensure!(
                aggregate.successful_checks <= aggregate.total_checks,
                "Aggregate successful checks exceed total checks"
            );
            ensure!(
                aggregate.latency_sample_count <= aggregate.successful_checks,
                "Aggregate latency samples exceed successful checks"
            );
            ensure!(
                aggregate.latency_average_ms.is_some() == (aggregate.latency_sample_count > 0),
                "Aggregate latency average and sample count are inconsistent"
            );
            ensure!(
                aggregate_keys.insert((aggregate.monitor_id, aggregate.hour_start.to_string())),
                "Duplicate hourly aggregate"
            );
        }
        Ok(())
    }
}

impl BackupMonitor {
    fn validate(&self) -> Result<(), String> {
        let monitor = self.to_core();
        monitor.validate().map_err(|errors| errors.join("; "))?;
        let matches = matches!(
            (&self.monitor_type, &self.config),
            (MonitorType::Http, BackupMonitorConfig::Http { .. })
                | (MonitorType::Tcp, BackupMonitorConfig::Tcp { .. })
                | (MonitorType::Icmp, BackupMonitorConfig::Icmp { .. })
                | (MonitorType::Tls, BackupMonitorConfig::Tls { .. })
                | (MonitorType::StartTls, BackupMonitorConfig::StartTls { .. })
                | (MonitorType::Postgres, BackupMonitorConfig::Postgres(_))
                | (MonitorType::Mysql, BackupMonitorConfig::Mysql(_))
                | (MonitorType::Grpc, BackupMonitorConfig::Grpc(_))
                | (MonitorType::Ntp, BackupMonitorConfig::Ntp(_))
                | (MonitorType::Dns, BackupMonitorConfig::Dns { .. })
                | (MonitorType::Push, BackupMonitorConfig::Push { .. })
        );
        if !matches {
            return Err("monitor_type and config type do not match".to_string());
        }
        if let BackupMonitorConfig::Http { url, .. } = &self.config {
            validate_sanitized_http_url(url)?;
        }
        Ok(())
    }

    fn to_core(&self) -> Monitor {
        Monitor {
            id: self.id,
            name: self.name.clone(),
            monitor_type: self.monitor_type,
            config: self.config.to_core(),
            interval_seconds: self.interval_seconds,
            timeout_seconds: self.timeout_seconds,
            retries: self.retries,
            enabled: self.enabled,
            group: self.group.clone(),
            tags: self.tags.clone(),
        }
    }
}

impl BackupMonitorConfig {
    fn from_core(config: &MonitorConfig) -> rusqlite::Result<Self> {
        Ok(match config {
            MonitorConfig::Http {
                url,
                expected_status,
                keyword,
                keyword_inverted,
                json_path,
                json_expected,
                follow_redirects,
                version_header,
                version_json_path,
                expected_version,
                ..
            } => Self::Http {
                url: sanitized_http_url(url)?,
                expected_status: *expected_status,
                keyword: keyword.clone(),
                keyword_inverted: *keyword_inverted,
                json_path: json_path.clone(),
                json_expected: json_expected.clone(),
                follow_redirects: *follow_redirects,
                version_header: version_header.clone(),
                version_json_path: version_json_path.clone(),
                expected_version: expected_version.clone(),
            },
            MonitorConfig::Tcp {
                host,
                port,
                banner_expected,
                read_timeout_seconds,
            } => Self::Tcp {
                host: host.clone(),
                port: *port,
                banner_expected: banner_expected.clone(),
                read_timeout_seconds: *read_timeout_seconds,
            },
            MonitorConfig::Icmp {
                host,
                packet_count,
                loss_tolerance_percent,
                jitter_tolerance_ms,
            } => Self::Icmp {
                host: host.clone(),
                packet_count: *packet_count,
                loss_tolerance_percent: *loss_tolerance_percent,
                jitter_tolerance_ms: *jitter_tolerance_ms,
            },
            MonitorConfig::Tls {
                host,
                port,
                warning_days,
            } => Self::Tls {
                host: host.clone(),
                port: *port,
                warning_days: *warning_days,
            },
            MonitorConfig::StartTls {
                host,
                port,
                protocol,
                server_name,
            } => Self::StartTls {
                host: host.clone(),
                port: *port,
                protocol: *protocol,
                server_name: server_name.clone(),
            },
            MonitorConfig::Postgres(config) => Self::Postgres(config.clone()),
            MonitorConfig::Mysql(config) => Self::Mysql(config.clone()),
            MonitorConfig::Grpc(config) => Self::Grpc(config.clone()),
            MonitorConfig::Ntp(config) => Self::Ntp(config.clone()),
            MonitorConfig::Udp(_) => {
                return Err(invalid_data(
                    "UDP monitors are excluded from secret-free JSON backups because payloads may contain credentials; use a protected SQLite file copy",
                ));
            }
            MonitorConfig::Dns {
                host,
                record_type,
                expected_value,
                resolver,
            } => Self::Dns {
                host: host.clone(),
                record_type: *record_type,
                expected_value: expected_value.clone(),
                resolver: resolver.clone(),
            },
            MonitorConfig::Push { grace_seconds } => Self::Push {
                grace_seconds: *grace_seconds,
            },
        })
    }

    fn to_core(&self) -> MonitorConfig {
        match self {
            Self::Http {
                url,
                expected_status,
                keyword,
                keyword_inverted,
                json_path,
                json_expected,
                follow_redirects,
                version_header,
                version_json_path,
                expected_version,
            } => MonitorConfig::Http {
                url: url.clone(),
                expected_status: *expected_status,
                keyword: keyword.clone(),
                keyword_inverted: *keyword_inverted,
                json_path: json_path.clone(),
                json_expected: json_expected.clone(),
                follow_redirects: *follow_redirects,
                basic_auth_user: None,
                basic_auth_password: None,
                headers: Vec::new(),
                version_header: version_header.clone(),
                version_json_path: version_json_path.clone(),
                expected_version: expected_version.clone(),
            },
            Self::Tcp {
                host,
                port,
                banner_expected,
                read_timeout_seconds,
            } => MonitorConfig::Tcp {
                host: host.clone(),
                port: *port,
                banner_expected: banner_expected.clone(),
                read_timeout_seconds: *read_timeout_seconds,
            },
            Self::Icmp {
                host,
                packet_count,
                loss_tolerance_percent,
                jitter_tolerance_ms,
            } => MonitorConfig::Icmp {
                host: host.clone(),
                packet_count: *packet_count,
                loss_tolerance_percent: *loss_tolerance_percent,
                jitter_tolerance_ms: *jitter_tolerance_ms,
            },
            Self::Tls {
                host,
                port,
                warning_days,
            } => MonitorConfig::Tls {
                host: host.clone(),
                port: *port,
                warning_days: *warning_days,
            },
            Self::StartTls {
                host,
                port,
                protocol,
                server_name,
            } => MonitorConfig::StartTls {
                host: host.clone(),
                port: *port,
                protocol: *protocol,
                server_name: server_name.clone(),
            },
            Self::Postgres(config) => MonitorConfig::Postgres(config.clone()),
            Self::Mysql(config) => MonitorConfig::Mysql(config.clone()),
            Self::Grpc(config) => MonitorConfig::Grpc(config.clone()),
            Self::Ntp(config) => MonitorConfig::Ntp(config.clone()),
            Self::Dns {
                host,
                record_type,
                expected_value,
                resolver,
            } => MonitorConfig::Dns {
                host: host.clone(),
                record_type: *record_type,
                expected_value: expected_value.clone(),
                resolver: resolver.clone(),
            },
            Self::Push { grace_seconds } => MonitorConfig::Push {
                grace_seconds: *grace_seconds,
            },
        }
    }
}

impl From<CheckDetails> for BackupCheckDetails {
    fn from(details: CheckDetails) -> Self {
        Self {
            dns_ms: details.dns_ms,
            connect_ms: details.connect_ms,
            tls_ms: details.tls_ms,
            ttfb_ms: details.ttfb_ms,
            state: details.state,
        }
    }
}

impl From<BackupCheckDetails> for CheckDetails {
    fn from(details: BackupCheckDetails) -> Self {
        Self {
            dns_ms: details.dns_ms,
            connect_ms: details.connect_ms,
            tls_ms: details.tls_ms,
            ttfb_ms: details.ttfb_ms,
            state: details.state,
            extra: Default::default(),
        }
    }
}

fn invalid_data(message: impl Into<String>) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message.into(),
    )))
}

fn parse_enum<T: DeserializeOwned>(value: &str) -> rusqlite::Result<T> {
    serde_json::from_value(Value::String(value.to_string())).map_err(serde_err)
}

fn parse_timestamp(value: &str) -> rusqlite::Result<jiff::Timestamp> {
    parse_stored_timestamp(value).map_err(serde_err)
}

fn nonnegative(value: i64) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(serde_err)
}

fn sanitized_http_url(raw: &str) -> rusqlite::Result<String> {
    let mut url = Url::parse(raw).map_err(serde_err)?;
    url.set_username("")
        .map_err(|_| invalid_data("HTTP URL credentials cannot be exported"))?;
    url.set_password(None)
        .map_err(|_| invalid_data("HTTP URL credentials cannot be exported"))?;
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

fn validate_sanitized_http_url(raw: &str) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|error| format!("invalid HTTP URL: {error}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("HTTP URL must use http or https".to_string());
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "backup HTTP URLs cannot contain credentials, query strings, or fragments".to_string(),
        );
    }
    Ok(())
}

impl SqliteStorage {
    pub async fn backup_settings(&self) -> anyhow::Result<BackupSettings> {
        let settings = self
            .conn
            .call(move |conn| Ok(export_settings(conn)?))
            .await?;
        Ok(settings)
    }

    pub async fn export_backup(&self) -> anyhow::Result<Backup> {
        let backup = self
            .conn
            .call(move |conn| Ok(export_connection(conn)?))
            .await?;
        backup.validate()?;
        Ok(backup)
    }

    pub async fn restore_backup(&self, backup: Backup) -> anyhow::Result<()> {
        backup.validate()?;
        self.conn
            .call(move |conn| Ok(restore_connection(conn, &backup)?))
            .await?;
        Ok(())
    }
}

fn export_connection(conn: &mut Connection) -> rusqlite::Result<Backup> {
    let transaction = conn.transaction()?;
    let backup = Backup {
        format_version: BACKUP_FORMAT_VERSION,
        settings: export_settings(&transaction)?,
        monitors: export_monitors(&transaction)?,
        maintenance_windows: export_maintenance_windows(&transaction)?,
        maintenance_states: export_maintenance_states(&transaction)?,
        status_pages: export_status_pages(&transaction)?,
        incidents: export_incidents(&transaction)?,
        checks: export_checks(&transaction)?,
        aggregates: export_aggregates(&transaction)?,
    };
    transaction.commit()?;
    Ok(backup)
}

fn export_settings(conn: &Connection) -> rusqlite::Result<BackupSettings> {
    let mut settings = BackupSettings::default();
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'app_settings')",
        [],
        |row| row.get(0),
    )?;
    if !table_exists {
        return Ok(settings);
    }
    let mut statement = conn.prepare("SELECT key, value FROM app_settings ORDER BY key")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (key, value) = row?;
        match key.as_str() {
            "retention_days" => {
                settings.retention_days = Some(value.parse().map_err(serde_err)?);
            }
            "reminder_interval_seconds" => {
                settings.reminder_interval_seconds = Some(value.parse().map_err(serde_err)?);
            }
            "server_host" => settings.server_host = Some(value),
            "server_port" => settings.server_port = Some(value.parse().map_err(serde_err)?),
            _ => return Err(invalid_data(format!("Unknown app setting '{key}'"))),
        }
    }
    Ok(settings)
}

fn export_monitors(conn: &Connection) -> rusqlite::Result<Vec<BackupMonitor>> {
    let mut statement = conn.prepare(
        "SELECT id, name, monitor_type, config_json, interval_seconds, timeout_seconds, retries, enabled, state, group_name, tags_json, created_at, updated_at FROM monitors ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        let config_json: String = row.get(3)?;
        let config: MonitorConfig = serde_json::from_str(&config_json).map_err(serde_err)?;
        let tags_json: String = row.get(10)?;
        Ok(BackupMonitor {
            id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(serde_err)?,
            name: row.get(1)?,
            monitor_type: parse_enum(&row.get::<_, String>(2)?)?,
            config: BackupMonitorConfig::from_core(&config)?,
            interval_seconds: nonnegative(row.get(4)?)?,
            timeout_seconds: nonnegative(row.get(5)?)?,
            retries: u32::try_from(row.get::<_, i64>(6)?).map_err(serde_err)?,
            enabled: row.get::<_, i64>(7)? != 0,
            state: parse_enum(&row.get::<_, String>(8)?)?,
            group: row.get(9)?,
            tags: serde_json::from_str(&tags_json).map_err(serde_err)?,
            created_at: parse_timestamp(&row.get::<_, String>(11)?)?,
            updated_at: parse_timestamp(&row.get::<_, String>(12)?)?,
        })
    })?;
    rows.collect()
}

fn export_maintenance_windows(conn: &Connection) -> rusqlite::Result<Vec<MaintenanceWindow>> {
    let mut statement = conn.prepare(
        "SELECT id, name, monitor_id, group_name, start, end, recurrence, timezone FROM maintenance_windows ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        let monitor_id: Option<String> = row.get(2)?;
        Ok(MaintenanceWindow {
            id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(serde_err)?,
            name: row.get(1)?,
            monitor_id: monitor_id
                .map(|value| Uuid::parse_str(&value).map_err(serde_err))
                .transpose()?,
            group: row.get(3)?,
            start: parse_timestamp(&row.get::<_, String>(4)?)?,
            end: parse_timestamp(&row.get::<_, String>(5)?)?,
            recurrence: parse_enum::<MaintenanceRecurrence>(&row.get::<_, String>(6)?)?,
            timezone: row.get(7)?,
        })
    })?;
    rows.collect()
}

fn export_maintenance_states(conn: &Connection) -> rusqlite::Result<Vec<MaintenanceState>> {
    let mut statement = conn.prepare(
        "SELECT monitor_id, window_id, previous_state FROM maintenance_states ORDER BY monitor_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(MaintenanceState {
            monitor_id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(serde_err)?,
            window_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(serde_err)?,
            previous_state: parse_enum(&row.get::<_, String>(2)?)?,
        })
    })?;
    rows.collect()
}

fn export_status_pages(conn: &Connection) -> rusqlite::Result<Vec<BackupStatusPage>> {
    let mut statement = conn.prepare(
        "SELECT id, name, slug, description, public, created_at FROM status_pages ORDER BY id",
    )?;
    let pages = statement
        .query_map([], |row| {
            Ok(StatusPage {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(serde_err)?,
                name: row.get(1)?,
                slug: row.get(2)?,
                description: row.get(3)?,
                public: row.get::<_, i64>(4)? != 0,
                created_at: parse_timestamp(&row.get::<_, String>(5)?)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut association_statement = conn.prepare(
        "SELECT status_page_id, monitor_id, display_order FROM status_page_monitors ORDER BY status_page_id, display_order",
    )?;
    let associations = association_statement
        .query_map([], |row| {
            Ok(StatusPageMonitor {
                status_page_id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(serde_err)?,
                monitor_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(serde_err)?,
                display_order: u32::try_from(row.get::<_, i64>(2)?).map_err(serde_err)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(pages
        .into_iter()
        .map(|page| {
            let associations = associations
                .iter()
                .filter(|association| association.status_page_id == page.id)
                .copied()
                .collect();
            BackupStatusPage { page, associations }
        })
        .collect())
}

fn export_incidents(conn: &Connection) -> rusqlite::Result<Vec<BackupIncident>> {
    let mut statement = conn.prepare(
        "SELECT id, monitor_id, state, cause, started_at, resolved_at, acknowledged, notifications_sent FROM incidents ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        let resolved_at: Option<String> = row.get(5)?;
        Ok(BackupIncident {
            id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(serde_err)?,
            monitor_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(serde_err)?,
            state: parse_enum(&row.get::<_, String>(2)?)?,
            cause: parse_enum(&row.get::<_, String>(3)?)?,
            started_at: parse_timestamp(&row.get::<_, String>(4)?)?,
            resolved_at: resolved_at
                .map(|value| parse_timestamp(&value))
                .transpose()?,
            acknowledged: row.get::<_, i64>(6)? != 0,
            notifications_sent: u32::try_from(row.get::<_, i64>(7)?).map_err(serde_err)?,
        })
    })?;
    rows.collect()
}

fn export_checks(conn: &Connection) -> rusqlite::Result<Vec<BackupCheck>> {
    let mut statement = conn.prepare(
        "SELECT id, monitor_id, timestamp, success, latency_ms, cause, details_json FROM checks ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        let cause: Option<String> = row.get(5)?;
        let details_json: String = row.get(6)?;
        let details: CheckDetails = serde_json::from_str(&details_json).map_err(serde_err)?;
        Ok(BackupCheck {
            id: row.get(0)?,
            monitor_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(serde_err)?,
            timestamp: parse_timestamp(&row.get::<_, String>(2)?)?,
            success: row.get::<_, i64>(3)? != 0,
            latency_ms: nonnegative(row.get(4)?)?,
            cause: cause.map(|value| parse_enum(&value)).transpose()?,
            details: details.into(),
        })
    })?;
    rows.collect()
}

fn export_aggregates(conn: &Connection) -> rusqlite::Result<Vec<HourlyAggregate>> {
    let mut statement = conn.prepare(
        "SELECT monitor_id, hour_start, total_checks, successful_checks, downtime_seconds, latency_sample_count, latency_average_ms FROM hourly_aggregates ORDER BY monitor_id, hour_start",
    )?;
    let rows = statement.query_map([], |row| {
        let average: Option<i64> = row.get(6)?;
        Ok(HourlyAggregate {
            monitor_id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(serde_err)?,
            hour_start: parse_timestamp(&row.get::<_, String>(1)?)?,
            total_checks: nonnegative(row.get(2)?)?,
            successful_checks: nonnegative(row.get(3)?)?,
            downtime_seconds: nonnegative(row.get(4)?)?,
            latency_sample_count: nonnegative(row.get(5)?)?,
            latency_average_ms: average.map(nonnegative).transpose()?,
        })
    })?;
    rows.collect()
}

fn restore_connection(conn: &mut Connection, backup: &Backup) -> rusqlite::Result<()> {
    let transaction = conn.transaction()?;
    ensure_empty(&transaction)?;
    for (key, value) in backup.settings.rows() {
        transaction.execute(
            "INSERT INTO app_settings (key, value) VALUES (?1, ?2)",
            rusqlite::params![key, value],
        )?;
    }
    for monitor in &backup.monitors {
        let config_json = serde_json::to_string(&monitor.config).map_err(serde_err)?;
        let tags_json = serde_json::to_string(&monitor.tags).map_err(serde_err)?;
        transaction.execute(
            "INSERT INTO monitors (id, name, monitor_type, config_json, interval_seconds, timeout_seconds, retries, enabled, state, group_name, tags_json, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            rusqlite::params![
                monitor.id.to_string(),
                monitor.name,
                monitor.monitor_type.to_string(),
                config_json,
                monitor.interval_seconds as i64,
                monitor.timeout_seconds as i64,
                monitor.retries as i64,
                if monitor.enabled { 1i64 } else { 0i64 },
                monitor.state.to_string(),
                monitor.group,
                tags_json,
                monitor.created_at.to_string(),
                monitor.updated_at.to_string(),
            ],
        )?;
    }
    for window in &backup.maintenance_windows {
        transaction.execute(
            "INSERT INTO maintenance_windows (id, name, monitor_id, group_name, start, end, recurrence, timezone) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                window.id.to_string(),
                window.name,
                window.monitor_id.map(|id| id.to_string()),
                window.group,
                window.start.to_string(),
                window.end.to_string(),
                window.recurrence.as_str(),
                window.timezone,
            ],
        )?;
    }
    for backup_page in &backup.status_pages {
        let page = &backup_page.page;
        transaction.execute(
            "INSERT INTO status_pages (id, name, slug, description, public, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                page.id.to_string(),
                page.name,
                page.slug,
                page.description,
                if page.public { 1i64 } else { 0i64 },
                page.created_at.to_string(),
            ],
        )?;
        for association in &backup_page.associations {
            transaction.execute(
                "INSERT INTO status_page_monitors (status_page_id, monitor_id, display_order) VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    association.status_page_id.to_string(),
                    association.monitor_id.to_string(),
                    association.display_order,
                ],
            )?;
        }
    }
    for incident in &backup.incidents {
        transaction.execute(
            "INSERT INTO incidents (id, monitor_id, state, cause, message, started_at, resolved_at, acknowledged, notifications_sent) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                incident.id.to_string(),
                incident.monitor_id.to_string(),
                incident.state.to_string(),
                incident.cause.to_string(),
                format!("Restored {} incident", incident.cause),
                incident.started_at.to_string(),
                incident.resolved_at.map(|value| value.to_string()),
                if incident.acknowledged { 1i64 } else { 0i64 },
                incident.notifications_sent as i64,
            ],
        )?;
    }
    for check in &backup.checks {
        let details = CheckDetails::from(check.details.clone());
        let details_json = serde_json::to_string(&details).map_err(serde_err)?;
        transaction.execute(
            "INSERT INTO checks (id, monitor_id, timestamp, success, latency_ms, error, cause, details_json) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)",
            rusqlite::params![
                check.id,
                check.monitor_id.to_string(),
                check.timestamp.to_string(),
                if check.success { 1i64 } else { 0i64 },
                check.latency_ms as i64,
                check.cause.map(|cause| cause.to_string()),
                details_json,
            ],
        )?;
    }
    for aggregate in &backup.aggregates {
        transaction.execute(
            "INSERT INTO hourly_aggregates (monitor_id, hour_start, total_checks, successful_checks, downtime_seconds, latency_sample_count, latency_average_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                aggregate.monitor_id.to_string(),
                aggregate.hour_start.to_string(),
                aggregate.total_checks as i64,
                aggregate.successful_checks as i64,
                aggregate.downtime_seconds as i64,
                aggregate.latency_sample_count as i64,
                aggregate.latency_average_ms.map(|value| value as i64),
            ],
        )?;
    }
    for state in &backup.maintenance_states {
        transaction.execute(
            "INSERT INTO maintenance_states (monitor_id, window_id, previous_state) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                state.monitor_id.to_string(),
                state.window_id.to_string(),
                state.previous_state.to_string(),
            ],
        )?;
    }
    transaction.commit()?;
    Ok(())
}

fn ensure_empty(conn: &Connection) -> rusqlite::Result<()> {
    const TABLES: &[&str] = &[
        "monitors",
        "checks",
        "incidents",
        "status_pages",
        "status_page_monitors",
        "maintenance_windows",
        "maintenance_states",
        "hourly_aggregates",
        "notification_deliveries",
        "users",
        "sessions",
        "api_tokens",
        "push_tokens",
        "app_settings",
    ];
    for table in TABLES {
        let count: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })?;
        if count != 0 {
            return Err(invalid_data(format!(
                "Restore target is not empty: table {table} contains {count} row(s)"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApiTokenRecord, ApiTokenScope, Storage};
    use illuin_core::{CheckResult, Incident, Monitor, MonitorConfig, MonitorType, User, UserRole};

    const MONITOR_ID: &str = "10000000-0000-0000-0000-000000000001";
    const INCIDENT_ID: &str = "10000000-0000-0000-0000-000000000002";
    const PAGE_ID: &str = "10000000-0000-0000-0000-000000000003";
    const WINDOW_ID: &str = "10000000-0000-0000-0000-000000000004";

    fn id(value: &str) -> Uuid {
        Uuid::parse_str(value).unwrap()
    }

    fn timestamp(value: &str) -> jiff::Timestamp {
        value.parse().unwrap()
    }

    async fn execute(storage: &SqliteStorage, sql: String) {
        storage
            .conn
            .call(move |conn| {
                conn.execute_batch(&sql)?;
                Ok(())
            })
            .await
            .unwrap();
    }

    async fn source() -> (SqliteStorage, Backup) {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor_id = id(MONITOR_ID);
        let monitor = Monitor {
            id: monitor_id,
            name: "Website".to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url: "https://user:url-password@example.com/path?token=url-secret#fragment"
                    .to_string(),
                expected_status: Some(200),
                keyword: Some("ok".to_string()),
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: Some("basic-user".to_string()),
                basic_auth_password: Some("basic-password".to_string()),
                headers: vec![(
                    "Authorization".to_string(),
                    "Bearer header-secret".to_string(),
                )],
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 10,
            retries: 2,
            enabled: true,
            group: Some("production".to_string()),
            tags: vec!["eu".to_string()],
        };
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_monitor_state(monitor_id, MonitorState::Down)
            .await
            .unwrap();
        execute(&storage, format!(
            "UPDATE monitors SET created_at = '2024-01-01T00:00:00Z', updated_at = '2024-01-02T00:00:00Z' WHERE id = '{MONITOR_ID}'"
        )).await;

        let mut details = CheckDetails {
            dns_ms: Some(1),
            connect_ms: Some(2),
            tls_ms: Some(3),
            ttfb_ms: Some(4),
            state: Some(MonitorState::Down),
            extra: Default::default(),
        };
        details
            .extra
            .insert("private".to_string(), "details-secret".to_string());
        storage
            .record_check(&CheckResult {
                monitor_id,
                timestamp: timestamp("2024-01-03T00:00:00Z"),
                success: false,
                latency_ms: 42,
                error: Some("check-error-secret".to_string()),
                cause: Some(IncidentCause::Timeout),
                details,
            })
            .await
            .unwrap();

        storage
            .create_incident(&Incident {
                id: id(INCIDENT_ID),
                monitor_id,
                state: MonitorState::Down,
                cause: IncidentCause::Timeout,
                message: "incident-message-secret".to_string(),
                started_at: timestamp("2024-01-03T00:00:00Z"),
                resolved_at: Some(timestamp("2024-01-03T01:00:00Z")),
                acknowledged: true,
                notifications_sent: 2,
            })
            .await
            .unwrap();

        let page = StatusPage {
            id: id(PAGE_ID),
            name: "Public status".to_string(),
            slug: "public-status".to_string(),
            description: Some("Service status".to_string()),
            public: true,
            created_at: timestamp("2024-01-01T00:00:00Z"),
        };
        let association = StatusPageMonitor {
            status_page_id: page.id,
            monitor_id,
            display_order: 7,
        };
        storage
            .create_status_page(&page, &[association])
            .await
            .unwrap();

        let window = MaintenanceWindow {
            id: id(WINDOW_ID),
            name: "Deploy".to_string(),
            monitor_id: Some(monitor_id),
            group: None,
            start: timestamp("2024-02-01T00:00:00Z"),
            end: timestamp("2024-02-01T01:00:00Z"),
            recurrence: MaintenanceRecurrence::None,
            timezone: "UTC".to_string(),
        };
        storage.create_maintenance_window(&window).await.unwrap();
        storage
            .create_maintenance_state(&MaintenanceState {
                monitor_id,
                window_id: window.id,
                previous_state: MonitorState::Down,
            })
            .await
            .unwrap();
        execute(&storage, format!(
            "INSERT INTO hourly_aggregates (monitor_id, hour_start, total_checks, successful_checks, downtime_seconds, latency_sample_count, latency_average_ms) VALUES ('{MONITOR_ID}', '2024-01-03T00:00:00Z', 4, 3, 60, 3, 20)"
        )).await;
        execute(
            &storage,
            "
            INSERT INTO app_settings (key, value) VALUES
                ('retention_days', '42'),
                ('reminder_interval_seconds', '123'),
                ('server_host', '127.0.0.2'),
                ('server_port', '9090')
        "
            .to_string(),
        )
        .await;

        let user = User::new(
            "owner".to_string(),
            "password-hash-secret".to_string(),
            UserRole::Owner,
        );
        storage.create_user(&user).await.unwrap();
        storage
            .create_session(
                "session-hash-secret",
                user.id,
                timestamp("2099-01-01T00:00:00Z"),
            )
            .await
            .unwrap();
        storage
            .create_api_token(&ApiTokenRecord {
                id: Uuid::new_v4(),
                name: "secret".to_string(),
                token_hash: "api-token-hash-secret".to_string(),
                scope: ApiTokenScope::Write,
                created_at: timestamp("2024-01-01T00:00:00Z"),
                revoked_at: None,
            })
            .await
            .unwrap();
        storage
            .set_push_token(
                monitor_id,
                "push-token-hash-secret",
                timestamp("2024-01-01T00:00:00Z"),
            )
            .await
            .unwrap();

        let backup = storage.export_backup().await.unwrap();
        (storage, backup)
    }

    #[tokio::test]
    async fn round_trip_preserves_supported_state_and_excludes_secrets() {
        let (_source, backup) = source().await;
        let json = backup.to_json().unwrap();
        for secret in [
            "url-password",
            "url-secret",
            "basic-user",
            "basic-password",
            "header-secret",
            "check-error-secret",
            "details-secret",
            "incident-message-secret",
            "password-hash-secret",
            "session-hash-secret",
            "api-token-hash-secret",
            "push-token-hash-secret",
        ] {
            assert!(!json.contains(secret), "export leaked {secret}: {json}");
        }
        for field in [
            "basic_auth",
            "headers",
            "sessions",
            "api_tokens",
            "push_tokens",
            "password_hash",
            "message",
            "error",
            "extra",
        ] {
            assert!(
                !json.contains(field),
                "export contained excluded field {field}: {json}"
            );
        }

        let restored = SqliteStorage::new_in_memory().await.unwrap();
        restored.migrate().await.unwrap();
        restored.restore_backup(backup.clone()).await.unwrap();
        let monitor_id = id(MONITOR_ID);
        let monitors = restored.list_monitors().await.unwrap();
        assert_eq!(monitors.len(), 1);
        assert_eq!(monitors[0].id, monitor_id);
        assert_eq!(monitors[0].group.as_deref(), Some("production"));
        assert_eq!(
            restored.get_monitor_state(monitor_id).await.unwrap(),
            Some(MonitorState::Down)
        );
        let MonitorConfig::Http {
            url,
            basic_auth_user,
            basic_auth_password,
            headers,
            ..
        } = &monitors[0].config
        else {
            panic!("expected HTTP monitor");
        };
        assert!(!url.contains("user"));
        assert!(!url.contains("token"));
        assert!(basic_auth_user.is_none());
        assert!(basic_auth_password.is_none());
        assert!(headers.is_empty());

        let checks = restored.get_checks(monitor_id, 10).await.unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].timestamp, timestamp("2024-01-03T00:00:00Z"));
        assert_eq!(checks[0].latency_ms, 42);
        assert_eq!(checks[0].cause, Some(IncidentCause::Timeout));
        assert_eq!(checks[0].details.dns_ms, Some(1));
        assert!(checks[0].error.is_none());
        assert!(checks[0].details.extra.is_empty());
        let incidents = restored.list_incidents(monitor_id).await.unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].id, id(INCIDENT_ID));
        assert_eq!(incidents[0].started_at, timestamp("2024-01-03T00:00:00Z"));
        assert_eq!(
            incidents[0].resolved_at,
            Some(timestamp("2024-01-03T01:00:00Z"))
        );
        assert!(incidents[0].acknowledged);
        assert_eq!(incidents[0].notifications_sent, 2);
        assert!(!incidents[0].message.contains("secret"));
        assert_eq!(
            restored.list_status_pages().await.unwrap()[0].id,
            id(PAGE_ID)
        );
        assert_eq!(
            restored
                .list_status_page_monitors(id(PAGE_ID))
                .await
                .unwrap()[0]
                .display_order,
            7
        );
        assert_eq!(
            restored.list_maintenance_windows().await.unwrap()[0].id,
            id(WINDOW_ID)
        );
        assert_eq!(restored.list_maintenance_states().await.unwrap().len(), 1);
        assert_eq!(
            restored
                .list_hourly_aggregates(monitor_id)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(restored.backup_settings().await.unwrap(), backup.settings);
        assert_eq!(restored.export_backup().await.unwrap(), backup);

        let config_json = restored
            .conn
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT config_json FROM monitors WHERE id = ?1",
                    rusqlite::params![MONITOR_ID],
                    |row| row.get::<_, String>(0),
                )?)
            })
            .await
            .unwrap();
        assert!(!config_json.contains("password"));
        assert!(!config_json.contains("headers"));
        assert!(!config_json.contains("secret"));
    }

    #[tokio::test]
    async fn invalid_versions_records_and_non_empty_targets_are_rejected_without_writes() {
        let (_source, backup) = source().await;
        assert!(Backup::from_json("not json").is_err());
        let mut unsupported = serde_json::to_value(&backup).unwrap();
        unsupported["format_version"] = Value::from(999);
        assert!(Backup::from_json(&unsupported.to_string()).is_err());
        let mut invalid_settings = backup.clone();
        invalid_settings.settings.retention_days = Some(0);
        assert!(invalid_settings.validate().is_err());
        let mut with_secret = serde_json::to_value(&backup).unwrap();
        with_secret["users"] = Value::Array(Vec::new());
        assert!(Backup::from_json(&with_secret.to_string()).is_err());
        let mut nested_secret = serde_json::to_value(&backup).unwrap();
        nested_secret["maintenance_windows"][0]["password_hash"] = Value::from("secret");
        assert!(Backup::from_json(&nested_secret.to_string()).is_err());
        let mut bad_reference = backup.clone();
        bad_reference.checks[0].monitor_id = Uuid::new_v4();
        let empty = SqliteStorage::new_in_memory().await.unwrap();
        empty.migrate().await.unwrap();
        assert!(empty.restore_backup(bad_reference).await.is_err());
        assert!(empty.list_monitors().await.unwrap().is_empty());
        assert!(empty
            .get_checks(id(MONITOR_ID), 10)
            .await
            .unwrap()
            .is_empty());

        let non_empty = SqliteStorage::new_in_memory().await.unwrap();
        non_empty.migrate().await.unwrap();
        let existing = Monitor::new(
            "Existing".to_string(),
            MonitorType::Push,
            MonitorConfig::Push { grace_seconds: 30 },
        );
        non_empty.create_monitor(&existing).await.unwrap();
        assert!(non_empty.restore_backup(backup).await.is_err());
        assert_eq!(non_empty.list_monitors().await.unwrap().len(), 1);
        assert_eq!(non_empty.list_monitors().await.unwrap()[0].id, existing.id);
    }

    #[tokio::test]
    async fn export_supports_databases_before_the_settings_migration() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        for migration in &crate::migrations::MIGRATIONS[..8] {
            execute(&storage, (*migration).to_string()).await;
        }
        let backup = storage.export_backup().await.unwrap();
        assert_eq!(backup.settings, BackupSettings::default());
    }

    #[tokio::test]
    async fn icmp_backup_preserves_jitter_and_accepts_legacy_documents() {
        let backup = |jitter_tolerance_ms| Backup {
            format_version: BACKUP_FORMAT_VERSION,
            settings: BackupSettings::default(),
            monitors: vec![BackupMonitor {
                id: id(MONITOR_ID),
                name: "Gateway".to_string(),
                monitor_type: MonitorType::Icmp,
                config: BackupMonitorConfig::Icmp {
                    host: "192.0.2.1".to_string(),
                    packet_count: 3,
                    loss_tolerance_percent: 30,
                    jitter_tolerance_ms,
                },
                interval_seconds: 60,
                timeout_seconds: 30,
                retries: 3,
                enabled: true,
                state: MonitorState::Up,
                group: None,
                tags: Vec::new(),
                created_at: timestamp("2024-01-01T00:00:00Z"),
                updated_at: timestamp("2024-01-01T00:00:00Z"),
            }],
            maintenance_windows: Vec::new(),
            maintenance_states: Vec::new(),
            status_pages: Vec::new(),
            incidents: Vec::new(),
            checks: Vec::new(),
            aggregates: Vec::new(),
        };

        let mut legacy_json = serde_json::to_value(backup(None)).unwrap();
        legacy_json["monitors"][0]["config"]
            .as_object_mut()
            .unwrap()
            .remove("jitter_tolerance_ms");
        let legacy = Backup::from_json(&legacy_json.to_string()).unwrap();
        legacy.validate().unwrap();
        let restored = SqliteStorage::new_in_memory().await.unwrap();
        restored.migrate().await.unwrap();
        restored.restore_backup(legacy).await.unwrap();
        let monitors = restored.list_monitors().await.unwrap();
        assert_eq!(monitors.len(), 1);
        match &monitors[0].config {
            MonitorConfig::Icmp {
                jitter_tolerance_ms,
                ..
            } => assert_eq!(*jitter_tolerance_ms, None),
            _ => panic!("expected ICMP monitor"),
        }

        let current = backup(Some(25));
        let decoded = Backup::from_json(&current.to_json().unwrap()).unwrap();
        decoded.validate().unwrap();
        assert_eq!(decoded, current);
        let restored = SqliteStorage::new_in_memory().await.unwrap();
        restored.migrate().await.unwrap();
        restored.restore_backup(decoded).await.unwrap();
        let monitors = restored.list_monitors().await.unwrap();
        assert_eq!(monitors.len(), 1);
        match &monitors[0].config {
            MonitorConfig::Icmp {
                jitter_tolerance_ms,
                ..
            } => assert_eq!(*jitter_tolerance_ms, Some(25)),
            _ => panic!("expected ICMP monitor"),
        }
    }

    #[tokio::test]
    async fn starttls_backup_round_trip_preserves_protocol_and_server_name() {
        let current = Backup {
            format_version: BACKUP_FORMAT_VERSION,
            settings: BackupSettings::default(),
            monitors: vec![BackupMonitor {
                id: id(MONITOR_ID),
                name: "Submission".to_string(),
                monitor_type: MonitorType::StartTls,
                config: BackupMonitorConfig::StartTls {
                    host: "127.0.0.1".to_string(),
                    port: 587,
                    protocol: StartTlsProtocol::Smtp,
                    server_name: Some("localhost".to_string()),
                },
                interval_seconds: 60,
                timeout_seconds: 10,
                retries: 2,
                enabled: true,
                state: MonitorState::Up,
                group: None,
                tags: Vec::new(),
                created_at: timestamp("2024-01-01T00:00:00Z"),
                updated_at: timestamp("2024-01-01T00:00:00Z"),
            }],
            maintenance_windows: Vec::new(),
            maintenance_states: Vec::new(),
            status_pages: Vec::new(),
            incidents: Vec::new(),
            checks: Vec::new(),
            aggregates: Vec::new(),
        };

        let json = current.to_json().unwrap();
        assert!(json.contains("\"type\": \"starttls\""));
        let decoded = Backup::from_json(&json).unwrap();
        assert_eq!(decoded, current);
        let restored = SqliteStorage::new_in_memory().await.unwrap();
        restored.migrate().await.unwrap();
        restored.restore_backup(decoded).await.unwrap();

        let monitors = restored.list_monitors().await.unwrap();
        assert_eq!(monitors.len(), 1);
        assert_eq!(monitors[0].monitor_type, MonitorType::StartTls);
        match &monitors[0].config {
            MonitorConfig::StartTls {
                host,
                port,
                protocol,
                server_name,
            } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(*port, 587);
                assert_eq!(*protocol, StartTlsProtocol::Smtp);
                assert_eq!(server_name.as_deref(), Some("localhost"));
            }
            _ => panic!("expected STARTTLS monitor"),
        }

        let exported = restored.export_backup().await.unwrap();
        assert!(matches!(
            exported.monitors[0].config,
            BackupMonitorConfig::StartTls { .. }
        ));
    }

    #[test]
    fn http_version_backup_round_trip_preserves_extractor_and_expected_version() {
        for (header, path) in [
            (Some("X-Service-Version".to_string()), None),
            (None, Some("service.build.version".to_string())),
        ] {
            let core = MonitorConfig::Http {
                url: "https://example.com/health".to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: None,
                basic_auth_password: None,
                headers: Vec::new(),
                version_header: header.clone(),
                version_json_path: path.clone(),
                expected_version: Some("1.2.3".to_string()),
            };
            let backup = BackupMonitorConfig::from_core(&core).unwrap();
            let json = serde_json::to_string(&backup).unwrap();
            let decoded: BackupMonitorConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, backup);
            match decoded.to_core() {
                MonitorConfig::Http {
                    version_header,
                    version_json_path,
                    expected_version,
                    ..
                } => {
                    assert_eq!(version_header, header);
                    assert_eq!(version_json_path, path);
                    assert_eq!(expected_version.as_deref(), Some("1.2.3"));
                }
                _ => panic!("expected HTTP config"),
            }
        }
    }

    #[test]
    fn grpc_backup_round_trip_preserves_optional_service_and_tls() {
        for config in [
            GrpcMonitorConfig {
                host: "127.0.0.1".to_string(),
                port: 50051,
                service: String::new(),
                tls: false,
            },
            GrpcMonitorConfig {
                host: "grpc.internal".to_string(),
                port: 443,
                service: "example.health".to_string(),
                tls: true,
            },
        ] {
            let core = MonitorConfig::Grpc(config.clone());
            let backup = BackupMonitorConfig::from_core(&core).unwrap();
            let json = serde_json::to_string(&backup).unwrap();
            let decoded: BackupMonitorConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, backup);
            match decoded.to_core() {
                MonitorConfig::Grpc(restored) => assert_eq!(restored, config),
                _ => panic!("expected gRPC config"),
            }
        }
    }

    #[test]
    fn ntp_backup_round_trip_preserves_threshold_and_defaults() {
        for config in [
            illuin_core::NtpMonitorConfig {
                host: "127.0.0.1".to_string(),
                port: 123,
                max_offset_ms: 100.0,
            },
            illuin_core::NtpMonitorConfig {
                host: "ntp.internal".to_string(),
                port: 1123,
                max_offset_ms: 25.5,
            },
        ] {
            let core = MonitorConfig::Ntp(config.clone());
            let backup = BackupMonitorConfig::from_core(&core).unwrap();
            let json = serde_json::to_string(&backup).unwrap();
            let decoded: BackupMonitorConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, backup);
            match decoded.to_core() {
                MonitorConfig::Ntp(restored) => assert_eq!(restored, config),
                _ => panic!("expected NTP config"),
            }
        }
    }

    #[tokio::test]
    async fn udp_payloads_are_rejected_from_secret_free_backups_without_echo() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = Monitor {
            id: id(MONITOR_ID),
            name: "UDP health".to_string(),
            monitor_type: MonitorType::Udp,
            config: MonitorConfig::Udp(illuin_core::UdpMonitorConfig {
                host: "127.0.0.1".to_string(),
                port: 9000,
                payload: "super-secret-payload".to_string(),
                payload_encoding: illuin_core::UdpEncoding::Text,
                expected_response: Some("super-secret-response".to_string()),
                response_encoding: illuin_core::UdpEncoding::Text,
                max_response_bytes: 1024,
                send_only: false,
            }),
            interval_seconds: 60,
            timeout_seconds: 2,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        };
        storage.create_monitor(&monitor).await.unwrap();
        let error = storage.export_backup().await.unwrap_err();
        assert!(error.to_string().contains("UDP monitors are excluded"));
        assert!(!format!("{error:?}").contains("super-secret"));

        let error = Backup::from_json(r#"{"payload":"super-secret"}"#).unwrap_err();
        assert!(error.to_string().contains("payload"));
        assert!(!error.to_string().contains("super-secret"));
        let error = Backup::from_json(r#"{"expected_response":"super-secret"}"#).unwrap_err();
        assert!(error.to_string().contains("expected_response"));
        assert!(!error.to_string().contains("super-secret"));
    }

    #[tokio::test]
    async fn sql_backup_round_trip_preserves_environment_names_without_secret_values() {
        std::env::set_var("ILLUIN_TEST_DB_PASSWORD", "super-secret");
        let sql_config = |port| SqlMonitorConfig {
            host: "127.0.0.1".to_string(),
            port,
            database: "app".to_string(),
            username: "monitor".to_string(),
            password_env: "ILLUIN_TEST_DB_PASSWORD".to_string(),
            tls: true,
        };
        for (monitor_type, config) in [
            (
                MonitorType::Postgres,
                BackupMonitorConfig::Postgres(sql_config(5432)),
            ),
            (
                MonitorType::Mysql,
                BackupMonitorConfig::Mysql(sql_config(3306)),
            ),
        ] {
            let current = Backup {
                format_version: BACKUP_FORMAT_VERSION,
                settings: BackupSettings::default(),
                monitors: vec![BackupMonitor {
                    id: id(MONITOR_ID),
                    name: "SQL health".to_string(),
                    monitor_type,
                    config: config.clone(),
                    interval_seconds: 60,
                    timeout_seconds: 10,
                    retries: 2,
                    enabled: true,
                    state: MonitorState::Up,
                    group: None,
                    tags: Vec::new(),
                    created_at: timestamp("2024-01-01T00:00:00Z"),
                    updated_at: timestamp("2024-01-01T00:00:00Z"),
                }],
                maintenance_windows: Vec::new(),
                maintenance_states: Vec::new(),
                status_pages: Vec::new(),
                incidents: Vec::new(),
                checks: Vec::new(),
                aggregates: Vec::new(),
            };

            let json = current.to_json().unwrap();
            assert!(json.contains("password_env"));
            assert!(!json.contains("\"password\""));
            assert!(!json.contains("super-secret"));
            let decoded = Backup::from_json(&json).unwrap();
            assert_eq!(decoded, current);
            let restored = SqliteStorage::new_in_memory().await.unwrap();
            restored.migrate().await.unwrap();
            restored.restore_backup(decoded).await.unwrap();

            let monitors = restored.list_monitors().await.unwrap();
            assert_eq!(monitors.len(), 1);
            assert_eq!(monitors[0].monitor_type, monitor_type);
            match &monitors[0].config {
                MonitorConfig::Postgres(config) | MonitorConfig::Mysql(config) => {
                    assert_eq!(config.database, "app");
                    assert_eq!(config.username, "monitor");
                    assert_eq!(config.password_env, "ILLUIN_TEST_DB_PASSWORD");
                    assert!(config.tls);
                }
                _ => panic!("expected SQL monitor"),
            }
            let exported = restored.export_backup().await.unwrap();
            assert_eq!(exported.monitors[0].config, config);
            assert!(!exported.to_json().unwrap().contains("super-secret"));
        }
        std::env::remove_var("ILLUIN_TEST_DB_PASSWORD");
    }

    #[test]
    fn credential_bearing_urls_are_rejected_on_restore() {
        let mut backup = Backup {
            format_version: BACKUP_FORMAT_VERSION,
            settings: BackupSettings::default(),
            monitors: Vec::new(),
            maintenance_windows: Vec::new(),
            maintenance_states: Vec::new(),
            status_pages: Vec::new(),
            incidents: Vec::new(),
            checks: Vec::new(),
            aggregates: Vec::new(),
        };
        backup.monitors.push(BackupMonitor {
            id: id(MONITOR_ID),
            name: "Website".to_string(),
            monitor_type: MonitorType::Http,
            config: BackupMonitorConfig::Http {
                url: "https://user:password@example.com/?token=secret".to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 10,
            retries: 1,
            enabled: true,
            state: MonitorState::Up,
            group: None,
            tags: Vec::new(),
            created_at: timestamp("2024-01-01T00:00:00Z"),
            updated_at: timestamp("2024-01-01T00:00:00Z"),
        });
        assert!(backup.validate().is_err());
    }
}
