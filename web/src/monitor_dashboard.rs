use crate::{
    auth::{escape_html, AuthContext},
    dashboard::auth_bar,
    runtime::MonitorInMaintenance,
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    Extension,
};
use illuin_core::{
    DnsRecordType, GrpcMonitorConfig, Monitor, MonitorConfig, MonitorState, MonitorType,
    NtpMonitorConfig, SqlMonitorConfig, StartTlsProtocol, UdpEncoding, UdpMonitorConfig,
};
use serde::Deserialize;
use std::collections::HashMap;
use uuid::Uuid;

const SUPPORTED_TYPES: [MonitorType; 12] = [
    MonitorType::Http,
    MonitorType::Tcp,
    MonitorType::Icmp,
    MonitorType::Tls,
    MonitorType::StartTls,
    MonitorType::Postgres,
    MonitorType::Mysql,
    MonitorType::Udp,
    MonitorType::Grpc,
    MonitorType::Ntp,
    MonitorType::Dns,
    MonitorType::Push,
];

#[derive(Clone, Default)]
struct FormValues {
    values: HashMap<String, Vec<String>>,
}

impl FormValues {
    fn parse(body: &Bytes) -> Self {
        let mut values = Self::default();
        for (key, value) in url::form_urlencoded::parse(body) {
            values
                .values
                .entry(key.into_owned())
                .or_default()
                .push(value.into_owned());
        }
        values
    }

    fn get(&self, key: &str) -> &str {
        self.values
            .get(key)
            .and_then(|values| values.first())
            .map(String::as_str)
            .unwrap_or("")
    }

    fn optional(&self, key: &str) -> Option<String> {
        let value = self.get(key).trim();
        (!value.is_empty()).then(|| value.to_string())
    }

    fn required(&self, key: &str) -> Result<String, String> {
        self.optional(key)
            .ok_or_else(|| format!("{key} is required"))
    }

    fn parse_or<T: std::str::FromStr>(&self, key: &str, default: T) -> Result<T, String> {
        match self.optional(key) {
            Some(value) => value
                .parse()
                .map_err(|_| format!("{key} must be a valid number")),
            None => Ok(default),
        }
    }

    fn parse_optional<T: std::str::FromStr>(&self, key: &str) -> Result<Option<T>, String> {
        self.optional(key)
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| format!("{key} must be a valid number"))
            })
            .transpose()
    }

    fn checked(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    fn insert(&mut self, key: &str, value: impl Into<String>) {
        self.values.insert(key.to_string(), vec![value.into()]);
    }

    fn defaults(monitor_type: MonitorType) -> Self {
        let mut values = Self::default();
        values.insert("type", monitor_type.to_string());
        values.insert("name", "");
        values.insert("interval_seconds", "60");
        values.insert("timeout_seconds", "30");
        values.insert("retries", "3");
        values.insert("enabled", "on");
        values.insert("group", "");
        values.insert("tags", "");
        match monitor_type {
            MonitorType::Http => {
                values.insert("url", "");
                values.insert("expected_status", "200");
                values.insert("keyword", "");
                values.insert("json_path", "");
                values.insert("json_expected", "");
                values.insert("follow_redirects", "on");
                values.insert("basic_auth_user", "");
                values.insert("basic_auth_password", "");
                values.insert("headers", "");
                values.insert("version_header", "");
                values.insert("version_json_path", "");
                values.insert("expected_version", "");
            }
            MonitorType::Tcp => {
                values.insert("host", "");
                values.insert("port", "80");
                values.insert("banner_expected", "");
                values.insert("read_timeout_seconds", "5");
            }
            MonitorType::Icmp => {
                values.insert("host", "");
                values.insert("packet_count", "3");
                values.insert("loss_tolerance_percent", "0");
                values.insert("jitter_tolerance_ms", "");
            }
            MonitorType::Tls => {
                values.insert("host", "");
                values.insert("port", "443");
                values.insert("warning_days", "21");
            }
            MonitorType::StartTls => {
                values.insert("host", "");
                values.insert("port", "587");
                values.insert("protocol", "smtp");
                values.insert("server_name", "");
            }
            MonitorType::Postgres | MonitorType::Mysql => {
                values.insert("host", "");
                values.insert(
                    "port",
                    if monitor_type == MonitorType::Postgres {
                        "5432"
                    } else {
                        "3306"
                    },
                );
                values.insert("database", "");
                values.insert("username", "");
                values.insert("password_env", "");
            }
            MonitorType::Udp => {
                values.insert("host", "");
                values.insert("port", "9000");
                values.insert("payload", "");
                values.insert("payload_encoding", "text");
                values.insert("expected_response", "");
                values.insert("response_encoding", "text");
                values.insert("max_response_bytes", "1024");
            }
            MonitorType::Grpc => {
                values.insert("host", "");
                values.insert("port", "50051");
                values.insert("service", "");
            }
            MonitorType::Ntp => {
                values.insert("host", "");
                values.insert("port", "123");
                values.insert("max_offset_ms", "100");
            }
            MonitorType::Dns => {
                values.insert("host", "");
                values.insert("record_type", "A");
                values.insert("expected_value", "");
                values.insert("resolver", "");
            }
            MonitorType::Push => {
                values.insert("grace_seconds", "30");
            }
        }
        values
    }

    fn from_monitor(monitor: &Monitor) -> Self {
        let mut values = Self::default();
        values.insert("type", monitor.monitor_type.to_string());
        values.insert("name", monitor.name.clone());
        values.insert("interval_seconds", monitor.interval_seconds.to_string());
        values.insert("timeout_seconds", monitor.timeout_seconds.to_string());
        values.insert("retries", monitor.retries.to_string());
        if monitor.enabled {
            values.insert("enabled", "on");
        }
        values.insert("group", monitor.group.clone().unwrap_or_default());
        values.insert("tags", monitor.tags.join(", "));
        match &monitor.config {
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
            } => {
                values.insert(
                    "url",
                    if url_safe_to_display(url) {
                        url.clone()
                    } else {
                        String::new()
                    },
                );
                values.insert(
                    "expected_status",
                    expected_status
                        .map(|status| status.to_string())
                        .unwrap_or_default(),
                );
                values.insert("keyword", keyword.clone().unwrap_or_default());
                if *keyword_inverted {
                    values.insert("keyword_inverted", "on");
                }
                values.insert("json_path", json_path.clone().unwrap_or_default());
                values.insert("json_expected", json_expected.clone().unwrap_or_default());
                if *follow_redirects {
                    values.insert("follow_redirects", "on");
                }
                values.insert("basic_auth_user", "");
                values.insert("basic_auth_password", "");
                values.insert("headers", "");
                values.insert("version_header", version_header.clone().unwrap_or_default());
                values.insert(
                    "version_json_path",
                    version_json_path.clone().unwrap_or_default(),
                );
                values.insert(
                    "expected_version",
                    expected_version.clone().unwrap_or_default(),
                );
            }
            MonitorConfig::Tcp {
                host,
                port,
                banner_expected,
                read_timeout_seconds,
            } => {
                values.insert("host", host.clone());
                values.insert("port", port.to_string());
                values.insert(
                    "banner_expected",
                    banner_expected.clone().unwrap_or_default(),
                );
                values.insert("read_timeout_seconds", read_timeout_seconds.to_string());
            }
            MonitorConfig::Icmp {
                host,
                packet_count,
                loss_tolerance_percent,
                jitter_tolerance_ms,
            } => {
                values.insert("host", host.clone());
                values.insert("packet_count", packet_count.to_string());
                values.insert("loss_tolerance_percent", loss_tolerance_percent.to_string());
                values.insert(
                    "jitter_tolerance_ms",
                    jitter_tolerance_ms
                        .map(|value| value.to_string())
                        .unwrap_or_default(),
                );
            }
            MonitorConfig::Tls {
                host,
                port,
                warning_days,
            } => {
                values.insert("host", host.clone());
                values.insert("port", port.to_string());
                values.insert("warning_days", warning_days.to_string());
            }
            MonitorConfig::StartTls {
                host,
                port,
                protocol,
                server_name,
            } => {
                values.insert("host", host.clone());
                values.insert("port", port.to_string());
                values.insert("protocol", protocol.as_str());
                values.insert("server_name", server_name.clone().unwrap_or_default());
            }
            MonitorConfig::Postgres(config) | MonitorConfig::Mysql(config) => {
                values.insert("host", config.host.clone());
                values.insert("port", config.port.to_string());
                values.insert("database", config.database.clone());
                values.insert("username", "");
                values.insert("password_env", "");
                if config.tls {
                    values.insert("tls", "on");
                }
            }
            MonitorConfig::Udp(config) => {
                values.insert("host", config.host.clone());
                values.insert("port", config.port.to_string());
                values.insert("payload", "");
                values.insert("payload_encoding", config.payload_encoding.as_str());
                values.insert("expected_response", "");
                values.insert("response_encoding", config.response_encoding.as_str());
                values.insert("max_response_bytes", config.max_response_bytes.to_string());
                if config.send_only {
                    values.insert("send_only", "on");
                }
            }
            MonitorConfig::Grpc(config) => {
                values.insert("host", config.host.clone());
                values.insert("port", config.port.to_string());
                values.insert("service", config.service.clone());
                if config.tls {
                    values.insert("tls", "on");
                }
            }
            MonitorConfig::Ntp(config) => {
                values.insert("host", config.host.clone());
                values.insert("port", config.port.to_string());
                values.insert("max_offset_ms", config.max_offset_ms.to_string());
            }
            MonitorConfig::Dns {
                host,
                record_type,
                expected_value,
                resolver,
            } => {
                values.insert("host", host.clone());
                values.insert("record_type", record_type.as_str());
                values.insert("expected_value", expected_value.clone().unwrap_or_default());
                values.insert("resolver", resolver.clone().unwrap_or_default());
            }
            MonitorConfig::Push { grace_seconds } => {
                values.insert("grace_seconds", grace_seconds.to_string());
            }
        }
        values
    }
}

fn parse_type(value: &str) -> Option<MonitorType> {
    SUPPORTED_TYPES
        .into_iter()
        .find(|monitor_type| monitor_type.to_string() == value)
}

fn url_safe_to_display(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn host_safe_to_display(value: &str) -> bool {
    !value.trim().is_empty()
        && !value.contains("://")
        && !value.contains('@')
        && !value.chars().any(char::is_whitespace)
}

fn parse_headers(value: &str) -> Result<Vec<(String, String)>, String> {
    value
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| "headers must use one Name: value pair per line".to_string())?;
            let name = name.trim();
            if name.is_empty() {
                return Err("header names cannot be empty".to_string());
            }
            Ok((name.to_string(), value.trim().to_string()))
        })
        .collect()
}

fn build_config(
    values: &FormValues,
    monitor_type: MonitorType,
    existing: Option<&Monitor>,
) -> Result<MonitorConfig, String> {
    match monitor_type {
        MonitorType::Http => {
            let previous = existing.and_then(|monitor| match &monitor.config {
                config @ MonitorConfig::Http { .. } => Some(config),
                _ => None,
            });
            let url = match values.optional("url") {
                Some(url) => url,
                None => match previous {
                    Some(MonitorConfig::Http { url, .. }) => url.clone(),
                    _ => return Err("url is required".to_string()),
                },
            };
            let expected_status = if existing.is_some() {
                values.parse_optional("expected_status")?
            } else {
                Some(values.parse_or("expected_status", 200)?)
            };
            let (basic_auth_user, basic_auth_password) = if values.checked("clear_basic_auth") {
                (None, None)
            } else {
                let previous_user = match previous {
                    Some(MonitorConfig::Http {
                        basic_auth_user, ..
                    }) => basic_auth_user.clone(),
                    _ => None,
                };
                let previous_password = match previous {
                    Some(MonitorConfig::Http {
                        basic_auth_password,
                        ..
                    }) => basic_auth_password.clone(),
                    _ => None,
                };
                (
                    values.optional("basic_auth_user").or(previous_user),
                    values.optional("basic_auth_password").or(previous_password),
                )
            };
            let headers = if values.checked("clear_headers") {
                Vec::new()
            } else if values.get("headers").trim().is_empty() {
                match previous {
                    Some(MonitorConfig::Http { headers, .. }) => headers.clone(),
                    _ => Vec::new(),
                }
            } else {
                parse_headers(values.get("headers"))?
            };
            Ok(MonitorConfig::Http {
                url,
                expected_status,
                keyword: values.optional("keyword"),
                keyword_inverted: values.checked("keyword_inverted"),
                json_path: values.optional("json_path"),
                json_expected: values.optional("json_expected"),
                follow_redirects: values.checked("follow_redirects"),
                basic_auth_user,
                basic_auth_password,
                headers,
                version_header: values.optional("version_header"),
                version_json_path: values.optional("version_json_path"),
                expected_version: values.optional("expected_version"),
            })
        }
        MonitorType::Tcp => Ok(MonitorConfig::Tcp {
            host: values.required("host")?,
            port: values.parse_or("port", 80)?,
            banner_expected: values.optional("banner_expected"),
            read_timeout_seconds: values.parse_or("read_timeout_seconds", 5)?,
        }),
        MonitorType::Icmp => Ok(MonitorConfig::Icmp {
            host: values.required("host")?,
            packet_count: values.parse_or("packet_count", 3)?,
            loss_tolerance_percent: values.parse_or("loss_tolerance_percent", 0)?,
            jitter_tolerance_ms: values.parse_optional("jitter_tolerance_ms")?,
        }),
        MonitorType::Tls => Ok(MonitorConfig::Tls {
            host: values.required("host")?,
            port: values.parse_or("port", 443)?,
            warning_days: values.parse_or("warning_days", 21)?,
        }),
        MonitorType::StartTls => {
            let protocol = values
                .required("protocol")?
                .parse::<StartTlsProtocol>()
                .map_err(|_| "protocol is invalid".to_string())?;
            Ok(MonitorConfig::StartTls {
                host: values.required("host")?,
                port: values.parse_or("port", 587)?,
                protocol,
                server_name: values.optional("server_name"),
            })
        }
        MonitorType::Postgres | MonitorType::Mysql => {
            let previous = existing.and_then(|monitor| match (&monitor.config, monitor_type) {
                (MonitorConfig::Postgres(config), MonitorType::Postgres)
                | (MonitorConfig::Mysql(config), MonitorType::Mysql) => Some(config),
                _ => None,
            });
            let username = values
                .optional("username")
                .or_else(|| previous.map(|config| config.username.clone()))
                .ok_or_else(|| "username is required".to_string())?;
            let password_env = values
                .optional("password_env")
                .or_else(|| previous.map(|config| config.password_env.clone()))
                .ok_or_else(|| "password_env is required".to_string())?;
            let config = SqlMonitorConfig {
                host: values.required("host")?,
                port: values.parse_or(
                    "port",
                    if monitor_type == MonitorType::Postgres {
                        5432
                    } else {
                        3306
                    },
                )?,
                database: values.required("database")?,
                username,
                password_env,
                tls: values.checked("tls"),
            };
            if monitor_type == MonitorType::Postgres {
                Ok(MonitorConfig::Postgres(config))
            } else {
                Ok(MonitorConfig::Mysql(config))
            }
        }
        MonitorType::Udp => {
            let previous = existing.and_then(|monitor| match &monitor.config {
                MonitorConfig::Udp(config) => Some(config),
                _ => None,
            });
            let payload = values
                .optional("payload")
                .or_else(|| previous.map(|config| config.payload.clone()))
                .ok_or_else(|| "payload is required".to_string())?;
            let send_only = values.checked("send_only");
            let submitted_response = values.optional("expected_response");
            if send_only && submitted_response.is_some() {
                return Err("expected_response must be blank when send_only is true".to_string());
            }
            let expected_response = if send_only {
                None
            } else {
                Some(
                    submitted_response
                        .or_else(|| previous.and_then(|config| config.expected_response.clone()))
                        .ok_or_else(|| "expected_response is required".to_string())?,
                )
            };
            let payload_encoding: UdpEncoding = values.get("payload_encoding").parse()?;
            let response_encoding: UdpEncoding = values.get("response_encoding").parse()?;
            Ok(MonitorConfig::Udp(UdpMonitorConfig {
                host: values.required("host")?,
                port: values.parse_or("port", 9000)?,
                payload,
                payload_encoding,
                expected_response,
                response_encoding,
                max_response_bytes: values.parse_or("max_response_bytes", 1024)?,
                send_only,
            }))
        }
        MonitorType::Grpc => Ok(MonitorConfig::Grpc(GrpcMonitorConfig {
            host: values.required("host")?,
            port: values.parse_or("port", 50051)?,
            service: values.optional("service").unwrap_or_default(),
            tls: values.checked("tls"),
        })),
        MonitorType::Ntp => Ok(MonitorConfig::Ntp(NtpMonitorConfig {
            host: values.required("host")?,
            port: values.parse_or("port", 123)?,
            max_offset_ms: values.parse_or("max_offset_ms", 100.0)?,
        })),
        MonitorType::Dns => {
            let record_type = match values.get("record_type") {
                "A" => DnsRecordType::A,
                "AAAA" => DnsRecordType::Aaaa,
                "CNAME" => DnsRecordType::Cname,
                "TXT" => DnsRecordType::Txt,
                _ => return Err("record_type is invalid".to_string()),
            };
            Ok(MonitorConfig::Dns {
                host: values.required("host")?,
                record_type,
                expected_value: values.optional("expected_value"),
                resolver: values.optional("resolver"),
            })
        }
        MonitorType::Push => Ok(MonitorConfig::Push {
            grace_seconds: values.parse_or("grace_seconds", 30)?,
        }),
    }
}

fn build_monitor(
    values: &FormValues,
    id: Uuid,
    monitor_type: MonitorType,
    existing: Option<&Monitor>,
) -> Result<Monitor, String> {
    let config = build_config(values, monitor_type, existing)?;
    let tags = values
        .optional("tags")
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let monitor = Monitor {
        id,
        name: values.required("name")?,
        monitor_type,
        config,
        interval_seconds: values.parse_or("interval_seconds", 60)?,
        timeout_seconds: values.parse_or("timeout_seconds", 30)?,
        retries: values.parse_or("retries", 3)?,
        enabled: values.checked("enabled"),
        group: values.optional("group"),
        tags,
    };
    monitor.validate().map_err(|errors| errors.join("; "))?;
    Ok(monitor)
}

fn layout(ctx: &AuthContext, title: &str, content: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"><title>Illuin — {}</title><style>body{{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem}}form{{display:grid;gap:1rem}}label{{display:grid;gap:.3rem}}input,textarea,select,button{{font:inherit;padding:.55rem}}textarea{{min-height:7rem}}.checkbox{{display:flex;gap:.5rem;align-items:center}}.error{{border:1px solid #b91c1c;background:#fef2f2;padding:1rem}}.actions{{display:flex;gap:1rem;align-items:center}}code{{overflow-wrap:anywhere}}</style></head><body><h1>{}</h1>{}{}</body></html>",
        escape_html(title),
        escape_html(title),
        auth_bar(ctx),
        content
    )
}

fn input(label: &str, name: &str, value: &str, kind: &str) -> String {
    format!(
        "<label><span>{}</span><input type=\"{}\" name=\"{}\" value=\"{}\"></label>",
        escape_html(label),
        escape_html(kind),
        escape_html(name),
        escape_html(value)
    )
}

fn decimal_input(label: &str, name: &str, value: &str) -> String {
    format!(
        "<label><span>{}</span><input type=\"number\" step=\"any\" inputmode=\"decimal\" name=\"{}\" value=\"{}\"></label>",
        escape_html(label),
        escape_html(name),
        escape_html(value)
    )
}

fn password_input(label: &str, name: &str) -> String {
    format!(
        "<label><span>{}</span><input type=\"password\" name=\"{}\" value=\"\" autocomplete=\"new-password\"></label>",
        escape_html(label),
        escape_html(name)
    )
}

fn checkbox(label: &str, name: &str, checked: bool) -> String {
    format!(
        "<label class=\"checkbox\"><input type=\"checkbox\" name=\"{}\"{}><span>{}</span></label>",
        escape_html(name),
        if checked { " checked" } else { "" },
        escape_html(label)
    )
}

fn textarea(label: &str, name: &str, value: &str) -> String {
    format!(
        "<label><span>{}</span><textarea name=\"{}\">{}</textarea></label>",
        escape_html(label),
        escape_html(name),
        escape_html(value)
    )
}

fn config_fields(monitor_type: MonitorType, values: &FormValues, is_edit: bool) -> String {
    match monitor_type {
        MonitorType::Http => format!(
            "{}<h2>HTTP</h2>{}{}{}{}{}{}{}{}{}{}{}{}<h2>Service version (optional)</h2>{}{}{}",
            input("URL", "url", values.get("url"), "url"),
            input(
                "Expected status (blank for any)",
                "expected_status",
                values.get("expected_status"),
                "number"
            ),
            input("Keyword", "keyword", values.get("keyword"), "text"),
            checkbox(
                "Invert keyword",
                "keyword_inverted",
                values.checked("keyword_inverted")
            ),
            input("JSON path", "json_path", values.get("json_path"), "text"),
            input(
                "JSON expected value",
                "json_expected",
                values.get("json_expected"),
                "text"
            ),
            checkbox(
                "Follow redirects",
                "follow_redirects",
                values.checked("follow_redirects")
            ),
            password_input(
                "Basic-auth username (blank preserves on edit)",
                "basic_auth_user"
            ),
            password_input(
                "Basic-auth password (blank preserves on edit)",
                "basic_auth_password"
            ),
            textarea(
                "Headers, one Name: value per line (blank preserves on edit)",
                "headers",
                values.get("headers")
            ),
            if is_edit {
                checkbox(
                    "Remove basic auth",
                    "clear_basic_auth",
                    values.checked("clear_basic_auth"),
                )
            } else {
                String::new()
            },
            if is_edit {
                checkbox(
                    "Remove all headers",
                    "clear_headers",
                    values.checked("clear_headers"),
                )
            } else {
                String::new()
            },
            if is_edit {
                "<p>Sensitive URLs, usernames, passwords, and header values are never displayed. Blank credential fields preserve their existing values.</p>".to_string()
            } else {
                String::new()
            },
            input(
                "Version header (alternative to JSON path)",
                "version_header",
                values.get("version_header"),
                "text"
            ),
            input(
                "Version JSON path (alternative to header)",
                "version_json_path",
                values.get("version_json_path"),
                "text"
            ),
            input(
                "Expected version",
                "expected_version",
                values.get("expected_version"),
                "text"
            )
        ),
        MonitorType::Tcp => format!(
            "<h2>TCP</h2>{}{}{}{}",
            input("Host", "host", values.get("host"), "text"),
            input("Port", "port", values.get("port"), "number"),
            input(
                "Expected banner",
                "banner_expected",
                values.get("banner_expected"),
                "text"
            ),
            input(
                "Read timeout seconds",
                "read_timeout_seconds",
                values.get("read_timeout_seconds"),
                "number"
            )
        ),
        MonitorType::Icmp => format!(
            "<h2>ICMP</h2>{}{}{}{}",
            input("Host", "host", values.get("host"), "text"),
            input(
                "Packet count",
                "packet_count",
                values.get("packet_count"),
                "number"
            ),
            input(
                "Loss tolerance percent",
                "loss_tolerance_percent",
                values.get("loss_tolerance_percent"),
                "number"
            ),
            input(
                "Jitter tolerance ms (blank disables)",
                "jitter_tolerance_ms",
                values.get("jitter_tolerance_ms"),
                "number"
            )
        ),
        MonitorType::Tls => format!(
            "<h2>TLS</h2>{}{}{}",
            input("Host", "host", values.get("host"), "text"),
            input("Port", "port", values.get("port"), "number"),
            input(
                "Warning days",
                "warning_days",
                values.get("warning_days"),
                "number"
            )
        ),
        MonitorType::StartTls => format!(
            "<h2>STARTTLS</h2>{}{}{}{}",
            input("Host", "host", values.get("host"), "text"),
            input("Port", "port", values.get("port"), "number"),
            input(
                "Protocol: smtp, imap, pop3, ftp, postgres, or ldap",
                "protocol",
                values.get("protocol"),
                "text"
            ),
            input(
                "TLS server name (optional)",
                "server_name",
                values.get("server_name"),
                "text"
            )
        ),
        MonitorType::Postgres | MonitorType::Mysql => format!(
            "<h2>{}</h2>{}{}{}{}{}{}",
            if monitor_type == MonitorType::Postgres {
                "PostgreSQL"
            } else {
                "MySQL"
            },
            input("Host", "host", values.get("host"), "text"),
            input("Port", "port", values.get("port"), "number"),
            input("Database", "database", values.get("database"), "text"),
            input(
                "Username (blank preserves on edit)",
                "username",
                values.get("username"),
                "text"
            ),
            input(
                "Password environment variable (blank preserves on edit)",
                "password_env",
                values.get("password_env"),
                "text"
            ),
            checkbox("Require verified TLS", "tls", values.checked("tls"))
        ),
        MonitorType::Udp => format!(
            "<h2>UDP</h2>{}{}{}{}{}{}{}{}{}",
            input("Host", "host", values.get("host"), "text"),
            input("Port", "port", values.get("port"), "number"),
            password_input("Payload (blank preserves on edit)", "payload"),
            input(
                "Payload encoding: text or hex",
                "payload_encoding",
                values.get("payload_encoding"),
                "text"
            ),
            password_input(
                "Expected response (blank preserves on edit)",
                "expected_response"
            ),
            input(
                "Response encoding: text or hex",
                "response_encoding",
                values.get("response_encoding"),
                "text"
            ),
            input(
                "Maximum response bytes",
                "max_response_bytes",
                values.get("max_response_bytes"),
                "number"
            ),
            checkbox(
                "Send only; do not wait for a response",
                "send_only",
                values.checked("send_only")
            ),
            if is_edit {
                "<p>UDP payloads and expected responses are never displayed. Blank fields preserve their existing values.</p>".to_string()
            } else {
                String::new()
            }
        ),
        MonitorType::Grpc => format!(
            "<h2>gRPC Health</h2>{}{}{}{}",
            input("Host", "host", values.get("host"), "text"),
            input("Port", "port", values.get("port"), "number"),
            input(
                "Service name (blank for overall server health)",
                "service",
                values.get("service"),
                "text"
            ),
            checkbox("Require verified TLS", "tls", values.checked("tls"))
        ),
        MonitorType::Ntp => format!(
            "<h2>NTP clock drift</h2>{}{}{}",
            input("Host", "host", values.get("host"), "text"),
            input("Port", "port", values.get("port"), "number"),
            decimal_input(
                "Maximum absolute offset in milliseconds",
                "max_offset_ms",
                values.get("max_offset_ms")
            )
        ),
        MonitorType::Dns => format!(
            "<h2>DNS</h2>{}{}{}{}",
            input("Host", "host", values.get("host"), "text"),
            input(
                "Record type: A, AAAA, CNAME, or TXT",
                "record_type",
                values.get("record_type"),
                "text"
            ),
            input(
                "Expected value",
                "expected_value",
                values.get("expected_value"),
                "text"
            ),
            input(
                "Resolver IP:port (optional)",
                "resolver",
                values.get("resolver"),
                "text"
            )
        ),
        MonitorType::Push => format!(
            "<h2>Push</h2>{}<p>The raw push token is displayed once after creation.</p>",
            input(
                "Grace seconds",
                "grace_seconds",
                values.get("grace_seconds"),
                "number"
            )
        ),
    }
}

fn render_form(
    ctx: &AuthContext,
    action: &str,
    monitor_type: MonitorType,
    values: &FormValues,
    is_edit: bool,
    error: Option<&str>,
) -> String {
    let title = if is_edit {
        "Edit monitor"
    } else {
        "Create monitor"
    };
    let error = error
        .map(|message| {
            format!(
                "<div class=\"error\" role=\"alert\">{}</div>",
                escape_html(message)
            )
        })
        .unwrap_or_default();
    let mut safe_values = values.clone();
    if monitor_type == MonitorType::Http {
        if !url_safe_to_display(safe_values.get("url")) {
            safe_values.insert("url", "");
        }
        safe_values.insert("headers", "");
    }
    if monitor_type == MonitorType::StartTls {
        for field in ["host", "server_name"] {
            if !host_safe_to_display(safe_values.get(field)) {
                safe_values.insert(field, "");
            }
        }
    }
    if matches!(monitor_type, MonitorType::Postgres | MonitorType::Mysql) {
        if !host_safe_to_display(safe_values.get("host")) {
            safe_values.insert("host", "");
        }
        safe_values.insert("username", "");
        safe_values.insert("password_env", "");
    }
    if matches!(monitor_type, MonitorType::Grpc | MonitorType::Ntp)
        && !host_safe_to_display(safe_values.get("host"))
    {
        safe_values.insert("host", "");
    }
    if monitor_type == MonitorType::Udp {
        if !host_safe_to_display(safe_values.get("host")) {
            safe_values.insert("host", "");
        }
        safe_values.insert("payload", "");
        safe_values.insert("expected_response", "");
    }
    let content = format!(
        "{}{}<form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"type\" value=\"{}\">{}{}{}{}{}{}{}{}<div class=\"actions\"><button type=\"submit\">{}</button><a href=\"/\">Cancel</a></div></form>",
        error,
        if is_edit { format!("<p>Type: {}</p>", escape_html(&monitor_type.to_string())) } else { String::new() },
        escape_html(action),
        escape_html(&monitor_type.to_string()),
        input("Name", "name", values.get("name"), "text"),
        input("Interval seconds", "interval_seconds", values.get("interval_seconds"), "number"),
        input("Timeout seconds", "timeout_seconds", values.get("timeout_seconds"), "number"),
        input("Retries", "retries", values.get("retries"), "number"),
        input("Group (optional)", "group", values.get("group"), "text"),
        input("Tags, comma-separated", "tags", values.get("tags"), "text"),
        checkbox("Enabled", "enabled", values.checked("enabled")),
        config_fields(monitor_type, &safe_values, is_edit),
        if is_edit { "Save changes" } else { "Create monitor" }
    );
    layout(ctx, title, &content)
}

fn form_error(
    ctx: &AuthContext,
    action: &str,
    monitor_type: MonitorType,
    values: &FormValues,
    is_edit: bool,
    message: &str,
) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Html(render_form(
            ctx,
            action,
            monitor_type,
            values,
            is_edit,
            Some(message),
        )),
    )
        .into_response()
}

fn status_page(ctx: &AuthContext, status: StatusCode) -> Response {
    let message = match status {
        StatusCode::NOT_FOUND => "The requested monitor does not exist.",
        StatusCode::CONFLICT => "The monitor is in maintenance; no check was run.",
        StatusCode::BAD_REQUEST => "The monitor type or form input is invalid.",
        _ => "The monitor operation could not be completed.",
    };
    let content = format!(
        "<p role=\"alert\">{}</p><p><a href=\"/\">Back to dashboard</a></p>",
        escape_html(message)
    );
    (
        status,
        Html(layout(ctx, "Monitor operation failed", &content)),
    )
        .into_response()
}

async fn load_monitor(state: &AppState, id: Uuid) -> Result<Monitor, StatusCode> {
    state
        .storage
        .get_monitor(id)
        .await
        .map_err(|_| {
            tracing::error!("Failed to load monitor for dashboard");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
pub(crate) struct NewMonitorQuery {
    #[serde(rename = "type")]
    monitor_type: Option<String>,
}

pub(crate) async fn new_monitor(
    Extension(ctx): Extension<AuthContext>,
    Query(query): Query<NewMonitorQuery>,
) -> Response {
    let Some(value) = query.monitor_type else {
        let links = SUPPORTED_TYPES
            .into_iter()
            .map(|monitor_type| {
                format!(
                    "<li><a href=\"/monitors/new?type={0}\">{0}</a></li>",
                    monitor_type.to_string()
                )
            })
            .collect::<Vec<_>>()
            .join("");
        let content = format!("<p>Choose a monitor type</p><ul>{links}</ul>");
        return (
            StatusCode::OK,
            Html(layout(&ctx, "Create monitor", &content)),
        )
            .into_response();
    };
    let Some(monitor_type) = parse_type(&value) else {
        return status_page(&ctx, StatusCode::BAD_REQUEST);
    };
    let values = FormValues::defaults(monitor_type);
    (
        StatusCode::OK,
        Html(render_form(
            &ctx,
            "/monitors",
            monitor_type,
            &values,
            false,
            None,
        )),
    )
        .into_response()
}

pub(crate) async fn create_monitor(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let values = FormValues::parse(&body);
    let Some(monitor_type) = values.optional("type").and_then(|value| parse_type(&value)) else {
        return status_page(&ctx, StatusCode::BAD_REQUEST);
    };
    let monitor = match build_monitor(&values, Uuid::new_v4(), monitor_type, None) {
        Ok(monitor) => monitor,
        Err(message) => {
            return form_error(&ctx, "/monitors", monitor_type, &values, false, &message)
        }
    };
    match state.runtime.create_monitor_with_token(monitor).await {
        Ok(Some(token)) => {
            let content = format!(
                "<p role=\"alert\">Copy this push token now. It will not be shown again.</p><pre><code>{}</code></pre><p><a href=\"/\">Back to dashboard</a></p>",
                escape_html(&token)
            );
            (
                StatusCode::CREATED,
                Html(layout(&ctx, "Push token created", &content)),
            )
                .into_response()
        }
        Ok(None) => Redirect::to("/").into_response(),
        Err(_error) => {
            tracing::error!("Failed to create monitor from dashboard");
            status_page(&ctx, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

pub(crate) async fn edit_monitor(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Response {
    let monitor = match load_monitor(&state, id).await {
        Ok(monitor) => monitor,
        Err(status) => return status_page(&ctx, status),
    };
    if !SUPPORTED_TYPES.contains(&monitor.monitor_type) {
        return status_page(&ctx, StatusCode::BAD_REQUEST);
    }
    let values = FormValues::from_monitor(&monitor);
    let action = format!("/monitors/{id}/edit");
    (
        StatusCode::OK,
        Html(render_form(
            &ctx,
            &action,
            monitor.monitor_type,
            &values,
            true,
            None,
        )),
    )
        .into_response()
}

pub(crate) async fn update_monitor(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Response {
    let existing = match load_monitor(&state, id).await {
        Ok(monitor) => monitor,
        Err(status) => return status_page(&ctx, status),
    };
    if !SUPPORTED_TYPES.contains(&existing.monitor_type) {
        return status_page(&ctx, StatusCode::BAD_REQUEST);
    }
    let values = FormValues::parse(&body);
    let action = format!("/monitors/{id}/edit");
    let monitor = match build_monitor(&values, id, existing.monitor_type, Some(&existing)) {
        Ok(monitor) => monitor,
        Err(message) => {
            return form_error(
                &ctx,
                &action,
                existing.monitor_type,
                &values,
                true,
                &message,
            )
        }
    };
    match state.runtime.update_monitor(monitor).await {
        Ok(()) => Redirect::to("/").into_response(),
        Err(_error) => {
            tracing::error!("Failed to update monitor from dashboard");
            status_page(&ctx, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

pub(crate) async fn confirm_delete_monitor(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Response {
    let monitor = match load_monitor(&state, id).await {
        Ok(monitor) => monitor,
        Err(status) => return status_page(&ctx, status),
    };
    let content = format!(
        "<p>Delete <strong>{}</strong> and its associated history?</p><form method=\"post\" action=\"/monitors/{}/delete\"><button type=\"submit\">Confirm deletion</button></form><p><a href=\"/\">Cancel</a></p>",
        escape_html(&monitor.name),
        id
    );
    (
        StatusCode::OK,
        Html(layout(&ctx, "Delete monitor", &content)),
    )
        .into_response()
}

pub(crate) async fn delete_monitor(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(status) = load_monitor(&state, id).await {
        return status_page(&ctx, status);
    }
    match state.runtime.delete_monitor(id).await {
        Ok(()) => Redirect::to("/").into_response(),
        Err(_error) => {
            tracing::error!("Failed to delete monitor from dashboard");
            status_page(&ctx, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

pub(crate) async fn pause_monitor(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(status) = load_monitor(&state, id).await {
        return status_page(&ctx, status);
    }
    match state
        .runtime
        .set_monitor_state(id, MonitorState::Maintenance)
        .await
    {
        Ok(()) => Redirect::to("/").into_response(),
        Err(_error) => {
            tracing::error!("Failed to pause monitor from dashboard");
            status_page(&ctx, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

pub(crate) async fn resume_monitor(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(status) = load_monitor(&state, id).await {
        return status_page(&ctx, status);
    }
    match state.runtime.set_monitor_state(id, MonitorState::Up).await {
        Ok(()) => Redirect::to("/").into_response(),
        Err(_error) => {
            tracing::error!("Failed to resume monitor from dashboard");
            status_page(&ctx, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

pub(crate) async fn run_monitor_check(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Response {
    match state.runtime.run_now(id).await {
        Ok(Some(_)) => Redirect::to("/").into_response(),
        Ok(None) => status_page(&ctx, StatusCode::NOT_FOUND),
        Err(error) if error.downcast_ref::<MonitorInMaintenance>().is_some() => {
            status_page(&ctx, StatusCode::CONFLICT)
        }
        Err(_error) => {
            tracing::error!("Failed to run monitor check from dashboard");
            status_page(&ctx, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::{hash_token, SESSION_COOKIE},
        build_router,
        mcp::McpConfig,
        runtime::MonitorRuntime,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request},
    };
    use illuin_core::{User, UserRole};
    use illuin_storage::{SqliteStorage, Storage};
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn test_state() -> (AppState, Arc<SqliteStorage>) {
        let concrete = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        concrete.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = concrete.clone();
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        (
            AppState {
                storage,
                admin_token: None,
                mcp: McpConfig::default(),
                auth: crate::auth::AuthConfig::default(),
                runtime,
            },
            concrete,
        )
    }

    async fn create_session(
        storage: &SqliteStorage,
        username: &str,
        role: UserRole,
        token: &str,
    ) -> String {
        let user = User::new(username.to_string(), "unused".to_string(), role);
        storage.create_user(&user).await.unwrap();
        storage
            .create_session(
                &hash_token(token),
                user.id,
                jiff::Timestamp::now() + jiff::Span::new().hours(1),
            )
            .await
            .unwrap();
        format!("{SESSION_COOKIE}={token}")
    }

    fn form(fields: &[(&str, &str)]) -> String {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in fields {
            serializer.append_pair(key, value);
        }
        serializer.finish()
    }

    fn create_body(monitor_type: &str, name: &str) -> String {
        let mut fields = vec![
            ("type", monitor_type),
            ("name", name),
            ("interval_seconds", "60"),
            ("timeout_seconds", "30"),
            ("retries", "3"),
            ("enabled", "on"),
            ("group", "test"),
            ("tags", "one,two"),
        ];
        match monitor_type {
            "http" => {
                fields.extend([
                    ("url", "https://example.com/health"),
                    ("expected_status", "200"),
                    ("follow_redirects", "on"),
                    ("basic_auth_user", ""),
                    ("basic_auth_password", ""),
                    ("headers", ""),
                    ("version_header", "X-Service-Version"),
                    ("version_json_path", ""),
                    ("expected_version", "1.2.3"),
                ]);
            }
            "tcp" => {
                fields.extend([
                    ("host", "127.0.0.1"),
                    ("port", "9"),
                    ("banner_expected", ""),
                    ("read_timeout_seconds", "1"),
                ]);
            }
            "icmp" => {
                fields.extend([
                    ("host", "192.0.2.1"),
                    ("packet_count", "3"),
                    ("loss_tolerance_percent", "30"),
                    ("jitter_tolerance_ms", "25"),
                ]);
            }
            "tls" => {
                fields.extend([
                    ("host", "example.com"),
                    ("port", "443"),
                    ("warning_days", "21"),
                ]);
            }
            "starttls" => {
                fields.extend([
                    ("host", "example.com"),
                    ("port", "587"),
                    ("protocol", "smtp"),
                    ("server_name", "localhost"),
                ]);
            }
            "postgres" | "mysql" => {
                fields.extend([
                    ("host", "127.0.0.1"),
                    (
                        "port",
                        if monitor_type == "postgres" {
                            "5432"
                        } else {
                            "3306"
                        },
                    ),
                    ("database", "app"),
                    ("username", "sql-user-secret"),
                    ("password_env", "ILLUIN_TEST_SQL_PASSWORD"),
                    ("tls", "on"),
                ]);
            }
            "udp" => {
                fields.extend([
                    ("host", "127.0.0.1"),
                    ("port", "9000"),
                    ("payload", "udp-payload-secret"),
                    ("payload_encoding", "text"),
                    ("expected_response", "udp-response-secret"),
                    ("response_encoding", "text"),
                    ("max_response_bytes", "1024"),
                ]);
            }
            "grpc" => {
                fields.extend([
                    ("host", "127.0.0.1"),
                    ("port", "50051"),
                    ("service", "example.health"),
                    ("tls", "on"),
                ]);
            }
            "ntp" => {
                fields.extend([
                    ("host", "127.0.0.1"),
                    ("port", "123"),
                    ("max_offset_ms", "25.5"),
                ]);
            }
            "dns" => {
                fields.extend([
                    ("host", "example.com"),
                    ("record_type", "A"),
                    ("expected_value", "192.0.2.1"),
                    ("resolver", ""),
                ]);
            }
            "push" => {
                fields.push(("grace_seconds", "30"));
            }
            _ => unreachable!(),
        }
        form(&fields)
    }

    fn request(method: Method, uri: &str, body: String, cookie: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        builder.body(Body::from(body)).unwrap()
    }

    async fn send(state: &AppState, request: Request<Body>) -> Response {
        build_router(state.clone()).oneshot(request).await.unwrap()
    }

    async fn response_body(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn all_supported_types_can_be_created() {
        let (state, storage) = test_state().await;
        for monitor_type in [
            "http", "tcp", "icmp", "tls", "starttls", "postgres", "mysql", "udp", "grpc", "ntp",
            "dns", "push",
        ] {
            let response = send(
                &state,
                request(
                    Method::POST,
                    "/monitors",
                    create_body(monitor_type, &format!("{monitor_type} monitor")),
                    None,
                ),
            )
            .await;
            if monitor_type == "push" {
                assert_eq!(response.status(), StatusCode::CREATED);
                let body = response_body(response).await;
                assert!(body.contains("Copy this push token now"));
            } else {
                assert_eq!(response.status(), StatusCode::SEE_OTHER, "{monitor_type}");
            }
        }

        let monitors = storage.list_monitors().await.unwrap();
        assert_eq!(monitors.len(), 12);
        for monitor_type in SUPPORTED_TYPES {
            assert!(monitors
                .iter()
                .any(|monitor| monitor.monitor_type == monitor_type));
        }
        let http = monitors
            .iter()
            .find(|monitor| monitor.monitor_type == MonitorType::Http)
            .unwrap();
        match &http.config {
            MonitorConfig::Http {
                version_header,
                version_json_path,
                expected_version,
                ..
            } => {
                assert_eq!(version_header.as_deref(), Some("X-Service-Version"));
                assert_eq!(version_json_path, &None);
                assert_eq!(expected_version.as_deref(), Some("1.2.3"));
            }
            _ => unreachable!(),
        }
        let icmp = monitors
            .iter()
            .find(|monitor| monitor.monitor_type == MonitorType::Icmp)
            .unwrap();
        match &icmp.config {
            MonitorConfig::Icmp {
                jitter_tolerance_ms,
                ..
            } => assert_eq!(*jitter_tolerance_ms, Some(25)),
            _ => unreachable!(),
        }
        let ntp = monitors
            .iter()
            .find(|monitor| monitor.monitor_type == MonitorType::Ntp)
            .unwrap();
        match &ntp.config {
            MonitorConfig::Ntp(config) => {
                assert_eq!(config.port, 123);
                assert_eq!(config.max_offset_ms, 25.5);
            }
            _ => unreachable!(),
        }
        let push = monitors
            .iter()
            .find(|monitor| monitor.monitor_type == MonitorType::Push)
            .unwrap();
        assert!(storage.get_push_token(push.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn starttls_validation_errors_do_not_reflect_sensitive_hosts() {
        let (state, storage) = test_state().await;
        let body = create_body("starttls", "Sensitive")
            .replace("host=example.com", "host=user%3Asuper-secret%40example.com");
        let response = send(&state, request(Method::POST, "/monitors", body, None)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response_body(response).await;
        assert!(!body.contains("super-secret"));
        assert!(!body.contains("user:"));
        assert!(!body.contains("user%3A"));
        assert!(body.contains("name=\"host\" value=\"\""));
        assert!(storage.list_monitors().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ntp_validation_errors_do_not_reflect_sensitive_hosts() {
        let (state, storage) = test_state().await;
        let body = create_body("ntp", "Sensitive")
            .replace("host=127.0.0.1", "host=user%3Asuper-secret%40example.com");
        let response = send(&state, request(Method::POST, "/monitors", body, None)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response_body(response).await;
        assert!(!body.contains("super-secret"));
        assert!(!body.contains("user:"));
        assert!(!body.contains("user%3A"));
        assert!(body.contains("name=\"host\" value=\"\""));
        assert!(storage.list_monitors().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn sql_edits_preserve_credentials_without_displaying_them() {
        let (state, storage) = test_state().await;
        let admin = create_session(&storage, "admin", UserRole::Admin, "admin-token").await;
        for monitor_type in ["postgres", "mysql"] {
            let name = format!("{monitor_type} monitor");
            let response = send(
                &state,
                request(
                    Method::POST,
                    "/monitors",
                    create_body(monitor_type, &name),
                    Some(&admin),
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            let monitor = storage
                .list_monitors()
                .await
                .unwrap()
                .into_iter()
                .find(|monitor| monitor.name == name)
                .unwrap();
            let id = monitor.id;

            let response = send(
                &state,
                request(
                    Method::GET,
                    &format!("/monitors/{id}/edit"),
                    String::new(),
                    Some(&admin),
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = response_body(response).await;
            assert!(!body.contains("sql-user-secret"));
            assert!(!body.contains("ILLUIN_TEST_SQL_PASSWORD"));

            let update = form(&[
                ("type", monitor_type),
                ("name", &format!("Updated {monitor_type}")),
                ("interval_seconds", "60"),
                ("timeout_seconds", "30"),
                ("retries", "3"),
                ("enabled", "on"),
                ("host", "127.0.0.1"),
                (
                    "port",
                    if monitor_type == "postgres" {
                        "5432"
                    } else {
                        "3306"
                    },
                ),
                ("database", "app"),
                ("username", ""),
                ("password_env", ""),
                ("tls", "on"),
            ]);
            let response = send(
                &state,
                request(
                    Method::POST,
                    &format!("/monitors/{id}/edit"),
                    update,
                    Some(&admin),
                ),
            )
            .await;
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            let updated = storage.get_monitor(id).await.unwrap().unwrap();
            match updated.config {
                MonitorConfig::Postgres(config) | MonitorConfig::Mysql(config) => {
                    assert_eq!(config.username, "sql-user-secret");
                    assert_eq!(config.password_env, "ILLUIN_TEST_SQL_PASSWORD");
                    assert!(config.tls);
                }
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn udp_edits_preserve_payloads_without_displaying_them() {
        let (state, storage) = test_state().await;
        let admin = create_session(&storage, "admin", UserRole::Admin, "admin-token").await;
        let response = send(
            &state,
            request(
                Method::POST,
                "/monitors",
                create_body("udp", "UDP monitor"),
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let monitor = storage
            .list_monitors()
            .await
            .unwrap()
            .into_iter()
            .find(|monitor| monitor.name == "UDP monitor")
            .unwrap();
        let id = monitor.id;

        let response = send(
            &state,
            request(
                Method::GET,
                &format!("/monitors/{id}/edit"),
                String::new(),
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_body(response).await;
        assert!(!body.contains("udp-payload-secret"));
        assert!(!body.contains("udp-response-secret"));

        let update = form(&[
            ("type", "udp"),
            ("name", "Updated UDP"),
            ("interval_seconds", "60"),
            ("timeout_seconds", "2"),
            ("retries", "3"),
            ("enabled", "on"),
            ("host", "127.0.0.1"),
            ("port", "9000"),
            ("payload", ""),
            ("payload_encoding", "text"),
            ("expected_response", ""),
            ("response_encoding", "text"),
            ("max_response_bytes", "1024"),
        ]);
        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/edit"),
                update,
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let updated = storage.get_monitor(id).await.unwrap().unwrap();
        match updated.config {
            MonitorConfig::Udp(config) => {
                assert_eq!(config.payload, "udp-payload-secret");
                assert_eq!(
                    config.expected_response.as_deref(),
                    Some("udp-response-secret")
                );
                assert!(!config.send_only);
            }
            _ => unreachable!(),
        }

        let send_only = form(&[
            ("type", "udp"),
            ("name", "UDP send only"),
            ("interval_seconds", "60"),
            ("timeout_seconds", "2"),
            ("retries", "3"),
            ("enabled", "on"),
            ("host", "127.0.0.1"),
            ("port", "9000"),
            ("payload", "new-udp-secret"),
            ("payload_encoding", "text"),
            ("expected_response", ""),
            ("response_encoding", "text"),
            ("max_response_bytes", "1024"),
            ("send_only", "on"),
        ]);
        let response = send(
            &state,
            request(Method::POST, "/monitors", send_only, Some(&admin)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let created = storage
            .list_monitors()
            .await
            .unwrap()
            .into_iter()
            .find(|monitor| monitor.name == "UDP send only")
            .unwrap();
        match created.config {
            MonitorConfig::Udp(config) => {
                assert_eq!(config.payload, "new-udp-secret");
                assert_eq!(config.expected_response, None);
                assert!(config.send_only);
            }
            _ => unreachable!(),
        }
    }

    #[tokio::test]
    async fn roles_and_sensitive_edits_are_enforced() {
        let (state, storage) = test_state().await;
        let owner = create_session(&storage, "owner", UserRole::Owner, "owner-token").await;
        let admin = create_session(&storage, "admin", UserRole::Admin, "admin-token").await;
        let viewer = create_session(&storage, "viewer", UserRole::Viewer, "viewer-token").await;

        for (cookie, expected) in [
            (Some(owner.as_str()), StatusCode::OK),
            (Some(admin.as_str()), StatusCode::OK),
            (Some(viewer.as_str()), StatusCode::FORBIDDEN),
            (None, StatusCode::SEE_OTHER),
        ] {
            let response = send(
                &state,
                request(Method::GET, "/monitors/new", String::new(), cookie),
            )
            .await;
            assert_eq!(response.status(), expected);
        }

        let response = send(
            &state,
            request(
                Method::POST,
                "/monitors",
                create_body("http", "Forbidden"),
                Some(&viewer),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(storage.list_monitors().await.unwrap().is_empty());

        let create = form(&[
            ("type", "http"),
            ("name", "Secret"),
            ("interval_seconds", "60"),
            ("timeout_seconds", "30"),
            ("retries", "3"),
            ("enabled", "on"),
            (
                "url",
                "https://user:url-secret@example.com/health?token=url-secret",
            ),
            ("expected_status", "200"),
            ("follow_redirects", "on"),
            ("basic_auth_user", "basic-user"),
            ("basic_auth_password", "basic-password"),
            ("headers", "Authorization: Bearer header-secret"),
        ]);
        let response = send(
            &state,
            request(Method::POST, "/monitors", create, Some(&admin)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let monitor = storage.list_monitors().await.unwrap().remove(0);
        let id = monitor.id;

        let response = send(
            &state,
            request(
                Method::GET,
                &format!("/monitors/{id}/edit"),
                String::new(),
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_body(response).await;
        for secret in [
            "url-secret",
            "basic-user",
            "basic-password",
            "header-secret",
        ] {
            assert!(!body.contains(secret), "edit page leaked {secret}");
        }

        let update = form(&[
            ("type", "http"),
            ("name", "Updated"),
            ("interval_seconds", "60"),
            ("timeout_seconds", "30"),
            ("retries", "3"),
            ("enabled", "on"),
            ("url", ""),
            ("expected_status", "200"),
            ("follow_redirects", "on"),
            ("basic_auth_user", ""),
            ("basic_auth_password", ""),
            ("headers", ""),
        ]);
        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/edit"),
                update.clone(),
                Some(&viewer),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/edit"),
                update,
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let updated = storage.get_monitor(id).await.unwrap().unwrap();
        assert_eq!(updated.name, "Updated");
        match &updated.config {
            MonitorConfig::Http {
                url,
                basic_auth_user,
                basic_auth_password,
                headers,
                ..
            } => {
                assert!(url.contains("url-secret"));
                assert_eq!(basic_auth_user.as_deref(), Some("basic-user"));
                assert_eq!(basic_auth_password.as_deref(), Some("basic-password"));
                assert_eq!(headers.len(), 1);
                assert!(headers[0].1.contains("header-secret"));
            }
            _ => unreachable!(),
        }

        let clear = form(&[
            ("type", "http"),
            ("name", "Updated"),
            ("interval_seconds", "60"),
            ("timeout_seconds", "30"),
            ("retries", "3"),
            ("enabled", "on"),
            ("url", "https://example.com/new"),
            ("expected_status", "200"),
            ("follow_redirects", "on"),
            ("basic_auth_user", ""),
            ("basic_auth_password", ""),
            ("headers", ""),
            ("clear_basic_auth", "on"),
            ("clear_headers", "on"),
        ]);
        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/edit"),
                clear,
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cleared = storage.get_monitor(id).await.unwrap().unwrap();
        match &cleared.config {
            MonitorConfig::Http {
                url,
                basic_auth_user,
                basic_auth_password,
                headers,
                ..
            } => {
                assert_eq!(url, "https://example.com/new");
                assert!(basic_auth_user.is_none());
                assert!(basic_auth_password.is_none());
                assert!(headers.is_empty());
            }
            _ => unreachable!(),
        }

        let response = send(
            &state,
            request(Method::GET, "/", String::new(), Some(&viewer)),
        )
        .await;
        let body = response_body(response).await;
        assert!(!body.contains("Create monitor"));
        assert!(!body.contains("/pause"));
        let response = send(
            &state,
            request(Method::GET, "/", String::new(), Some(&admin)),
        )
        .await;
        let body = response_body(response).await;
        assert!(body.contains("Create monitor"));
        assert!(body.contains("/pause"));
    }

    #[tokio::test]
    async fn actions_and_validation_errors_are_safe() {
        let (state, storage) = test_state().await;
        let invalid = form(&[
            ("type", "http"),
            ("name", "<script>alert(1)</script>"),
            ("interval_seconds", "bad"),
            ("timeout_seconds", "30"),
            ("retries", "3"),
            ("enabled", "on"),
            (
                "url",
                "https://user:new-secret@example.com/?token=new-secret",
            ),
            ("expected_status", "200"),
            ("follow_redirects", "on"),
            ("basic_auth_user", ""),
            ("basic_auth_password", ""),
            ("headers", "X-Secret: new-header-secret"),
        ]);
        let response = send(&state, request(Method::POST, "/monitors", invalid, None)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response_body(response).await;
        assert!(body.contains("interval_seconds"));
        assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!body.contains("<script>alert(1)</script>"));
        assert!(!body.contains("new-secret"));
        assert!(!body.contains("new-header-secret"));
        assert!(storage.list_monitors().await.unwrap().is_empty());

        let response = send(
            &state,
            request(
                Method::POST,
                "/monitors",
                create_body("tcp", "Actions"),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let monitor = storage.list_monitors().await.unwrap().remove(0);
        let id = monitor.id;

        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/pause"),
                String::new(),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            storage.get_monitor_state(id).await.unwrap(),
            Some(MonitorState::Maintenance)
        );

        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/check"),
                String::new(),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(storage.get_checks(id, 10).await.unwrap().is_empty());

        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/resume"),
                String::new(),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            storage.get_monitor_state(id).await.unwrap(),
            Some(MonitorState::Up)
        );

        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/check"),
                String::new(),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(storage.get_checks(id, 10).await.unwrap().len(), 1);

        let response = send(
            &state,
            request(
                Method::GET,
                &format!("/monitors/{id}/delete"),
                String::new(),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_body(response).await;
        assert!(body.contains("Actions"));
        assert!(body.contains("Confirm deletion"));

        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/delete"),
                String::new(),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(storage.get_monitor(id).await.unwrap().is_none());

        let response = send(
            &state,
            request(
                Method::POST,
                &format!("/monitors/{id}/pause"),
                String::new(),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
