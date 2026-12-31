//! Configuration parsing and validation.

use crate::model::{MaintenanceWindow, Monitor, MonitorConfig, MonitorType};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Application configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub monitors: Vec<MonitorEntry>,
    #[serde(default)]
    pub maintenance: Vec<MaintenanceWindow>,
    #[serde(default)]
    pub notifications: Vec<NotificationConfig>,
    #[serde(default)]
    pub reminders: ReminderConfig,
}

/// HTTP server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub admin_token: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            admin_token: None,
        }
    }
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}
fn default_port() -> u16 {
    8080
}

/// Database configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    #[serde(default = "default_db_path")]
    pub path: String,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: default_db_path(),
            retention_days: default_retention_days(),
        }
    }
}

fn default_db_path() -> String {
    "illuin.db".to_string()
}
fn default_retention_days() -> u32 {
    90
}

/// A monitor entry in the configuration file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorEntry {
    #[serde(default)]
    pub id: Option<uuid::Uuid>,
    pub name: String,
    #[serde(flatten)]
    pub config: MonitorConfig,
    #[serde(default = "default_interval")]
    pub interval_seconds: u64,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_retries")]
    pub retries: u32,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_interval() -> u64 {
    60
}
fn default_timeout() -> u64 {
    30
}
fn default_retries() -> u32 {
    3
}
fn default_enabled() -> bool {
    true
}

impl MonitorEntry {
    /// Convert a config entry to a Monitor domain object.
    pub fn to_monitor(&self) -> Monitor {
        let monitor_type = match &self.config {
            MonitorConfig::Http { .. } => MonitorType::Http,
            MonitorConfig::Tcp { .. } => MonitorType::Tcp,
            MonitorConfig::Icmp { .. } => MonitorType::Icmp,
            MonitorConfig::Tls { .. } => MonitorType::Tls,
            MonitorConfig::Dns { .. } => MonitorType::Dns,
            MonitorConfig::Push { .. } => MonitorType::Push,
        };
        Monitor {
            id: self.id.unwrap_or_else(uuid::Uuid::new_v4),
            name: self.name.clone(),
            monitor_type,
            config: self.config.clone(),
            interval_seconds: self.interval_seconds,
            timeout_seconds: self.timeout_seconds,
            retries: self.retries,
            enabled: self.enabled,
            group: self.group.clone(),
            tags: self.tags.clone(),
        }
    }
}

/// Notification channel configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NotificationConfig {
    Webhook {
        url: String,
    },
    Discord {
        webhook_url: String,
    },
    Slack {
        webhook_url: String,
    },
    Ntfy {
        topic_url: String,
    },
    Smtp {
        host: String,
        #[serde(default = "default_smtp_port")]
        port: u16,
        sender: String,
        recipients: Vec<String>,
        #[serde(default = "default_smtp_username_env")]
        username_env: String,
        #[serde(default = "default_smtp_password_env")]
        password_env: String,
        #[serde(default)]
        tls: SmtpTlsMode,
    },
    Telegram {
        chat_id: String,
        #[serde(default = "default_telegram_token_env")]
        token_env: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    None,
    #[default]
    StartTls,
    Tls,
}

fn default_smtp_port() -> u16 {
    587
}

fn default_smtp_username_env() -> String {
    "ILLUIN_SMTP_USERNAME".to_string()
}

fn default_smtp_password_env() -> String {
    "ILLUIN_SMTP_PASSWORD".to_string()
}

fn default_telegram_token_env() -> String {
    "ILLUIN_TELEGRAM_BOT_TOKEN".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReminderConfig {
    #[serde(default = "default_reminder_interval")]
    pub interval_seconds: u64,
}

impl Default for ReminderConfig {
    fn default() -> Self {
        Self {
            interval_seconds: default_reminder_interval(),
        }
    }
}

fn default_reminder_interval() -> u64 {
    300
}

/// Configuration error with line information.
#[derive(Debug)]
pub struct ConfigError {
    pub message: String,
    pub line: Option<usize>,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(f, "Line {}: {}", line, self.message),
            None => write!(f, "{}", self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

fn valid_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && value
            .chars()
            .all(|character| !character.is_whitespace() && !character.is_control())
}

fn valid_telegram_chat_id(value: &str) -> bool {
    if let Ok(id) = value.parse::<i64>() {
        return id != 0;
    }
    value.strip_prefix('@').is_some_and(|username| {
        (5..=32).contains(&username.len())
            && username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

impl Config {
    /// Load configuration from a TOML file.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, Vec<ConfigError>> {
        let content = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            vec![ConfigError {
                message: format!("Failed to read config file: {e}"),
                line: None,
            }]
        })?;

        Self::parse(&content)
    }

    /// Parse configuration from a TOML string.
    pub fn parse(content: &str) -> Result<Self, Vec<ConfigError>> {
        let config: Config = toml::from_str(content).map_err(|e| {
            let line = e.span().map(|span| content[..span.start].lines().count());
            vec![ConfigError {
                message: e.message().to_string(),
                line,
            }]
        })?;

        config.validate()
    }

    /// Validate the configuration.
    fn validate(&self) -> Result<Self, Vec<ConfigError>> {
        let mut errors = Vec::new();

        // Validate server config
        if self.server.port == 0 {
            errors.push(ConfigError {
                message: "Server port cannot be 0".to_string(),
                line: None,
            });
        }

        // Validate database config
        if self.database.path.trim().is_empty() {
            errors.push(ConfigError {
                message: "Database path cannot be empty".to_string(),
                line: None,
            });
        }

        if self.database.retention_days == 0 {
            errors.push(ConfigError {
                message: "Retention days must be at least 1".to_string(),
                line: None,
            });
        }

        if self.reminders.interval_seconds == 0 {
            errors.push(ConfigError {
                message: "Reminder interval must be at least 1 second".to_string(),
                line: None,
            });
        }

        for (index, notification) in self.notifications.iter().enumerate() {
            let NotificationConfig::Smtp {
                host,
                port,
                sender,
                recipients,
                username_env,
                password_env,
                ..
            } = notification
            else {
                continue;
            };
            let error = |message: String| ConfigError {
                message: format!("Notification channel {index} SMTP: {message}"),
                line: None,
            };
            if host.trim().is_empty()
                || host.contains("://")
                || host.contains('@')
                || host.chars().any(char::is_whitespace)
            {
                errors.push(error(
                    "host must be a non-empty hostname without a scheme or userinfo".to_string(),
                ));
            }
            if *port == 0 {
                errors.push(error("port must be between 1 and 65535".to_string()));
            }
            if !valid_email(sender) {
                errors.push(error("sender must be a valid email address".to_string()));
            }
            if recipients.is_empty() {
                errors.push(error("at least one recipient is required".to_string()));
            }
            for recipient in recipients {
                if !valid_email(recipient) {
                    errors.push(error(
                        "every recipient must be a valid email address".to_string(),
                    ));
                }
            }
            if username_env.trim().is_empty() || password_env.trim().is_empty() {
                errors.push(error(
                    "credential environment variable names cannot be empty".to_string(),
                ));
            }
        }

        for (index, notification) in self.notifications.iter().enumerate() {
            let NotificationConfig::Telegram { chat_id, token_env } = notification else {
                continue;
            };
            let error = |message: String| ConfigError {
                message: format!("Notification channel {index} Telegram: {message}"),
                line: None,
            };
            if !valid_telegram_chat_id(chat_id) {
                errors.push(error(
                    "chat_id must be a non-zero integer or a valid @channel_username".to_string(),
                ));
            }
            if token_env.trim().is_empty() {
                errors.push(error("token_env cannot be empty".to_string()));
            }
        }

        // Validate monitors
        for (i, entry) in self.monitors.iter().enumerate() {
            let monitor = entry.to_monitor();
            if let Err(monitor_errors) = monitor.validate() {
                for err in monitor_errors {
                    errors.push(ConfigError {
                        message: format!("Monitor '{}': {}", entry.name, err),
                        line: None,
                    });
                }
            }

            // Check for duplicate names
            if self
                .monitors
                .iter()
                .filter(|m| m.name == entry.name)
                .count()
                > 1
            {
                errors.push(ConfigError {
                    message: format!("Duplicate monitor name: '{}'", entry.name),
                    line: None,
                });
            }

            if let Some(id) = entry.id {
                if self
                    .monitors
                    .iter()
                    .filter(|monitor| monitor.id == Some(id))
                    .count()
                    > 1
                {
                    errors.push(ConfigError {
                        message: format!("Duplicate monitor id: '{id}'"),
                        line: None,
                    });
                }
            }

            let _ = i;
        }

        for window in &self.maintenance {
            if let Err(window_errors) = window.validate() {
                for error in window_errors {
                    errors.push(ConfigError {
                        message: format!("Maintenance window '{}': {}", window.name, error),
                        line: None,
                    });
                }
            }

            if self
                .maintenance
                .iter()
                .filter(|candidate| candidate.name == window.name)
                .count()
                > 1
            {
                errors.push(ConfigError {
                    message: format!("Duplicate maintenance window name: '{}'", window.name),
                    line: None,
                });
            }

            if !window.id.is_nil()
                && self
                    .maintenance
                    .iter()
                    .filter(|candidate| candidate.id == window.id)
                    .count()
                    > 1
            {
                errors.push(ConfigError {
                    message: format!("Duplicate maintenance window id: '{}'", window.id),
                    line: None,
                });
            }
        }

        if errors.is_empty() {
            Ok(self.clone())
        } else {
            Err(errors)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_config() {
        let toml = r#"
[server]
host = "0.0.0.0"
port = 9090

[database]
path = "/var/lib/illuin/illuin.db"
retention_days = 30

[[monitors]]
name = "Example Website"
type = "http"
url = "https://example.com"
expected_status = 200
interval_seconds = 30
"#;

        let config = Config::parse(toml).expect("Valid config should parse");
        assert_eq!(config.server.port, 9090);
        assert_eq!(config.monitors.len(), 1);
        assert_eq!(config.monitors[0].name, "Example Website");
    }

    #[test]
    fn test_parse_minimal_config() {
        let toml = r#"
[[monitors]]
name = "Test"
type = "http"
url = "https://example.com"
"#;

        let config = Config::parse(toml).expect("Minimal config should parse");
        assert_eq!(config.server.port, 8080); // default
        assert_eq!(config.monitors[0].interval_seconds, 60); // default
        assert_eq!(config.monitors[0].retries, 3); // default
    }

    #[test]
    fn test_parse_invalid_toml() {
        let toml = "invalid toml [[[";
        let result = Config::parse(toml);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_duplicate_names() {
        let toml = r#"
[[monitors]]
name = "Duplicate"
type = "http"
url = "https://example.com"

[[monitors]]
name = "Duplicate"
type = "http"
url = "https://example.org"
"#;

        let result = Config::parse(toml);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.message.contains("Duplicate")));
    }

    #[test]
    fn test_validate_empty_monitor_name() {
        let toml = r#"
[[monitors]]
name = ""
type = "http"
url = "https://example.com"
"#;

        let result = Config::parse(toml);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_invalid_retention() {
        let toml = r#"
[database]
retention_days = 0
"#;
        let result = Config::parse(toml);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.message.contains("Retention days")));
    }

    #[test]
    fn test_monitor_entry_to_monitor() {
        let entry = MonitorEntry {
            id: None,
            name: "Test".to_string(),
            config: MonitorConfig::Http {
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
            },
            interval_seconds: 30,
            timeout_seconds: 10,
            retries: 5,
            enabled: true,
            group: Some("web".to_string()),
            tags: vec!["prod".to_string()],
        };

        let monitor = entry.to_monitor();
        assert_eq!(monitor.name, "Test");
        assert_eq!(monitor.monitor_type, MonitorType::Http);
        assert_eq!(monitor.interval_seconds, 30);
        assert_eq!(monitor.retries, 5);
        assert_eq!(monitor.group, Some("web".to_string()));
    }

    #[test]
    fn test_parse_push_monitor() {
        let config = Config::parse(
            r#"
[[monitors]]
name = "Nightly job"
type = "push"
interval_seconds = 3600
timeout_seconds = 0
grace_seconds = 300
retries = 1
"#,
        )
        .expect("Push config should parse");

        let monitor = config.monitors[0].to_monitor();
        assert_eq!(monitor.monitor_type, MonitorType::Push);
        match monitor.config {
            MonitorConfig::Push { grace_seconds } => assert_eq!(grace_seconds, 300),
            _ => panic!("Expected Push config"),
        }
    }

    #[test]
    fn test_parse_dns_monitor() {
        let config = Config::parse(
            r#"
[[monitors]]
name = "Service address"
type = "dns"
host = "example.com"
record_type = "A"
expected_value = "192.0.2.1"
resolver = "127.0.0.1:5353"
interval_seconds = 30
timeout_seconds = 5
"#,
        )
        .expect("DNS config should parse");

        let monitor = config.monitors[0].to_monitor();
        assert_eq!(monitor.monitor_type, MonitorType::Dns);
        match monitor.config {
            MonitorConfig::Dns {
                host,
                record_type,
                expected_value,
                resolver,
            } => {
                assert_eq!(host, "example.com");
                assert_eq!(record_type.as_str(), "A");
                assert_eq!(expected_value.as_deref(), Some("192.0.2.1"));
                assert_eq!(resolver.as_deref(), Some("127.0.0.1:5353"));
            }
            _ => panic!("Expected Dns config"),
        }
    }

    #[test]
    fn test_parse_tls_monitor() {
        let config = Config::parse(
            r#"
[[monitors]]
name = "Website certificate"
type = "tls"
host = "example.com"
port = 443
warning_days = 14
interval_seconds = 3600
timeout_seconds = 10
"#,
        )
        .expect("TLS config should parse");

        let monitor = config.monitors[0].to_monitor();
        assert_eq!(monitor.monitor_type, MonitorType::Tls);
        match monitor.config {
            MonitorConfig::Tls {
                host,
                port,
                warning_days,
            } => {
                assert_eq!(host, "example.com");
                assert_eq!(port, 443);
                assert_eq!(warning_days, 14);
            }
            _ => panic!("Expected Tls config"),
        }
    }

    #[test]
    fn test_parse_maintenance_window_with_stable_monitor_id() {
        let config = Config::parse(
            r#"
[[monitors]]
id = "7d3f2f52-38f4-4f0f-8f38-3f34f52f38ab"
name = "Website"
type = "http"
url = "https://example.com"

[[maintenance]]
id = "fc4a5f34-64f2-4f3f-9f3f-2f3f52f38ab1"
name = "Nightly deploy"
monitor_id = "7d3f2f52-38f4-4f0f-8f38-3f34f52f38ab"
start = "2024-01-01T02:00:00Z"
end = "2024-01-01T03:00:00Z"
recurrence = "daily"
timezone = "Europe/Paris"
"#,
        )
        .expect("Maintenance config should parse");

        assert_eq!(config.maintenance.len(), 1);
        assert_eq!(
            config.monitors[0].to_monitor().id,
            config.maintenance[0].monitor_id.unwrap()
        );
        assert_eq!(config.maintenance[0].recurrence.as_str(), "daily");
        assert_eq!(config.maintenance[0].timezone, "Europe/Paris");
    }

    #[test]
    fn test_smtp_configuration_validation() {
        let valid = r#"
[[notifications]]
type = "smtp"
host = "127.0.0.1"
port = 2525
sender = "sender@example.com"
recipients = ["one@example.com", "two@example.com"]
tls = "none"
"#;
        let config = Config::parse(valid).expect("SMTP config should parse");
        let NotificationConfig::Smtp {
            port,
            username_env,
            password_env,
            tls,
            ..
        } = &config.notifications[0]
        else {
            panic!("Expected SMTP config");
        };
        assert_eq!(*port, 2525);
        assert_eq!(username_env, "ILLUIN_SMTP_USERNAME");
        assert_eq!(password_env, "ILLUIN_SMTP_PASSWORD");
        assert_eq!(*tls, SmtpTlsMode::None);

        let invalid = [
            valid.replace("host = \"127.0.0.1\"\n", ""),
            valid.replace("host = \"127.0.0.1\"", "host = \"https://127.0.0.1\""),
            valid.replace("port = 2525", "port = 0"),
            valid.replace("sender = \"sender@example.com\"", "sender = \"invalid\""),
            valid.replace(
                "recipients = [\"one@example.com\", \"two@example.com\"]",
                "recipients = []",
            ),
            valid.replace("two@example.com", "invalid"),
            valid.replace("tls = \"none\"", "tls = \"invalid\""),
        ];
        for content in invalid {
            assert!(Config::parse(&content).is_err(), "{content}");
        }
    }

    #[test]
    fn test_telegram_configuration_validation() {
        let valid = r#"
[[notifications]]
type = "telegram"
chat_id = "-100123456789"
"#;
        let config = Config::parse(valid).expect("Telegram config should parse");
        let NotificationConfig::Telegram { chat_id, token_env } = &config.notifications[0] else {
            panic!("Expected Telegram config");
        };
        assert_eq!(chat_id, "-100123456789");
        assert_eq!(token_env, "ILLUIN_TELEGRAM_BOT_TOKEN");
        assert!(Config::parse(&valid.replace("-100123456789", "@illuin_alerts")).is_ok());

        let invalid = [
            valid.replace("chat_id = \"-100123456789\"\n", ""),
            valid.replace("-100123456789", "0"),
            valid.replace("-100123456789", "not-a-chat"),
            valid.replace("-100123456789", "@tiny"),
            valid.replace("-100123456789", "@bad-name"),
            valid.replace(
                "chat_id = \"-100123456789\"",
                "chat_id = \"-100123456789\"\ntoken_env = \"\"",
            ),
        ];
        for content in invalid {
            assert!(Config::parse(&content).is_err(), "{content}");
        }
    }

    #[test]
    fn test_reminder_configuration_defaults_and_validation() {
        let config = Config::parse(
            r#"
[reminders]
interval_seconds = 42

[[notifications]]
type = "webhook"
url = "https://hooks.example.com/illuin"
"#,
        )
        .expect("Reminder config should parse");
        assert_eq!(config.reminders.interval_seconds, 42);
        assert_eq!(config.notifications.len(), 1);
        assert_eq!(Config::parse("").unwrap().reminders.interval_seconds, 300);

        let result = Config::parse("[reminders]\ninterval_seconds = 0");
        assert!(result
            .unwrap_err()
            .iter()
            .any(|error| error.message.contains("Reminder interval")));
    }

    #[test]
    fn test_validate_invalid_maintenance_window() {
        let result = Config::parse(
            r#"
[[maintenance]]
name = "Invalid"
start = "2024-01-01T03:00:00Z"
end = "2024-01-01T02:00:00Z"
timezone = "UTC"
"#,
        );

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .iter()
            .any(|error| error.message.contains("must target a monitor or a group")));
    }
}
