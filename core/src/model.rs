//! Core domain types: Monitor, Check, Incident, State.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Type of monitor check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MonitorType {
    Http,
    Tcp,
    Icmp,
}

/// State of a monitor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MonitorState {
    Up,
    Down,
    Degraded,
    Maintenance,
}

/// Root cause of an incident.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IncidentCause {
    Timeout,
    Dns,
    ConnectionRefused,
    Ssl,
    HttpCode,
    KeywordMismatch,
    JsonAssertion,
    Unknown,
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
}

/// Monitor-type-specific configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MonitorConfig {
    Http {
        url: String,
        expected_status: Option<u16>,
        keyword: Option<String>,
        keyword_inverted: bool,
        json_path: Option<String>,
        json_expected: Option<String>,
        follow_redirects: bool,
        basic_auth_user: Option<String>,
        basic_auth_password: Option<String>,
    },
    Tcp {
        host: String,
        port: u16,
        banner_expected: Option<String>,
    },
    Icmp {
        host: String,
        packet_count: u32,
        loss_tolerance_percent: u8,
    },
}

/// Result of a single check execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub monitor_id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub success: bool,
    pub latency_ms: u64,
    pub error: Option<String>,
    pub cause: Option<IncidentCause>,
    pub details: CheckDetails,
}

/// Detailed timing breakdown for a check.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CheckDetails {
    pub dns_ms: Option<u64>,
    pub connect_ms: Option<u64>,
    pub tls_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
}

/// An incident record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: Uuid,
    pub monitor_id: Uuid,
    pub state: MonitorState,
    pub cause: IncidentCause,
    pub message: String,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub resolved_at: Option<chrono::DateTime<chrono::Utc>>,
    pub acknowledged: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monitor_type_serde() {
        let t = MonitorType::Http;
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, "\"http\"");
        let back: MonitorType = serde_json::from_str(&json).unwrap();
        assert_eq!(back, MonitorType::Http);
    }

    #[test]
    fn test_monitor_state_serde() {
        let s = MonitorState::Up;
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"up\"");
        let back: MonitorState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, MonitorState::Up);
    }
}
