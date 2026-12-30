//! Core domain model for Illuin uptime monitor.

pub mod config;
pub mod model;

pub use config::{Config, ConfigError, MonitorEntry, NotificationConfig};
pub use model::{
    CheckDetails, CheckResult, Incident, IncidentCause, Monitor, MonitorConfig, MonitorState,
    MonitorType, UptimeSummary,
};
