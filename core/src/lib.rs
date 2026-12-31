//! Core domain model for Illuin uptime monitor.

pub mod config;
pub mod model;
pub mod scheduler;
pub mod state_machine;

pub use config::{Config, ConfigError, MonitorEntry, NotificationConfig};
pub use model::{
    is_supported_latency_period, CheckDetails, CheckResult, DnsRecordType, HourlyAggregate,
    Incident, IncidentCause, LatencySummary, Monitor, MonitorConfig, MonitorState, MonitorType,
    RetentionReport, UptimeSummary, LATENCY_PERIODS_HOURS,
};
pub use scheduler::Scheduler;
pub use state_machine::{StateMachine, StateTransition};
