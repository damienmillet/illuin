//! Core domain model for Illuin uptime monitor.

pub mod config;
pub mod model;
pub mod scheduler;
pub mod state_machine;

pub use config::{Config, ConfigError, MonitorEntry, NotificationConfig};
pub use model::{
    CheckDetails, CheckResult, DnsRecordType, Incident, IncidentCause, Monitor, MonitorConfig,
    MonitorState, MonitorType, UptimeSummary,
};
pub use scheduler::Scheduler;
pub use state_machine::{StateMachine, StateTransition};
