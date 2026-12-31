//! Core domain model for Illuin uptime monitor.

pub mod config;
pub mod model;
pub mod scheduler;
pub mod state_machine;

pub use config::{Config, ConfigError, MonitorEntry, NotificationConfig};
pub use model::{
    CheckDetails, CheckResult, Incident, IncidentCause, Monitor, MonitorConfig, MonitorState,
    MonitorType, UptimeSummary, User, UserRole,
};
pub use scheduler::Scheduler;
pub use state_machine::{StateMachine, StateTransition};
