//! Core domain model for Illuin uptime monitor.

pub mod model;

pub use model::{
    CheckDetails, CheckResult, Incident, IncidentCause, Monitor, MonitorConfig, MonitorState,
    MonitorType, UptimeSummary,
};
