//! Core domain model for Illuin uptime monitor.

pub mod config;
pub mod maintenance;
pub mod model;
pub mod scheduler;
pub mod state_machine;

pub use config::{
    Config, ConfigError, MonitorEntry, NotificationConfig, ReminderConfig, SmtpTlsMode,
};
pub use model::{
    is_supported_latency_period, CheckDetails, CheckResult, DnsRecordType, GrpcMonitorConfig,
    HourlyAggregate, Incident, IncidentCause, LatencyPhaseSummary, LatencySummary,
    MaintenanceRecurrence, MaintenanceState, MaintenanceWindow, Monitor, MonitorConfig,
    MonitorFilter, MonitorState, MonitorStatusFilter, MonitorType, NtpMonitorConfig,
    RetentionReport, SqlMonitorConfig, StartTlsProtocol, StatusPage, StatusPageMonitor,
    StatusTimeline, StatusTimelineBucket, StatusTimelineBucketState, UdpEncoding, UdpMonitorConfig,
    UptimeSummary, User, UserRole, LATENCY_PERIODS_HOURS, STATUS_TIMELINE_BUCKET_COUNT,
    STATUS_TIMELINE_BUCKET_SECONDS, STATUS_TIMELINE_PERIOD_SECONDS,
};
pub use scheduler::Scheduler;
pub use state_machine::{StateMachine, StateTransition};
