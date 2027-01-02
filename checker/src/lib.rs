//! Checker implementations for Illuin.

pub mod dns;
pub mod grpc;
#[cfg(test)]
mod grpc_tests;
pub mod http;
pub mod icmp;
pub mod mysql;
pub mod ntp;
#[cfg(test)]
mod ntp_tests;
pub mod postgres;
mod sql;
#[cfg(test)]
mod sql_tests;
pub mod starttls;
pub mod tcp;
pub mod tls;
pub mod udp;
#[cfg(test)]
mod udp_tests;

use async_trait::async_trait;
use illuin_core::{CheckResult, Monitor};

/// Trait for all checker implementations.
#[async_trait]
pub trait Checker: Send + Sync {
    /// Execute a check for the given monitor.
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult>;
}

struct UnavailableChecker;

#[async_trait]
impl Checker for UnavailableChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        Ok(CheckResult::failure(
            monitor.id,
            0,
            "Push checks require MonitorRuntime heartbeat state".to_string(),
            illuin_core::IncidentCause::Unknown,
            illuin_core::CheckDetails::default(),
        ))
    }
}

/// Create a checker for the given monitor type.
pub fn create_checker(monitor: &Monitor) -> Box<dyn Checker> {
    match &monitor.config {
        illuin_core::MonitorConfig::Http { .. } => Box::new(http::HttpChecker::new()),
        illuin_core::MonitorConfig::Tcp { .. } => Box::new(tcp::TcpChecker::new()),
        illuin_core::MonitorConfig::Icmp { .. } => Box::new(icmp::IcmpChecker::new()),
        illuin_core::MonitorConfig::Tls { .. } => Box::new(tls::TlsChecker::new()),
        illuin_core::MonitorConfig::StartTls { .. } => Box::new(starttls::StartTlsChecker::new()),
        illuin_core::MonitorConfig::Postgres(_) => Box::new(postgres::PostgresChecker::new()),
        illuin_core::MonitorConfig::Mysql(_) => Box::new(mysql::MysqlChecker::new()),
        illuin_core::MonitorConfig::Udp(_) => Box::new(udp::UdpChecker::new()),
        illuin_core::MonitorConfig::Grpc(_) => Box::new(grpc::GrpcChecker::new()),
        illuin_core::MonitorConfig::Ntp(_) => Box::new(ntp::NtpChecker::new()),
        illuin_core::MonitorConfig::Dns { .. } => Box::new(dns::DnsChecker::new()),
        illuin_core::MonitorConfig::Push { .. } => Box::new(UnavailableChecker),
    }
}
