//! Checker implementations for Illuin.

pub mod http;
pub mod icmp;
pub mod tcp;

use async_trait::async_trait;
use illuin_core::{CheckResult, Monitor};

/// Trait for all checker implementations.
#[async_trait]
pub trait Checker: Send + Sync {
    /// Execute a check for the given monitor.
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult>;
}

/// Create a checker for the given monitor type.
pub fn create_checker(monitor: &Monitor) -> Option<Box<dyn Checker>> {
    match &monitor.config {
        illuin_core::MonitorConfig::Http { .. } => Some(Box::new(http::HttpChecker::new())),
        illuin_core::MonitorConfig::Tcp { .. } => Some(Box::new(tcp::TcpChecker::new())),
        illuin_core::MonitorConfig::Icmp { .. } => Some(Box::new(icmp::IcmpChecker::new())),
        illuin_core::MonitorConfig::Push { .. } => None,
    }
}
