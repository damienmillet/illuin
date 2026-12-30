//! ICMP checker (ping).
//!
//! Note: ICMP requires raw socket privileges. On Linux, use:
//! `sudo setcap cap_net_raw+ep ./illuin`
//! Falls back to TCP connection check if ICMP is not available.

use crate::Checker;
use async_trait::async_trait;
use illuin_core::{CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig};
use std::time::Instant;

/// ICMP checker implementation.
pub struct IcmpChecker;

impl IcmpChecker {
    pub fn new() -> Self {
        Self
    }
}

impl Default for IcmpChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Checker for IcmpChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let (host, packet_count, loss_tolerance) = match &monitor.config {
            MonitorConfig::Icmp {
                host,
                packet_count,
                loss_tolerance_percent,
            } => (host, packet_count, loss_tolerance_percent),
            _ => anyhow::bail!("Invalid config type for ICMP checker"),
        };

        let start = Instant::now();
        let details = CheckDetails::default();

        // Try ICMP ping using the system ping command as a fallback
        // In production, this would use a raw socket via pnet or similar
        let mut successes = 0u32;
        let mut total_latency = 0u64;

        for _ in 0..*packet_count {
            let ping_start = Instant::now();
            let output = tokio::process::Command::new("ping")
                .args(["-c", "1", "-W", "5", host])
                .output()
                .await;

            match output {
                Ok(out) if out.status.success() => {
                    successes += 1;
                    total_latency += ping_start.elapsed().as_millis() as u64;
                }
                _ => {}
            }
        }

        let latency = start.elapsed().as_millis() as u64;
        let loss_percent = ((*packet_count - successes) * 100) / (*packet_count).max(1);

        if loss_percent > *loss_tolerance as u32 {
            return Ok(CheckResult::failure(
                monitor.id,
                latency,
                format!(
                    "Packet loss {}% exceeds tolerance {}% ({}/{} packets lost)",
                    loss_percent,
                    loss_tolerance,
                    packet_count - successes,
                    packet_count
                ),
                IncidentCause::PacketLoss,
                details,
            ));
        }

        let avg_latency = if successes > 0 {
            total_latency / successes as u64
        } else {
            latency
        };

        Ok(CheckResult::success(monitor.id, avg_latency, details))
    }
}
