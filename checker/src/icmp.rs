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
        let (host, packet_count, loss_tolerance, jitter_tolerance) = match &monitor.config {
            MonitorConfig::Icmp {
                host,
                packet_count,
                loss_tolerance_percent,
                jitter_tolerance_ms,
            } => (
                host,
                packet_count,
                loss_tolerance_percent,
                *jitter_tolerance_ms,
            ),
            _ => anyhow::bail!("Invalid config type for ICMP checker"),
        };

        let start = Instant::now();
        let details = CheckDetails::default();
        let mut rtt_samples = Vec::with_capacity(*packet_count as usize);

        // Try ICMP ping using the system ping command as a fallback
        // In production, this would use a raw socket via pnet or similar
        for _ in 0..*packet_count {
            let ping_start = Instant::now();
            let output = tokio::process::Command::new("ping")
                .args(["-c", "1", "-W", "5", host])
                .output()
                .await;

            match output {
                Ok(out) if out.status.success() => {
                    rtt_samples.push(ping_start.elapsed().as_millis() as u64);
                }
                _ => {}
            }
        }

        Ok(evaluate(
            monitor,
            *packet_count,
            *loss_tolerance,
            jitter_tolerance,
            &rtt_samples,
            start.elapsed().as_millis() as u64,
            details,
        ))
    }
}

fn evaluate(
    monitor: &Monitor,
    packet_count: u32,
    loss_tolerance_percent: u8,
    jitter_tolerance_ms: Option<u64>,
    rtt_samples: &[u64],
    elapsed_ms: u64,
    details: CheckDetails,
) -> CheckResult {
    let successes = u32::try_from(rtt_samples.len()).unwrap_or(u32::MAX);
    let lost = packet_count.saturating_sub(successes);
    let loss_percent = lost.saturating_mul(100) / packet_count.max(1);

    if loss_percent > u32::from(loss_tolerance_percent) {
        return CheckResult::failure(
            monitor.id,
            elapsed_ms,
            format!(
                "Packet loss {}% exceeds tolerance {}% ({}/{} packets lost)",
                loss_percent, loss_tolerance_percent, lost, packet_count
            ),
            IncidentCause::PacketLoss,
            details,
        );
    }

    if let Some(tolerance) = jitter_tolerance_ms {
        if rtt_samples.len() >= 2 {
            let min = rtt_samples.iter().min().copied().unwrap_or(0);
            let max = rtt_samples.iter().max().copied().unwrap_or(0);
            let jitter = max - min;
            if jitter > tolerance {
                return CheckResult::failure(
                    monitor.id,
                    elapsed_ms,
                    format!(
                        "ICMP jitter {} ms exceeds tolerance {} ms (min {} ms, max {} ms)",
                        jitter, tolerance, min, max
                    ),
                    IncidentCause::Jitter,
                    details,
                );
            }
        }
    }

    let average_latency = if successes > 0 {
        rtt_samples.iter().sum::<u64>() / u64::from(successes)
    } else {
        elapsed_ms
    };

    CheckResult::success(monitor.id, average_latency, details)
}

#[cfg(test)]
mod tests {
    use super::*;
    use illuin_core::MonitorType;
    use uuid::Uuid;

    fn monitor() -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Gateway".to_string(),
            monitor_type: MonitorType::Icmp,
            config: MonitorConfig::Icmp {
                host: "192.0.2.1".to_string(),
                packet_count: 3,
                loss_tolerance_percent: 0,
                jitter_tolerance_ms: None,
            },
            interval_seconds: 60,
            timeout_seconds: 30,
            retries: 3,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    fn evaluate_with(
        samples: &[u64],
        packet_count: u32,
        loss_tolerance: u8,
        jitter_tolerance: Option<u64>,
    ) -> CheckResult {
        evaluate(
            &monitor(),
            packet_count,
            loss_tolerance,
            jitter_tolerance,
            samples,
            100,
            CheckDetails::default(),
        )
    }

    #[test]
    fn jitter_threshold_boundaries_and_legacy_behavior() {
        assert!(evaluate_with(&[10, 12], 2, 0, Some(3)).success);
        assert!(evaluate_with(&[10, 12], 2, 0, Some(2)).success);

        let failure = evaluate_with(&[10, 12], 2, 0, Some(1));
        assert!(!failure.success);
        assert_eq!(failure.cause, Some(IncidentCause::Jitter));
        assert!(failure.error.unwrap().contains("jitter 2 ms"));

        assert!(evaluate_with(&[10], 1, 0, Some(0)).success);
        let legacy = evaluate_with(&[10, 100], 2, 0, None);
        assert!(legacy.success);
        assert_eq!(legacy.latency_ms, 55);
    }

    #[test]
    fn packet_loss_and_average_latency_are_preserved() {
        let loss = evaluate_with(&[10, 20], 4, 0, Some(100));
        assert!(!loss.success);
        assert_eq!(loss.cause, Some(IncidentCause::PacketLoss));

        let success = evaluate_with(&[10, 20, 30], 3, 0, Some(20));
        assert!(success.success);
        assert_eq!(success.latency_ms, 20);
    }
}
