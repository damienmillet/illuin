use crate::Checker;
use async_trait::async_trait;
use illuin_core::{
    CheckDetails, CheckResult, IncidentCause, Monitor, MonitorConfig, NtpMonitorConfig,
};
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::net::UdpSocket;

const NTP_PACKET_BYTES: usize = 48;
const NTP_UNIX_EPOCH_OFFSET: i128 = 2_208_988_800;
const NTP_TICKS_PER_SECOND: i128 = 1_i128 << 32;
const NTP_TICKS_PER_ERA: i128 = 1_i128 << 64;

pub struct NtpChecker {
    clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
}

impl NtpChecker {
    pub fn new() -> Self {
        Self {
            clock: Arc::new(SystemTime::now),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_clock<F>(clock: F) -> Self
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        Self {
            clock: Arc::new(clock),
        }
    }
}

impl Default for NtpChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct NtpFailure {
    cause: IncidentCause,
    message: String,
    details: Box<CheckDetails>,
}

impl NtpFailure {
    fn new(cause: IncidentCause, message: impl Into<String>) -> Self {
        Self {
            cause,
            message: message.into(),
            details: Box::new(CheckDetails::default()),
        }
    }

    fn with_details(mut self, details: CheckDetails) -> Self {
        self.details = Box::new(details);
        self
    }
}

fn invalid_config() -> NtpFailure {
    NtpFailure::new(IncidentCause::Unknown, "invalid NTP configuration")
}

fn malformed(message: impl Into<String>) -> NtpFailure {
    NtpFailure::new(IncidentCause::ResponseMismatch, message)
}

fn validate(config: &NtpMonitorConfig) -> Result<(), NtpFailure> {
    let valid_host = !config.host.trim().is_empty()
        && !config.host.contains("://")
        && !config.host.contains('@')
        && !config.host.chars().any(char::is_whitespace);
    if !valid_host
        || config.port == 0
        || !config.max_offset_ms.is_finite()
        || config.max_offset_ms < 0.0
    {
        return Err(invalid_config());
    }
    Ok(())
}

async fn resolve(config: &NtpMonitorConfig) -> Result<SocketAddr, NtpFailure> {
    tokio::net::lookup_host((config.host.as_str(), config.port))
        .await
        .map_err(|_| NtpFailure::new(IncidentCause::Dns, "NTP DNS resolution failed"))?
        .next()
        .ok_or_else(|| {
            NtpFailure::new(
                IncidentCause::Dns,
                "NTP DNS resolution returned no addresses",
            )
        })
}

fn send_failure(error: io::Error) -> NtpFailure {
    if error.kind() == io::ErrorKind::ConnectionRefused {
        NtpFailure::new(
            IncidentCause::ConnectionRefused,
            "NTP port unreachable during send",
        )
    } else {
        NtpFailure::new(IncidentCause::Unknown, "NTP send failed")
    }
}

fn receive_failure(error: io::Error) -> NtpFailure {
    if error.kind() == io::ErrorKind::ConnectionRefused {
        NtpFailure::new(IncidentCause::ConnectionRefused, "NTP port unreachable")
    } else {
        NtpFailure::new(IncidentCause::Unknown, "NTP receive failed")
    }
}

fn system_time_ticks(time: SystemTime) -> Result<i128, NtpFailure> {
    let duration = time.duration_since(UNIX_EPOCH).map_err(|_| {
        NtpFailure::new(
            IncidentCause::Unknown,
            "NTP local clock is outside the supported range",
        )
    })?;
    let seconds = duration.as_secs() as i128 + NTP_UNIX_EPOCH_OFFSET;
    let fraction = (i128::from(duration.subsec_nanos()) * NTP_TICKS_PER_SECOND) / 1_000_000_000;
    Ok(seconds * NTP_TICKS_PER_SECOND + fraction)
}

fn encode_timestamp(ticks: i128) -> [u8; 8] {
    let seconds = ticks.div_euclid(NTP_TICKS_PER_SECOND) as u32;
    let fraction = ticks.rem_euclid(NTP_TICKS_PER_SECOND) as u32;
    let mut encoded = [0; 8];
    encoded[..4].copy_from_slice(&seconds.to_be_bytes());
    encoded[4..].copy_from_slice(&fraction.to_be_bytes());
    encoded
}

fn decode_timestamp(bytes: &[u8], reference_ticks: i128) -> Option<i128> {
    if bytes.len() != 8 || bytes.iter().all(|byte| *byte == 0) {
        return None;
    }
    let seconds = i128::from(u32::from_be_bytes(bytes[..4].try_into().ok()?));
    let fraction = i128::from(u32::from_be_bytes(bytes[4..].try_into().ok()?));
    let reference_era = reference_ticks.div_euclid(NTP_TICKS_PER_ERA);
    let mut closest: Option<i128> = None;
    for era in reference_era - 1..=reference_era + 1 {
        let candidate = era * NTP_TICKS_PER_ERA + seconds * NTP_TICKS_PER_SECOND + fraction;
        if closest.is_none_or(|current| {
            candidate.abs_diff(reference_ticks) < current.abs_diff(reference_ticks)
        }) {
            closest = Some(candidate);
        }
    }
    closest
}

fn format_milliseconds(value: f64) -> String {
    if (value * 1000.0).round() == 0.0 {
        "0.000".to_string()
    } else {
        format!("{value:.3}")
    }
}

fn measurement_details(
    offset_ms: f64,
    round_trip_ms: f64,
    stratum: u8,
    max_offset_ms: f64,
) -> CheckDetails {
    let mut details = CheckDetails::default();
    details
        .extra
        .insert("ntp_offset_ms".to_string(), format_milliseconds(offset_ms));
    details.extra.insert(
        "ntp_round_trip_ms".to_string(),
        format_milliseconds(round_trip_ms),
    );
    details
        .extra
        .insert("ntp_stratum".to_string(), stratum.to_string());
    details.extra.insert(
        "ntp_max_abs_offset_ms".to_string(),
        format_milliseconds(max_offset_ms),
    );
    details
}

fn failure_result(monitor: &Monitor, start: Instant, failure: NtpFailure) -> CheckResult {
    CheckResult::failure(
        monitor.id,
        start.elapsed().as_millis() as u64,
        failure.message,
        failure.cause,
        *failure.details,
    )
}

async fn check_inner(
    checker: &NtpChecker,
    monitor: &Monitor,
    config: &NtpMonitorConfig,
) -> Result<CheckResult, NtpFailure> {
    let remote = resolve(config).await?;
    let bind_address = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_address).await.map_err(send_failure)?;
    let transmitted_at = (checker.clock)();
    let transmitted_ticks = system_time_ticks(transmitted_at)?;
    let transmit_timestamp = encode_timestamp(transmitted_ticks);
    let mut request = [0; NTP_PACKET_BYTES];
    request[0] = 0x23;
    request[40..48].copy_from_slice(&transmit_timestamp);
    let sent = socket
        .send_to(&request, remote)
        .await
        .map_err(send_failure)?;
    if sent != request.len() {
        return Err(NtpFailure::new(IncidentCause::Unknown, "NTP send failed"));
    }

    let mut buffer = [0; 512];
    let (received, peer) = socket
        .recv_from(&mut buffer)
        .await
        .map_err(receive_failure)?;
    let received_at = (checker.clock)();
    let received_ticks = system_time_ticks(received_at)?;
    if peer != remote {
        return Err(malformed("NTP response origin mismatch"));
    }
    if received != NTP_PACKET_BYTES {
        return Err(malformed("NTP response must contain exactly 48 bytes"));
    }
    let response = &buffer[..received];
    if response[0] & 0b0000_0111 != 4 {
        return Err(malformed("NTP response has an invalid mode"));
    }
    if (response[0] >> 3) & 0b0000_0111 != 4 {
        return Err(malformed("NTP response has an invalid version"));
    }
    if response[24..32] != request[40..48] {
        return Err(malformed("NTP response originate timestamp mismatch"));
    }
    if response[0] >> 6 == 3 {
        return Err(malformed("NTP server is unsynchronized"));
    }
    if !(1..=15).contains(&response[1]) {
        return Err(malformed(
            "NTP response has an invalid or unsynchronized stratum",
        ));
    }
    let Some(server_receive) = decode_timestamp(&response[32..40], received_ticks) else {
        return Err(malformed(
            "NTP response contains an invalid receive timestamp",
        ));
    };
    let Some(server_transmit) = decode_timestamp(&response[40..48], received_ticks) else {
        return Err(malformed(
            "NTP response contains an invalid transmit timestamp",
        ));
    };
    if server_transmit < server_receive {
        return Err(malformed("NTP response timestamps are not chronological"));
    }

    let offset_numerator =
        (server_receive - transmitted_ticks) + (server_transmit - received_ticks);
    let offset_ms = offset_numerator as f64 * 1000.0 / (2.0 * NTP_TICKS_PER_SECOND as f64);
    let round_trip_ticks =
        (received_ticks - transmitted_ticks) - (server_transmit - server_receive);
    let round_trip_ms = round_trip_ticks as f64 * 1000.0 / NTP_TICKS_PER_SECOND as f64;
    if !offset_ms.is_finite() || !round_trip_ms.is_finite() || round_trip_ticks < 0 {
        return Err(malformed("NTP response produced invalid time measurements"));
    }
    let details = measurement_details(offset_ms, round_trip_ms, response[1], config.max_offset_ms);
    if offset_ms.abs() > config.max_offset_ms {
        return Err(NtpFailure::new(
            IncidentCause::ClockDrift,
            format!(
                "NTP absolute clock offset {:.3} ms exceeds threshold {:.3} ms",
                offset_ms.abs(),
                config.max_offset_ms
            ),
        )
        .with_details(details));
    }
    Ok(CheckResult::success(monitor.id, 0, details))
}

#[async_trait]
impl Checker for NtpChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let config = match &monitor.config {
            MonitorConfig::Ntp(config) => config,
            _ => anyhow::bail!("Invalid config type for NTP checker"),
        };
        let start = Instant::now();
        if let Err(failure) = validate(config) {
            return Ok(failure_result(monitor, start, failure));
        }
        match tokio::time::timeout(
            Duration::from_secs(monitor.timeout_seconds),
            check_inner(self, monitor, config),
        )
        .await
        {
            Ok(Ok(mut result)) => {
                result.latency_ms = start.elapsed().as_millis() as u64;
                Ok(result)
            }
            Ok(Err(failure)) => Ok(failure_result(monitor, start, failure)),
            Err(_) => Ok(failure_result(
                monitor,
                start,
                NtpFailure::new(
                    IncidentCause::Timeout,
                    format!(
                        "NTP check timed out after {} seconds",
                        monitor.timeout_seconds
                    ),
                ),
            )),
        }
    }
}
