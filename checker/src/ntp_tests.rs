use crate::{ntp::NtpChecker, Checker};
use anyhow::ensure;
use illuin_core::{
    CheckResult, IncidentCause, Monitor, MonitorConfig, MonitorType, NtpMonitorConfig,
};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::UdpSocket, task::JoinHandle};
use uuid::Uuid;

const NTP_UNIX_EPOCH_OFFSET: i64 = 2_208_988_800;

fn test_start() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn encode_timestamp(time: SystemTime) -> [u8; 8] {
    let duration = time.duration_since(UNIX_EPOCH).unwrap();
    let seconds = (duration.as_secs() as i64 + NTP_UNIX_EPOCH_OFFSET) as u32;
    let fraction = ((u64::from(duration.subsec_nanos())) << 32) / 1_000_000_000;
    let mut encoded = [0; 8];
    encoded[..4].copy_from_slice(&seconds.to_be_bytes());
    encoded[4..].copy_from_slice(&(fraction as u32).to_be_bytes());
    encoded
}

fn offset_time(base: SystemTime, offset_ms: f64) -> SystemTime {
    let duration = Duration::from_secs_f64(offset_ms.abs() / 1000.0);
    if offset_ms.is_sign_negative() {
        base - duration
    } else {
        base + duration
    }
}

#[derive(Clone)]
struct FixtureOptions {
    start: SystemTime,
    client_elapsed: Duration,
    round_trip: Duration,
    offset_ms: f64,
    leap: u8,
    version: u8,
    mode: u8,
    stratum: u8,
    delay: Duration,
    malformed_response: Option<Vec<u8>>,
    wrong_originate: bool,
    zero_receive: bool,
    zero_transmit: bool,
    spoofed_origin: bool,
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            start: test_start(),
            client_elapsed: Duration::from_millis(40),
            round_trip: Duration::from_millis(20),
            offset_ms: 0.0,
            leap: 0,
            version: 4,
            mode: 4,
            stratum: 2,
            delay: Duration::ZERO,
            malformed_response: None,
            wrong_originate: false,
            zero_receive: false,
            zero_transmit: false,
            spoofed_origin: false,
        }
    }
}

struct RunningFixture {
    port: u16,
    start: SystemTime,
    client_elapsed: Duration,
    handle: JoinHandle<anyhow::Result<()>>,
}

impl RunningFixture {
    async fn stop(self) {
        tokio::time::timeout(Duration::from_secs(4), self.handle)
            .await
            .expect("NTP fixture timed out")
            .expect("NTP fixture panicked")
            .expect("NTP fixture failed");
    }
}

async fn spawn_fixture(options: FixtureOptions) -> RunningFixture {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let start = options.start;
    let client_elapsed = options.client_elapsed;
    let handle = tokio::spawn(async move {
        let mut request = [0; 48];
        let (received, peer) = socket.recv_from(&mut request).await?;
        ensure!(received == request.len(), "unexpected request length");
        ensure!(request[0] == 0x23, "request must be LI=0, VN=4, mode=3");
        ensure!(request[1..40].iter().all(|byte| *byte == 0));
        ensure!(
            request[40..] == encode_timestamp(start),
            "unexpected transmit time"
        );

        if !options.delay.is_zero() {
            tokio::time::sleep(options.delay).await;
        }

        let response = if let Some(response) = options.malformed_response {
            response
        } else {
            let client_receive = start + options.client_elapsed;
            let round_trip_ms = options.round_trip.as_secs_f64() * 1000.0;
            let server_receive = offset_time(start, options.offset_ms + round_trip_ms / 2.0);
            let server_transmit =
                offset_time(client_receive, options.offset_ms - round_trip_ms / 2.0);
            let mut response = [0; 48];
            response[0] = (options.leap << 6) | (options.version << 3) | options.mode;
            response[1] = options.stratum;
            response[24..32].copy_from_slice(&request[40..48]);
            response[32..40].copy_from_slice(&encode_timestamp(server_receive));
            response[40..48].copy_from_slice(&encode_timestamp(server_transmit));
            if options.wrong_originate {
                response[24] ^= 0xff;
            }
            if options.zero_receive {
                response[32..40].fill(0);
            }
            if options.zero_transmit {
                response[40..48].fill(0);
            }
            response.to_vec()
        };

        if options.spoofed_origin {
            let rogue = UdpSocket::bind("127.0.0.1:0").await?;
            rogue.send_to(&response, peer).await?;
        } else {
            socket.send_to(&response, peer).await?;
        }
        Ok(())
    });
    RunningFixture {
        port,
        start,
        client_elapsed,
        handle,
    }
}

fn base_config(port: u16) -> NtpMonitorConfig {
    NtpMonitorConfig {
        host: "127.0.0.1".to_string(),
        port,
        max_offset_ms: 100.0,
    }
}

fn monitor(config: NtpMonitorConfig) -> Monitor {
    Monitor {
        id: Uuid::new_v4(),
        name: "NTP test".to_string(),
        monitor_type: MonitorType::Ntp,
        config: MonitorConfig::Ntp(config),
        interval_seconds: 60,
        timeout_seconds: 1,
        retries: 1,
        enabled: true,
        group: None,
        tags: Vec::new(),
    }
}

fn checker_at(start: SystemTime, elapsed: Duration) -> (NtpChecker, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let clock_calls = Arc::clone(&calls);
    let checker = NtpChecker::with_clock(move || {
        if clock_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            start
        } else {
            start + elapsed
        }
    });
    (checker, calls)
}

fn assert_failure(result: &CheckResult, cause: IncidentCause, message: &str) {
    assert!(!result.success);
    assert_eq!(result.cause, Some(cause), "{:?}", result.error);
    assert!(
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains(message)),
        "expected {message:?} in {:?}",
        result.error
    );
}

#[tokio::test]
async fn ntp_synchronized_response_uses_read_only_clock_samples() {
    let fixture = spawn_fixture(FixtureOptions::default()).await;
    let (checker, calls) = checker_at(fixture.start, fixture.client_elapsed);
    let result = checker
        .check(&monitor(base_config(fixture.port)))
        .await
        .unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        result
            .details
            .extra
            .get("ntp_offset_ms")
            .map(String::as_str),
        Some("0.000")
    );
    assert_eq!(
        result
            .details
            .extra
            .get("ntp_round_trip_ms")
            .map(String::as_str),
        Some("20.000")
    );
    assert_eq!(
        result.details.extra.get("ntp_stratum").map(String::as_str),
        Some("2")
    );
    assert_eq!(
        result
            .details
            .extra
            .get("ntp_max_abs_offset_ms")
            .map(String::as_str),
        Some("100.000")
    );
    fixture.stop().await;
}

#[tokio::test]
async fn ntp_timestamps_reconstruct_the_current_era() {
    let fixture = spawn_fixture(FixtureOptions {
        start: UNIX_EPOCH + Duration::from_secs(2_200_000_000),
        ..FixtureOptions::default()
    })
    .await;
    let (checker, _) = checker_at(fixture.start, fixture.client_elapsed);
    let result = checker
        .check(&monitor(base_config(fixture.port)))
        .await
        .unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(
        result
            .details
            .extra
            .get("ntp_offset_ms")
            .map(String::as_str),
        Some("0.000")
    );
    assert_eq!(
        result
            .details
            .extra
            .get("ntp_round_trip_ms")
            .map(String::as_str),
        Some("20.000")
    );
    fixture.stop().await;
}

#[tokio::test]
async fn ntp_positive_and_negative_drift_are_measured_and_thresholded() {
    for offset_ms in [12.5, -12.5, 100.0, -100.0, 250.0, -250.0] {
        let fixture = spawn_fixture(FixtureOptions {
            offset_ms,
            ..FixtureOptions::default()
        })
        .await;
        let (checker, _) = checker_at(fixture.start, fixture.client_elapsed);
        let result = checker
            .check(&monitor(base_config(fixture.port)))
            .await
            .unwrap();
        let expected_offset = format!("{offset_ms:.3}");
        assert_eq!(
            result
                .details
                .extra
                .get("ntp_offset_ms")
                .map(String::as_str),
            Some(expected_offset.as_str())
        );
        if offset_ms.abs() <= 100.0 {
            assert!(result.success, "{:?}", result.error);
        } else {
            assert_failure(&result, IncidentCause::ClockDrift, "exceeds threshold");
            assert!(result.error.unwrap().contains("100.000"));
        }
        fixture.stop().await;
    }
}

#[tokio::test]
async fn ntp_malformed_unsynchronized_and_spoofed_responses_are_rejected() {
    let cases = [
        (
            FixtureOptions {
                malformed_response: Some(vec![0; 47]),
                ..FixtureOptions::default()
            },
            "48 bytes",
        ),
        (
            FixtureOptions {
                stratum: 0,
                ..FixtureOptions::default()
            },
            "stratum",
        ),
        (
            FixtureOptions {
                stratum: 16,
                ..FixtureOptions::default()
            },
            "stratum",
        ),
        (
            FixtureOptions {
                leap: 3,
                ..FixtureOptions::default()
            },
            "unsynchronized",
        ),
        (
            FixtureOptions {
                mode: 3,
                ..FixtureOptions::default()
            },
            "mode",
        ),
        (
            FixtureOptions {
                version: 3,
                ..FixtureOptions::default()
            },
            "version",
        ),
        (
            FixtureOptions {
                wrong_originate: true,
                ..FixtureOptions::default()
            },
            "originate",
        ),
        (
            FixtureOptions {
                zero_receive: true,
                ..FixtureOptions::default()
            },
            "timestamp",
        ),
        (
            FixtureOptions {
                zero_transmit: true,
                ..FixtureOptions::default()
            },
            "timestamp",
        ),
        (
            FixtureOptions {
                spoofed_origin: true,
                ..FixtureOptions::default()
            },
            "origin",
        ),
    ];

    for (options, message) in cases {
        let fixture = spawn_fixture(options).await;
        let (checker, _) = checker_at(fixture.start, fixture.client_elapsed);
        let result = checker
            .check(&monitor(base_config(fixture.port)))
            .await
            .unwrap();
        assert_failure(&result, IncidentCause::ResponseMismatch, message);
        assert!(!result.error.unwrap().contains("127.0.0.1"));
        fixture.stop().await;
    }
}

#[tokio::test]
async fn ntp_timeout_and_invalid_configuration_are_distinct_and_redacted() {
    let fixture = spawn_fixture(FixtureOptions {
        delay: Duration::from_millis(1500),
        ..FixtureOptions::default()
    })
    .await;
    let (checker, calls) = checker_at(fixture.start, fixture.client_elapsed);
    let result = checker
        .check(&monitor(base_config(fixture.port)))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Timeout, "timed out");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!result.error.unwrap().contains("127.0.0.1"));
    fixture.stop().await;

    for config in [
        NtpMonitorConfig {
            host: "user:super-secret@example.com".to_string(),
            ..base_config(123)
        },
        NtpMonitorConfig {
            port: 0,
            ..base_config(123)
        },
        NtpMonitorConfig {
            max_offset_ms: f64::NAN,
            ..base_config(123)
        },
    ] {
        let (checker, calls) = checker_at(test_start(), Duration::from_millis(40));
        let result = checker.check(&monitor(config)).await.unwrap();
        assert_failure(&result, IncidentCause::Unknown, "configuration");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!result.error.unwrap().contains("super-secret"));
    }
}
