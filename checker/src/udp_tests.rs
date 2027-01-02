use crate::{udp::UdpChecker, Checker};
use anyhow::ensure;
use illuin_core::{
    CheckResult, IncidentCause, Monitor, MonitorConfig, MonitorType, UdpEncoding, UdpMonitorConfig,
};
use tokio::{net::UdpSocket, task::JoinHandle};
use uuid::Uuid;

fn base_config(port: u16) -> UdpMonitorConfig {
    UdpMonitorConfig {
        host: "127.0.0.1".to_string(),
        port,
        payload: "ping".to_string(),
        payload_encoding: UdpEncoding::Text,
        expected_response: Some("pong".to_string()),
        response_encoding: UdpEncoding::Text,
        max_response_bytes: 1024,
        send_only: false,
    }
}

fn monitor(config: UdpMonitorConfig) -> Monitor {
    Monitor {
        id: Uuid::new_v4(),
        name: "UDP test".to_string(),
        monitor_type: MonitorType::Udp,
        config: MonitorConfig::Udp(config),
        interval_seconds: 60,
        timeout_seconds: 1,
        retries: 1,
        enabled: true,
        group: None,
        tags: Vec::new(),
    }
}

async fn spawn_fixture(
    expected_request: Vec<u8>,
    response: Option<Vec<u8>>,
) -> (u16, JoinHandle<anyhow::Result<()>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let mut buffer = vec![0; 65_535];
        let (received, peer) = socket.recv_from(&mut buffer).await?;
        ensure!(buffer[..received] == expected_request, "unexpected request");
        if let Some(response) = response {
            let sent = socket.send_to(&response, peer).await?;
            ensure!(sent == response.len(), "incomplete response send");
        }
        Ok(())
    });
    (port, handle)
}

async fn assert_server(server: JoinHandle<anyhow::Result<()>>) {
    tokio::time::timeout(std::time::Duration::from_secs(3), server)
        .await
        .expect("fixture timed out")
        .expect("fixture panicked")
        .expect("fixture failed");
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
async fn udp_text_and_hex_payloads_require_exact_response_datagrams() {
    for (payload, payload_encoding, expected, response_encoding, request, response) in [
        (
            "ping",
            UdpEncoding::Text,
            "pong",
            UdpEncoding::Text,
            b"ping".to_vec(),
            b"pong".to_vec(),
        ),
        (
            "00ff10",
            UdpEncoding::Hex,
            "80ff",
            UdpEncoding::Hex,
            vec![0x00, 0xff, 0x10],
            vec![0x80, 0xff],
        ),
    ] {
        let (port, server) = spawn_fixture(request.clone(), Some(response.clone())).await;
        let mut config = base_config(port);
        config.payload = payload.to_string();
        config.payload_encoding = payload_encoding;
        config.expected_response = Some(expected.to_string());
        config.response_encoding = response_encoding;
        let result = UdpChecker::new().check(&monitor(config)).await.unwrap();
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.cause, None);
        assert_eq!(
            result.details.extra.get("udp_mode").map(String::as_str),
            Some("request_response")
        );
        assert_eq!(
            result
                .details
                .extra
                .get("payload_bytes")
                .map(String::as_str),
            Some(request.len().to_string().as_str())
        );
        assert_eq!(
            result
                .details
                .extra
                .get("response_bytes")
                .map(String::as_str),
            Some(response.len().to_string().as_str())
        );
        assert_server(server).await;
    }
}

#[tokio::test]
async fn udp_send_only_succeeds_after_the_datagram_send() {
    let request = vec![0x00, 0xff, 0x10];
    let (port, server) = spawn_fixture(request.clone(), None).await;
    let mut config = base_config(port);
    config.payload = "00ff10".to_string();
    config.payload_encoding = UdpEncoding::Hex;
    config.expected_response = None;
    config.send_only = true;
    let result = UdpChecker::new().check(&monitor(config)).await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(
        result.details.extra.get("udp_mode").map(String::as_str),
        Some("send_only")
    );
    assert_eq!(
        result
            .details
            .extra
            .get("payload_bytes")
            .map(String::as_str),
        Some(request.len().to_string().as_str())
    );
    assert!(!result.details.extra.contains_key("response_bytes"));
    assert_server(server).await;
}

#[tokio::test]
async fn udp_mismatch_timeout_and_oversize_responses_are_distinct_and_redacted() {
    let (port, server) =
        spawn_fixture(b"ping".to_vec(), Some(b"super-secret-actual".to_vec())).await;
    let mut config = base_config(port);
    config.expected_response = Some("super-secret-expected".to_string());
    let result = UdpChecker::new().check(&monitor(config)).await.unwrap();
    assert_failure(&result, IncidentCause::ResponseMismatch, "mismatch");
    let error = result.error.unwrap();
    assert!(!error.contains("super-secret-expected"));
    assert!(!error.contains("super-secret-actual"));
    assert!(!error.contains("ping"));
    assert_server(server).await;

    let (port, server) = spawn_fixture(b"timeout-secret".to_vec(), None).await;
    let mut config = base_config(port);
    config.payload = "timeout-secret".to_string();
    let result = UdpChecker::new().check(&monitor(config)).await.unwrap();
    assert_failure(&result, IncidentCause::Timeout, "timed out");
    assert!(!result.error.unwrap().contains("timeout-secret"));
    assert_server(server).await;

    let (port, server) = spawn_fixture(b"ping".to_vec(), Some(vec![b'x'; 17])).await;
    let mut config = base_config(port);
    config.max_response_bytes = 16;
    config.expected_response = Some("0123456789abcdef".to_string());
    let result = UdpChecker::new().check(&monitor(config)).await.unwrap();
    assert_failure(&result, IncidentCause::ResponseMismatch, "exceeded");
    assert_server(server).await;
}

#[tokio::test]
async fn udp_unreachable_send_and_malformed_config_fail_safely() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unreachable_port = socket.local_addr().unwrap().port();
    drop(socket);
    let result = UdpChecker::new()
        .check(&monitor(base_config(unreachable_port)))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::ConnectionRefused, "unreachable");

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let mut oversized = base_config(port);
    oversized.payload = "x".repeat(65_508);
    let result = UdpChecker::new().check(&monitor(oversized)).await.unwrap();
    assert_failure(&result, IncidentCause::Unknown, "send");
    assert!(result.error.unwrap().len() < 200);
    drop(socket);

    let mut malformed_payload = base_config(9);
    malformed_payload.payload = "super-secret-payload".to_string();
    malformed_payload.payload_encoding = UdpEncoding::Hex;
    let result = UdpChecker::new()
        .check(&monitor(malformed_payload))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Unknown, "configuration");
    assert!(!result.error.unwrap().contains("super-secret"));

    let mut malformed_response = base_config(9);
    malformed_response.expected_response = Some("super-secret-response".to_string());
    malformed_response.response_encoding = UdpEncoding::Hex;
    let result = UdpChecker::new()
        .check(&monitor(malformed_response))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Unknown, "configuration");
    assert!(!result.error.unwrap().contains("super-secret"));

    let mut contradictory = base_config(9);
    contradictory.send_only = true;
    let result = UdpChecker::new()
        .check(&monitor(contradictory))
        .await
        .unwrap();
    assert_failure(&result, IncidentCause::Unknown, "configuration");
}
