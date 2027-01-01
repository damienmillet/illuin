use crate::Checker;
use async_trait::async_trait;
use hickory_resolver::{
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::{RData, RecordType},
    Resolver, TokioResolver,
};
use illuin_core::{
    CheckDetails, CheckResult, DnsRecordType, IncidentCause, Monitor, MonitorConfig,
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

pub struct DnsChecker;

impl DnsChecker {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DnsChecker {
    fn default() -> Self {
        Self::new()
    }
}

fn build_resolver(address: Option<&str>) -> anyhow::Result<TokioResolver> {
    let Some(address) = address else {
        return Ok(TokioResolver::builder_tokio()?.build()?);
    };
    let address: SocketAddr = address.parse()?;
    let mut connection = ConnectionConfig::udp();
    connection.port = address.port();
    let name_server = NameServerConfig::new(address.ip(), true, vec![connection]);
    let config = ResolverConfig::from_name_servers(vec![name_server]);
    Ok(Resolver::builder_with_config(config, TokioRuntimeProvider::default()).build()?)
}

fn hickory_record_type(record_type: DnsRecordType) -> RecordType {
    match record_type {
        DnsRecordType::A => RecordType::A,
        DnsRecordType::Aaaa => RecordType::AAAA,
        DnsRecordType::Cname => RecordType::CNAME,
        DnsRecordType::Txt => RecordType::TXT,
    }
}

fn normalize_name(value: &str) -> String {
    value.trim_end_matches('.').to_ascii_lowercase()
}

fn record_matches(record_type: DnsRecordType, expected: Option<&str>, data: &RData) -> bool {
    match (record_type, data) {
        (DnsRecordType::A, RData::A(address)) => expected.is_none_or(|expected| {
            expected
                .parse::<Ipv4Addr>()
                .is_ok_and(|expected| expected == address.0)
        }),
        (DnsRecordType::Aaaa, RData::AAAA(address)) => expected.is_none_or(|expected| {
            expected
                .parse::<Ipv6Addr>()
                .is_ok_and(|expected| expected == address.0)
        }),
        (DnsRecordType::Cname, RData::CNAME(name)) => expected
            .is_none_or(|expected| normalize_name(&name.0.to_string()) == normalize_name(expected)),
        (DnsRecordType::Txt, RData::TXT(txt)) => expected.is_none_or(|expected| {
            let actual = txt
                .txt_data
                .iter()
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<String>();
            actual == expected
        }),
        _ => false,
    }
}

#[async_trait]
impl Checker for DnsChecker {
    async fn check(&self, monitor: &Monitor) -> anyhow::Result<CheckResult> {
        let (host, record_type, expected_value, resolver_address) = match &monitor.config {
            MonitorConfig::Dns {
                host,
                record_type,
                expected_value,
                resolver,
            } => (
                host.as_str(),
                *record_type,
                expected_value.as_deref(),
                resolver.as_deref(),
            ),
            _ => anyhow::bail!("Invalid config type for DNS checker"),
        };
        let start = Instant::now();
        let mut details = CheckDetails::default();
        details
            .extra
            .insert("record_type".to_string(), record_type.as_str().to_string());

        let resolver = match build_resolver(resolver_address) {
            Ok(resolver) => resolver,
            Err(error) => {
                return Ok(CheckResult::failure(
                    monitor.id,
                    start.elapsed().as_millis() as u64,
                    error.to_string(),
                    IncidentCause::Dns,
                    details,
                ));
            }
        };
        let response = tokio::time::timeout(
            Duration::from_secs(monitor.timeout_seconds),
            resolver.lookup(host, hickory_record_type(record_type)),
        )
        .await;
        let lookup = match response {
            Ok(Ok(lookup)) => lookup,
            Ok(Err(error)) => {
                return Ok(CheckResult::failure(
                    monitor.id,
                    start.elapsed().as_millis() as u64,
                    error.to_string(),
                    IncidentCause::Dns,
                    details,
                ));
            }
            Err(_) => {
                return Ok(CheckResult::failure(
                    monitor.id,
                    start.elapsed().as_millis() as u64,
                    "DNS check timed out".to_string(),
                    IncidentCause::Dns,
                    details,
                ));
            }
        };

        let answer_count = lookup.answers().len();
        let matching_answers = lookup
            .answers()
            .iter()
            .filter(|record| record_matches(record_type, expected_value, &record.data))
            .count();
        details
            .extra
            .insert("answer_count".to_string(), answer_count.to_string());
        let latency = start.elapsed().as_millis() as u64;

        if matching_answers == 0 {
            return Ok(CheckResult::failure(
                monitor.id,
                latency,
                format!("DNS response did not contain the expected {record_type} record"),
                IncidentCause::Dns,
                details,
            ));
        }

        Ok(CheckResult::success(monitor.id, latency, details))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        op::{Message, OpCode, ResponseCode},
        rr::{
            rdata::{A, AAAA, CNAME, TXT},
            Record,
        },
    };
    use illuin_core::MonitorType;
    use tokio::{net::UdpSocket, task::JoinHandle};
    use uuid::Uuid;

    async fn spawn_dns_fixture() -> (SocketAddr, JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let mut buffer = [0u8; 512];
                let Ok((length, source)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                let Ok(request) = Message::from_vec(&buffer[..length]) else {
                    continue;
                };
                let Some(query) = request.queries.first().cloned() else {
                    continue;
                };
                let name = query.name().clone();
                if name.to_string() == "timeout.test." {
                    continue;
                }

                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.metadata.authoritative = true;
                response.metadata.recursion_available = true;
                response.add_query(query);
                match name.to_string().as_str() {
                    "a.test." => {
                        response.add_answer(Record::from_rdata(
                            name.clone(),
                            60,
                            RData::A(A("192.0.2.1".parse().unwrap())),
                        ));
                    }
                    "aaaa.test." => {
                        response.add_answer(Record::from_rdata(
                            name.clone(),
                            60,
                            RData::AAAA(AAAA("2001:db8::1".parse().unwrap())),
                        ));
                    }
                    "cname.test." => {
                        response.add_answer(Record::from_rdata(
                            name.clone(),
                            60,
                            RData::CNAME(CNAME("target.test.".parse().unwrap())),
                        ));
                    }
                    "txt.test." => {
                        response.add_answer(Record::from_rdata(
                            name.clone(),
                            60,
                            RData::TXT(TXT::try_new(vec![b"hello".to_vec()].into_iter()).unwrap()),
                        ));
                    }
                    "wrong.test." => {
                        response.add_answer(Record::from_rdata(
                            name.clone(),
                            60,
                            RData::A(A("192.0.2.2".parse().unwrap())),
                        ));
                    }
                    _ => response.metadata.response_code = ResponseCode::NXDomain,
                }
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, source).await;
                }
            }
        });
        (address, handle)
    }

    fn monitor(
        host: &str,
        record_type: DnsRecordType,
        expected_value: Option<&str>,
        resolver: SocketAddr,
    ) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: host.to_string(),
            monitor_type: MonitorType::Dns,
            config: MonitorConfig::Dns {
                host: host.to_string(),
                record_type,
                expected_value: expected_value.map(str::to_string),
                resolver: Some(resolver.to_string()),
            },
            interval_seconds: 60,
            timeout_seconds: 1,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    #[tokio::test]
    async fn resolves_supported_records_and_rejects_failures() {
        let (resolver, server) = spawn_dns_fixture().await;
        for (host, record_type, expected) in [
            ("a.test.", DnsRecordType::A, Some("192.0.2.1")),
            ("aaaa.test.", DnsRecordType::Aaaa, Some("2001:db8::1")),
            ("cname.test.", DnsRecordType::Cname, Some("target.test")),
            ("txt.test.", DnsRecordType::Txt, Some("hello")),
        ] {
            let result = DnsChecker::new()
                .check(&monitor(host, record_type, expected, resolver))
                .await
                .unwrap();
            assert!(result.success, "{host}: {:?}", result.error);
            assert_eq!(
                result.details.extra.get("answer_count").map(String::as_str),
                Some("1")
            );
        }

        let mismatch = DnsChecker::new()
            .check(&monitor(
                "wrong.test.",
                DnsRecordType::A,
                Some("192.0.2.1"),
                resolver,
            ))
            .await
            .unwrap();
        assert!(!mismatch.success);
        assert_eq!(mismatch.cause, Some(IncidentCause::Dns));

        let nxdomain = DnsChecker::new()
            .check(&monitor("nx.test.", DnsRecordType::A, None, resolver))
            .await
            .unwrap();
        assert!(!nxdomain.success);
        assert_eq!(nxdomain.cause, Some(IncidentCause::Dns));

        let timeout = DnsChecker::new()
            .check(&monitor("timeout.test.", DnsRecordType::A, None, resolver))
            .await
            .unwrap();
        assert!(!timeout.success);
        assert_eq!(timeout.cause, Some(IncidentCause::Dns));
        assert!(timeout.error.unwrap().contains("timed out"));

        server.abort();
    }
}
