use clap::Args;
use illuin_core::{Config, MonitorConfig};
use serde::Serialize;
use std::{io, path::Path, time::Duration};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Args, Debug)]
pub struct DoctorArgs {
    /// Path to the configuration file
    #[arg(short, long, default_value = "illuin.toml")]
    pub config: String,

    /// Path to the SQLite database
    #[arg(short, long)]
    pub database: Option<String>,

    /// Host to check for the server bind
    #[arg(long)]
    pub host: Option<String>,

    /// Port to check for the server bind
    #[arg(short, long)]
    pub port: Option<u16>,

    /// Emit machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticStatus {
    Pass,
    Fail,
    Skip,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Diagnostic {
    pub name: String,
    pub status: DiagnosticStatus,
    pub message: String,
}

impl Diagnostic {
    fn pass(name: &str, message: String) -> Self {
        Self {
            name: name.to_string(),
            status: DiagnosticStatus::Pass,
            message,
        }
    }

    fn fail(name: &str, message: String) -> Self {
        Self {
            name: name.to_string(),
            status: DiagnosticStatus::Fail,
            message,
        }
    }

    fn skip(name: &str, message: String) -> Self {
        Self {
            name: name.to_string(),
            status: DiagnosticStatus::Skip,
            message,
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DoctorReport {
    pub checks: Vec<Diagnostic>,
}

impl DoctorReport {
    pub fn exit_code(&self) -> i32 {
        if self
            .checks
            .iter()
            .any(|check| check.status == DiagnosticStatus::Fail)
        {
            1
        } else {
            0
        }
    }

    pub fn render_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn render_human(&self) -> String {
        self.checks
            .iter()
            .map(|check| {
                let status = match check.status {
                    DiagnosticStatus::Pass => "pass",
                    DiagnosticStatus::Fail => "fail",
                    DiagnosticStatus::Skip => "skip",
                };
                format!("{}: {} - {}", check.name, status, check.message)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[derive(Debug)]
enum DatabaseProbe {
    NotSqlite,
    MissingSchema,
    Corrupt,
    Unreadable(String),
}

fn probe_database_readonly(path: &str) -> Result<(), DatabaseProbe> {
    let connection =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| DatabaseProbe::Unreadable(error.to_string()))?;
    let quick_check = connection
        .pragma_query_value(None, "quick_check", |row| row.get::<_, String>(0))
        .map_err(classify_sqlite_error)?;
    if quick_check != "ok" {
        return Err(DatabaseProbe::Corrupt);
    }
    let monitors_table = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'monitors'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(classify_sqlite_error)?;
    if monitors_table == 0 {
        return Err(DatabaseProbe::MissingSchema);
    }
    Ok(())
}

fn classify_sqlite_error(error: rusqlite::Error) -> DatabaseProbe {
    if error.to_string().contains("not a database") {
        DatabaseProbe::NotSqlite
    } else {
        DatabaseProbe::Unreadable(error.to_string())
    }
}

fn sensitive_env_values() -> Vec<String> {
    std::env::vars()
        .filter(|(name, value)| {
            let name = name.to_ascii_uppercase();
            (name.contains("TOKEN")
                || name.contains("SECRET")
                || name.contains("PASSWORD")
                || name.contains("CREDENTIAL")
                || name.contains("API_KEY"))
                && value.len() >= 4
        })
        .map(|(_, value)| value)
        .collect()
}

fn collect_config_secrets(config: &Config, secrets: &mut Vec<String>) {
    if let Some(token) = &config.server.admin_token {
        secrets.push(token.clone());
    }
    for monitor in &config.monitors {
        if let MonitorConfig::Http {
            basic_auth_password,
            headers,
            ..
        } = &monitor.config
        {
            if let Some(password) = basic_auth_password {
                secrets.push(password.clone());
            }
            for (_, value) in headers {
                secrets.push(value.clone());
            }
        }
    }
}

fn redact_url_credentials(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme) = rest.find("://") {
        let (before, after_scheme) = rest.split_at(scheme + 3);
        result.push_str(before);
        let end = after_scheme
            .find(|character: char| {
                character.is_whitespace() || character == '\'' || character == '"'
            })
            .unwrap_or(after_scheme.len());
        let (candidate, tail) = after_scheme.split_at(end);
        let authority_end = candidate.find('/').unwrap_or(candidate.len());
        let (authority, path) = candidate.split_at(authority_end);
        if let Some(at) = authority.rfind('@') {
            result.push_str("[redacted]@");
            result.push_str(&authority[at + 1..]);
        } else {
            result.push_str(authority);
        }
        result.push_str(path);
        rest = tail;
    }
    result.push_str(rest);
    result
}

fn redact(input: &str, secrets: &[String]) -> String {
    let mut output = input.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            output = output.replace(secret.as_str(), "[redacted]");
        }
    }
    redact_url_credentials(&output)
}

fn check_configuration(path: &str, loaded: &anyhow::Result<Option<Config>>) -> Diagnostic {
    match loaded {
        Ok(Some(config)) => Diagnostic::pass(
            "configuration",
            format!(
                "configuration file '{path}' is valid ({} monitor(s))",
                config.monitors.len()
            ),
        ),
        Ok(None) => Diagnostic::skip(
            "configuration",
            format!("no configuration file at '{path}'; built-in defaults will be used"),
        ),
        Err(error) => Diagnostic::fail(
            "configuration",
            format!("configuration is invalid: {error:#}; fix the file and rerun the doctor"),
        ),
    }
}

async fn check_database(path: &str) -> Diagnostic {
    if path == ":memory:" {
        return Diagnostic::skip(
            "database",
            "in-memory database selected; no file to inspect".to_string(),
        );
    }
    match std::fs::metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Diagnostic::skip(
            "database",
            format!("database '{path}' does not exist yet; it will be created on first start"),
        ),
        Err(error) => Diagnostic::fail(
            "database",
            format!(
                "cannot access database '{path}': {error}; check the path and file permissions"
            ),
        ),
        Ok(metadata) if metadata.is_dir() => Diagnostic::fail(
            "database",
            format!("database path '{path}' is a directory; set database.path to a SQLite file"),
        ),
        Ok(_) => {
            let owned = path.to_string();
            let probe = tokio::task::spawn_blocking(move || probe_database_readonly(&owned)).await;
            match probe {
                Ok(Ok(())) => Diagnostic::pass(
                    "database",
                    format!("database '{path}' is readable and its schema is initialized"),
                ),
                Ok(Err(DatabaseProbe::NotSqlite)) => Diagnostic::fail(
                    "database",
                    format!("database '{path}' is not a valid SQLite database; fix database.path or restore a backup"),
                ),
                Ok(Err(DatabaseProbe::MissingSchema)) => Diagnostic::fail(
                    "database",
                    format!("database '{path}' has no schema; start 'illuin serve' once to apply migrations"),
                ),
                Ok(Err(DatabaseProbe::Corrupt)) => Diagnostic::fail(
                    "database",
                    format!("database '{path}' failed its integrity check; restore it from a backup"),
                ),
                Ok(Err(DatabaseProbe::Unreadable(error))) => Diagnostic::fail(
                    "database",
                    format!("cannot open database '{path}': {error}; check file permissions"),
                ),
                Err(error) => Diagnostic::fail(
                    "database",
                    format!("database probe failed: {error}; retry the doctor"),
                ),
            }
        }
    }
}

fn monitor_hosts(config: Option<&Config>) -> (Vec<String>, bool) {
    let mut hosts = Vec::new();
    let mut icmp_required = false;
    if let Some(config) = config {
        for monitor in &config.monitors {
            match &monitor.config {
                MonitorConfig::Http { url, .. } => {
                    if let Ok(parsed) = reqwest::Url::parse(url) {
                        if let Some(host) = parsed.host_str() {
                            hosts.push(host.to_string());
                        }
                    }
                }
                MonitorConfig::Tcp { host, .. }
                | MonitorConfig::Tls { host, .. }
                | MonitorConfig::StartTls { host, .. }
                | MonitorConfig::Dns { host, .. } => hosts.push(host.clone()),
                MonitorConfig::Postgres(config) | MonitorConfig::Mysql(config) => {
                    hosts.push(config.host.clone());
                }
                MonitorConfig::Udp(config) => {
                    hosts.push(config.host.clone());
                }
                MonitorConfig::Grpc(config) => {
                    hosts.push(config.host.clone());
                }
                MonitorConfig::Ntp(config) => {
                    hosts.push(config.host.clone());
                }
                MonitorConfig::Icmp { host, .. } => {
                    hosts.push(host.clone());
                    icmp_required = true;
                }
                MonitorConfig::Push { .. } => {}
            }
        }
    }
    hosts.sort();
    hosts.dedup();
    (hosts, icmp_required)
}

async fn check_dns(hosts: &[String]) -> Diagnostic {
    if hosts.is_empty() {
        return Diagnostic::skip(
            "dns",
            "no monitor hostnames configured; DNS resolution check skipped".to_string(),
        );
    }
    let mut failures = Vec::new();
    for host in hosts {
        let resolution = tokio::net::lookup_host((host.as_str(), 0u16));
        match tokio::time::timeout(PROBE_TIMEOUT, resolution).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => failures.push(host.clone()),
        }
    }
    if failures.is_empty() {
        Diagnostic::pass(
            "dns",
            format!("resolved {} monitor hostname(s)", hosts.len()),
        )
    } else {
        Diagnostic::fail(
            "dns",
            format!(
                "could not resolve: {}; check the DNS resolver configuration (/etc/resolv.conf) and the monitor hosts",
                failures.join(", ")
            ),
        )
    }
}

fn classify_ipv6_error(error: &io::Error) -> Diagnostic {
    if error.kind() == io::ErrorKind::AddrNotAvailable {
        Diagnostic::skip(
            "ipv6",
            "IPv6 is not available on this host; IPv6 monitors and IPv6 binding will fail"
                .to_string(),
        )
    } else {
        Diagnostic::fail(
            "ipv6",
            format!("IPv6 loopback bind failed: {error}; check the host network configuration"),
        )
    }
}

async fn check_ipv6() -> Diagnostic {
    match tokio::net::TcpListener::bind("[::1]:0").await {
        Ok(_) => Diagnostic::pass(
            "ipv6",
            "IPv6 loopback bind succeeded; IPv6 monitors can run".to_string(),
        ),
        Err(error) => classify_ipv6_error(&error),
    }
}

async fn check_icmp(required: bool) -> Diagnostic {
    if !required {
        return Diagnostic::skip(
            "icmp",
            "no ICMP monitors configured; raw ping capability check skipped".to_string(),
        );
    }
    let probe = tokio::process::Command::new("ping")
        .args(["-c", "1", "-W", "2", "127.0.0.1"])
        .output();
    match tokio::time::timeout(PROBE_TIMEOUT, probe).await {
        Ok(Ok(output)) if output.status.success() => Diagnostic::pass(
            "icmp",
            "ICMP ping capability is available for ICMP monitors".to_string(),
        ),
        Ok(Ok(_)) => Diagnostic::fail(
            "icmp",
            "ICMP ping failed; grant raw socket capability with 'sudo setcap cap_net_raw+ep <illuin-binary>' or run with appropriate privileges".to_string(),
        ),
        Ok(Err(error)) if error.kind() == io::ErrorKind::NotFound => Diagnostic::fail(
            "icmp",
            "the 'ping' executable was not found; install iputils-ping (Debian/Ubuntu) or iputils (Fedora)".to_string(),
        ),
        Ok(Err(error)) => Diagnostic::fail(
            "icmp",
            format!("could not execute 'ping': {error}; check its installation and permissions"),
        ),
        Err(_) => Diagnostic::fail(
            "icmp",
            "the ICMP probe timed out; check ping permissions and firewall rules".to_string(),
        ),
    }
}

async fn check_port(host: &str, port: u16) -> Diagnostic {
    match tokio::net::TcpListener::bind((host, port)).await {
        Ok(_) => Diagnostic::pass(
            "port",
            format!("port {port} on {host} is available for the server"),
        ),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => Diagnostic::fail(
            "port",
            format!("port {port} on {host} is already in use; stop the conflicting process or change server.port"),
        ),
        Err(error) => Diagnostic::fail(
            "port",
            format!("cannot bind {host}:{port}: {error}; check server.host and firewall rules"),
        ),
    }
}

pub async fn execute(args: &DoctorArgs) -> anyhow::Result<DoctorReport> {
    let loaded = super::serve::load_config(Path::new(&args.config));
    let config = loaded.as_ref().ok().and_then(|config| config.as_ref());

    let mut secrets = sensitive_env_values();
    if let Some(config) = config {
        collect_config_secrets(config, &mut secrets);
    }

    let database_path = args
        .database
        .clone()
        .or_else(|| std::env::var("ILLUIN_DATABASE").ok())
        .or_else(|| config.map(|config| config.database.path.clone()))
        .unwrap_or_else(|| "illuin.db".to_string());
    let host = args
        .host
        .clone()
        .or_else(|| std::env::var("ILLUIN_HOST").ok())
        .or_else(|| config.map(|config| config.server.host.clone()))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = args
        .port
        .or_else(|| {
            std::env::var("ILLUIN_PORT")
                .ok()
                .and_then(|port| port.parse::<u16>().ok())
        })
        .or_else(|| config.map(|config| config.server.port))
        .unwrap_or(8080);
    let (hosts, icmp_required) = monitor_hosts(config);

    let mut checks = vec![
        check_configuration(&args.config, &loaded),
        check_database(&database_path).await,
        check_dns(&hosts).await,
        check_ipv6().await,
        check_icmp(icmp_required).await,
        check_port(&host, port).await,
    ];
    for check in &mut checks {
        check.message = redact(&check.message, &secrets);
    }
    Ok(DoctorReport { checks })
}

pub async fn run(args: DoctorArgs) -> anyhow::Result<i32> {
    let report = execute(&args).await?;
    if args.json {
        println!("{}", report.render_json()?);
    } else {
        println!("{}", report.render_human());
    }
    Ok(report.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(directory: &Path, config: &str) -> DoctorArgs {
        let config_path = directory.join("illuin.toml");
        std::fs::write(&config_path, config).unwrap();
        DoctorArgs {
            config: config_path.to_string_lossy().into_owned(),
            database: Some(directory.join("doctor.db").to_string_lossy().into_owned()),
            host: Some("127.0.0.1".to_string()),
            port: None,
            json: false,
        }
    }

    async fn free_port() -> u16 {
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn find<'a>(report: &'a DoctorReport, name: &str) -> &'a Diagnostic {
        report
            .checks
            .iter()
            .find(|check| check.name == name)
            .unwrap()
    }

    #[tokio::test]
    async fn healthy_environment_passes_with_structured_results() {
        let directory = tempfile::tempdir().unwrap();
        let port = free_port().await;
        let mut arguments = args(
            directory.path(),
            "[[monitors]]\nname = \"Local\"\ntype = \"http\"\nurl = \"http://127.0.0.1:9/\"\n",
        );
        arguments.port = Some(port);
        let report = execute(&arguments).await.unwrap();
        assert_eq!(report.exit_code(), 0, "{}", report.render_human());
        let names = report
            .checks
            .iter()
            .map(|check| check.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec!["configuration", "database", "dns", "ipv6", "icmp", "port"]
        );
        assert_eq!(
            find(&report, "configuration").status,
            DiagnosticStatus::Pass
        );
        assert_eq!(find(&report, "database").status, DiagnosticStatus::Skip);
        assert_eq!(find(&report, "dns").status, DiagnosticStatus::Pass);
        assert_eq!(find(&report, "icmp").status, DiagnosticStatus::Skip);
        assert_eq!(find(&report, "port").status, DiagnosticStatus::Pass);
        assert!(matches!(
            find(&report, "ipv6").status,
            DiagnosticStatus::Pass | DiagnosticStatus::Skip
        ));
        let json = report.render_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["checks"].as_array().unwrap().len(), 6);
        assert_eq!(parsed["checks"][0]["status"], "pass");
        assert!(report.render_human().contains("configuration: pass"));
    }

    #[tokio::test]
    async fn occupied_port_and_invalid_config_fail() {
        let directory = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied = listener.local_addr().unwrap().port();
        let mut arguments = args(directory.path(), "not valid toml");
        arguments.port = Some(occupied);
        let report = execute(&arguments).await.unwrap();
        assert_eq!(report.exit_code(), 1);
        assert_eq!(
            find(&report, "configuration").status,
            DiagnosticStatus::Fail
        );
        assert_eq!(find(&report, "port").status, DiagnosticStatus::Fail);
        assert!(find(&report, "port").message.contains("already in use"));
        assert!(find(&report, "configuration")
            .message
            .contains("fix the file"));
    }

    #[tokio::test]
    async fn invalid_database_paths_fail_without_creating_files() {
        let directory = tempfile::tempdir().unwrap();
        let not_sqlite = directory.path().join("not-sqlite.db");
        std::fs::write(&not_sqlite, "this is not a sqlite database").unwrap();
        let mut arguments = args(
            directory.path(),
            "[[monitors]]\nname = \"Local\"\ntype = \"http\"\nurl = \"http://127.0.0.1:9/\"\n",
        );
        arguments.database = Some(not_sqlite.to_string_lossy().into_owned());
        arguments.port = Some(free_port().await);
        let report = execute(&arguments).await.unwrap();
        assert_eq!(find(&report, "database").status, DiagnosticStatus::Fail);
        assert!(find(&report, "database")
            .message
            .contains("not a valid SQLite database"));

        arguments.database = Some(directory.path().to_string_lossy().into_owned());
        let report = execute(&arguments).await.unwrap();
        assert_eq!(find(&report, "database").status, DiagnosticStatus::Fail);
        assert!(find(&report, "database").message.contains("is a directory"));

        let missing = directory.path().join("missing.db");
        arguments.database = Some(missing.to_string_lossy().into_owned());
        let report = execute(&arguments).await.unwrap();
        assert_eq!(find(&report, "database").status, DiagnosticStatus::Skip);
        assert!(!missing.exists(), "doctor must not create the database");
    }

    #[tokio::test]
    async fn dns_failure_is_deterministic() {
        let directory = tempfile::tempdir().unwrap();
        let mut arguments = args(
            directory.path(),
            "[[monitors]]\nname = \"Broken\"\ntype = \"http\"\nurl = \"http://nonexistent.invalid/\"\n",
        );
        arguments.port = Some(free_port().await);
        let report = execute(&arguments).await.unwrap();
        assert_eq!(find(&report, "dns").status, DiagnosticStatus::Fail);
        assert!(find(&report, "dns").message.contains("nonexistent.invalid"));
        assert_eq!(report.exit_code(), 1);
    }

    #[tokio::test]
    async fn doctor_does_not_modify_an_existing_database() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("existing.db");
        {
            let connection = rusqlite::Connection::open(&database).unwrap();
            for migration in illuin_storage::migrations::MIGRATIONS {
                connection.execute_batch(migration).unwrap();
            }
        }
        let before = std::fs::read(&database).unwrap();

        let mut arguments = args(
            directory.path(),
            "[[monitors]]\nname = \"Local\"\ntype = \"http\"\nurl = \"http://127.0.0.1:9/\"\n",
        );
        arguments.database = Some(database.to_string_lossy().into_owned());
        arguments.port = Some(free_port().await);
        let report = execute(&arguments).await.unwrap();
        assert_eq!(find(&report, "database").status, DiagnosticStatus::Pass);
        let after = std::fs::read(&database).unwrap();
        assert_eq!(before, after, "doctor must not rewrite the database");
    }

    #[tokio::test]
    async fn secrets_and_url_credentials_are_redacted() {
        let directory = tempfile::tempdir().unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let variable = format!("ILLUIN_DOCTOR_TEST_TOKEN_{suffix}");
        std::env::set_var(&variable, "doctor-secret-value");
        let mut arguments = args(directory.path(), "not valid toml");
        arguments.database = Some(
            directory
                .path()
                .join("doctor-secret-value.db")
                .to_string_lossy()
                .into_owned(),
        );
        arguments.port = Some(free_port().await);
        let report = execute(&arguments).await.unwrap();
        std::env::remove_var(&variable);
        let human = report.render_human();
        let json = report.render_json().unwrap();
        assert!(!human.contains("doctor-secret-value"), "{human}");
        assert!(!json.contains("doctor-secret-value"), "{json}");
        assert!(human.contains("[redacted]"), "{human}");

        let redacted = redact_url_credentials("dsn \"sqlite://user:pass@host/db\" end");
        assert!(!redacted.contains("pass"), "{redacted}");
        assert!(!redacted.contains("user"), "{redacted}");
        assert!(redacted.contains("[redacted]@host/db"), "{redacted}");
    }

    #[test]
    fn starttls_hosts_are_included_in_dns_diagnostics() {
        let config = Config::parse(
            r#"[[monitors]]
name = "Directory"
type = "starttls"
host = "localhost"
port = 389
protocol = "ldap"
"#,
        )
        .unwrap();
        let (hosts, icmp_required) = monitor_hosts(Some(&config));
        assert_eq!(hosts, vec!["localhost".to_string()]);
        assert!(!icmp_required);
    }

    #[test]
    fn sql_hosts_are_included_without_exposing_credentials() {
        let config = Config::parse(
            r#"[[monitors]]
name = "PostgreSQL"
type = "postgres"
host = "postgres.internal"
port = 5432
database = "app"
username = "monitor"
password_env = "POSTGRES_PASSWORD"

[[monitors]]
name = "MySQL"
type = "mysql"
host = "mysql.internal"
port = 3306
database = "app"
username = "monitor"
password_env = "MYSQL_PASSWORD"
"#,
        )
        .unwrap();
        let (hosts, icmp_required) = monitor_hosts(Some(&config));
        assert_eq!(
            hosts,
            vec![
                "mysql.internal".to_string(),
                "postgres.internal".to_string()
            ]
        );
        assert!(!hosts.iter().any(|host| host.contains("monitor")));
        assert!(!icmp_required);
    }

    #[test]
    fn udp_hosts_are_included_without_exposing_payloads() {
        let config = Config::parse(
            r#"[[monitors]]
name = "UDP"
type = "udp"
host = "udp.internal"
port = 9000
payload = "super-secret-payload"
payload_encoding = "text"
expected_response = "super-secret-response"
response_encoding = "text"
send_only = false
"#,
        )
        .unwrap();
        let (hosts, icmp_required) = monitor_hosts(Some(&config));
        assert_eq!(hosts, vec!["udp.internal".to_string()]);
        assert!(!format!("{hosts:?}").contains("super-secret"));
        assert!(!icmp_required);
    }

    #[test]
    fn grpc_hosts_are_included_without_exposing_service_names() {
        let config = Config::parse(
            r#"[[monitors]]
name = "gRPC"
type = "grpc"
host = "grpc.internal"
port = 50051
service = "super-secret-service"
tls = true
"#,
        )
        .unwrap();
        let (hosts, icmp_required) = monitor_hosts(Some(&config));
        assert_eq!(hosts, vec!["grpc.internal".to_string()]);
        assert!(!format!("{hosts:?}").contains("super-secret"));
        assert!(!icmp_required);
    }

    #[test]
    fn ntp_hosts_are_included_in_dns_diagnostics() {
        let config = Config::parse(
            r#"[[monitors]]
name = "NTP"
type = "ntp"
host = "ntp.internal"
port = 123
max_offset_ms = 25.5
"#,
        )
        .unwrap();
        let (hosts, icmp_required) = monitor_hosts(Some(&config));
        assert_eq!(hosts, vec!["ntp.internal".to_string()]);
        assert!(!icmp_required);
    }

    #[test]
    fn exit_code_mapping_and_ipv6_classification() {
        let passing = DoctorReport {
            checks: vec![
                Diagnostic::pass("configuration", "ok".to_string()),
                Diagnostic::skip("icmp", "not required".to_string()),
            ],
        };
        assert_eq!(passing.exit_code(), 0);
        let failing = DoctorReport {
            checks: vec![
                Diagnostic::pass("configuration", "ok".to_string()),
                Diagnostic::fail("dns", "unresolvable".to_string()),
            ],
        };
        assert_eq!(failing.exit_code(), 1);

        let unavailable = classify_ipv6_error(&io::Error::from(io::ErrorKind::AddrNotAvailable));
        assert_eq!(unavailable.status, DiagnosticStatus::Skip);
        let denied = classify_ipv6_error(&io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(denied.status, DiagnosticStatus::Fail);
    }
}
