use anyhow::{anyhow, Context};
use clap::Args;
use illuin_core::MonitorState;
use illuin_storage::{SqliteStorage, Storage};
use illuin_web::runtime::MonitorRuntime;
use serde::Serialize;
use std::{path::Path, sync::Arc};
use uuid::Uuid;

#[derive(Args, Debug)]
pub struct CheckArgs {
    /// Path to the configuration file
    #[arg(short, long, default_value = "illuin.toml")]
    pub config: String,

    /// Path to the SQLite database
    #[arg(short, long)]
    pub database: Option<String>,

    /// Monitor ID to select; repeat for multiple IDs
    #[arg(long = "id")]
    pub ids: Vec<Uuid>,

    /// Exact monitor name to select; repeat for multiple names
    #[arg(long = "name")]
    pub names: Vec<String>,

    /// Emit machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CheckOutput {
    pub name: String,
    pub state: String,
    pub latency_ms: u64,
    pub error: Option<String>,
    #[serde(skip)]
    operational: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CheckReport {
    pub results: Vec<CheckOutput>,
}

impl CheckReport {
    pub fn exit_code(&self) -> i32 {
        if self.results.is_empty() {
            2
        } else if self.results.iter().all(|result| result.operational) {
            0
        } else {
            1
        }
    }

    pub fn render_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn render_human(&self) -> String {
        self.results
            .iter()
            .map(|result| {
                format!(
                    "{}: {} latency={}ms error={}",
                    result.name,
                    result.state,
                    result.latency_ms,
                    result.error.as_deref().unwrap_or("-")
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub async fn execute(args: &CheckArgs) -> anyhow::Result<CheckReport> {
    let config = super::serve::load_config(Path::new(&args.config))?;
    let db_path = args
        .database
        .clone()
        .or_else(|| std::env::var("ILLUIN_DATABASE").ok())
        .or_else(|| config.as_ref().map(|config| config.database.path.clone()))
        .unwrap_or_else(|| "illuin.db".to_string());
    let concrete = Arc::new(SqliteStorage::new(&db_path).await?);
    concrete.migrate().await?;
    let storage: Arc<dyn Storage> = concrete;
    if let Some(config) = &config {
        super::serve::sync_monitors(storage.as_ref(), &config.monitors).await?;
    }
    let monitors = storage.list_monitors().await?;
    let selected = monitors
        .into_iter()
        .filter(|monitor| {
            (args.ids.is_empty() && args.names.is_empty())
                || args.ids.contains(&monitor.id)
                || args.names.iter().any(|name| name == &monitor.name)
        })
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return Err(anyhow!("Monitor selection is empty"));
    }

    let runtime = MonitorRuntime::new(storage.clone());
    let mut results = Vec::with_capacity(selected.len());
    for monitor in selected {
        match runtime.run_now(monitor.id).await {
            Ok(Some(result)) => {
                let state =
                    storage
                        .get_monitor_state(monitor.id)
                        .await?
                        .unwrap_or(if result.success {
                            MonitorState::Up
                        } else {
                            MonitorState::Down
                        });
                let operational = result.success && state.is_operational();
                results.push(CheckOutput {
                    name: monitor.name,
                    state: state.to_string(),
                    latency_ms: result.latency_ms,
                    error: (!result.success).then(|| {
                        result
                            .cause
                            .map(|cause| cause.to_string())
                            .unwrap_or_else(|| "check_failed".to_string())
                    }),
                    operational,
                });
            }
            Ok(None) => {
                return Err(anyhow!("Monitor '{}' no longer exists", monitor.name));
            }
            Err(_) => {
                results.push(CheckOutput {
                    name: monitor.name,
                    state: "down".to_string(),
                    latency_ms: 0,
                    error: Some("check_failed".to_string()),
                    operational: false,
                });
            }
        }
    }
    Ok(CheckReport { results })
}

pub async fn run(args: CheckArgs) -> anyhow::Result<i32> {
    let report = execute(&args)
        .await
        .with_context(|| "Check failed to run")?;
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

    async fn run_fixture(status: u16) -> (CheckReport, tempfile::TempDir) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let response = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                tokio::io::AsyncWriteExt::write_all(&mut socket, response.as_bytes())
                    .await
                    .unwrap();
            }
        });
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("illuin.toml");
        std::fs::write(
            &config,
            format!(
                "[[monitors]]\nname = \"Local\"\ntype = \"http\"\nurl = \"http://user:secret@{address}/\"\ntimeout_seconds = 1\nretries = 1\n"
            ),
        )
        .unwrap();
        let args = CheckArgs {
            config: config.to_string_lossy().into_owned(),
            database: Some(
                directory
                    .path()
                    .join("check.db")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ids: Vec::new(),
            names: Vec::new(),
            json: true,
        };
        let report = execute(&args).await.unwrap();
        (report, directory)
    }

    #[tokio::test]
    async fn healthy_and_unhealthy_fixtures_map_to_zero_and_one() {
        let (healthy, _directory) = run_fixture(200).await;
        assert_eq!(healthy.exit_code(), 0);
        assert_eq!(healthy.results[0].state, "up");
        let (unhealthy, _directory) = run_fixture(500).await;
        assert_eq!(unhealthy.exit_code(), 1);
        assert_eq!(unhealthy.results[0].state, "down");
        let json = unhealthy.render_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["results"].is_array());
        assert!(!json.contains("secret"));
        assert!(!json.contains("user"));
        assert!(!unhealthy.render_human().contains("secret"));
    }

    #[tokio::test]
    async fn empty_selection_and_invalid_config_are_usage_errors() {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("illuin.toml");
        std::fs::write(
            &config,
            "[[monitors]]\nname = \"Local\"\ntype = \"http\"\nurl = \"http://127.0.0.1:9/\"\n",
        )
        .unwrap();
        let args = CheckArgs {
            config: config.to_string_lossy().into_owned(),
            database: Some(
                directory
                    .path()
                    .join("check.db")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ids: Vec::new(),
            names: vec!["missing".to_string()],
            json: false,
        };
        assert!(execute(&args).await.is_err());
        assert_eq!(
            CheckReport {
                results: Vec::new()
            }
            .exit_code(),
            2
        );

        std::fs::write(&config, "not valid toml").unwrap();
        assert!(execute(&args).await.is_err());
    }
}
