use anyhow::{anyhow, Context};
use clap::Args;
use illuin_core::{Config, MaintenanceWindow, MonitorEntry, NotificationConfig, ReminderConfig};
use illuin_notify::{
    DiscordNotifier, NotificationManager, Notifier, NtfyNotifier, SlackNotifier, SmtpNotifier,
    SmtpNotifierConfig, TelegramNotifier, TelegramNotifierConfig, WebhookNotifier,
};
use illuin_storage::{SqliteStorage, Storage};
use illuin_web::{
    build_router,
    mcp::McpConfig,
    notifications::notification_channel_keys,
    runtime::{validate_maintenance_window, MonitorRuntime},
    AppState,
};
use std::{collections::HashSet, path::Path, sync::Arc, time::Duration};
use tracing_subscriber::EnvFilter;

#[derive(Args, Debug)]
pub struct ServeArgs {
    /// Path to the configuration file
    #[arg(short, long, default_value = "illuin.toml")]
    pub config: String,

    /// Path to the SQLite database
    #[arg(short, long)]
    pub database: Option<String>,

    /// Host to bind the server to
    #[arg(long)]
    pub host: Option<String>,

    /// Port to bind the server to
    #[arg(short, long)]
    pub port: Option<u16>,
}

impl Default for ServeArgs {
    fn default() -> Self {
        Self {
            config: "illuin.toml".to_string(),
            database: None,
            host: None,
            port: None,
        }
    }
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    tracing::info!("Illuin starting...");

    let config = load_config(Path::new(&args.config))?;
    let db_path = args
        .database
        .clone()
        .or_else(|| std::env::var("ILLUIN_DATABASE").ok())
        .or_else(|| config.as_ref().map(|config| config.database.path.clone()))
        .unwrap_or_else(|| "illuin.db".to_string());

    let storage = Arc::new(SqliteStorage::new(&db_path).await?);
    storage.migrate().await?;
    let restored_settings = storage.backup_settings().await?;
    tracing::info!("Database migrated");

    let storage: Arc<dyn Storage> = storage;
    if let Some(config) = &config {
        sync_monitors(storage.as_ref(), &config.monitors).await?;
        sync_maintenance(&storage, &config.maintenance).await?;
        tracing::info!(
            monitors = config.monitors.len(),
            maintenance_windows = config.maintenance.len(),
            "Configuration synchronized"
        );
    }

    let retention_days = restored_settings.retention_days.unwrap_or_else(|| {
        config
            .as_ref()
            .map_or(90, |config| config.database.retention_days)
    });
    let reminder_interval = Duration::from_secs(
        restored_settings
            .reminder_interval_seconds
            .unwrap_or_else(|| {
                config
                    .as_ref()
                    .map_or(ReminderConfig::default().interval_seconds, |config| {
                        config.reminders.interval_seconds
                    })
            }),
    );
    let notification_configs = config
        .as_ref()
        .map_or(&[][..], |config| config.notifications.as_slice());
    let channel_keys = notification_channel_keys(notification_configs);
    let notifiers = notification_configs
        .iter()
        .map(build_notifier)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let runtime = Arc::new(MonitorRuntime::new_with_notifications(
        storage.clone(),
        retention_days,
        reminder_interval,
        NotificationManager::new(notifiers),
        channel_keys,
    ));
    runtime.start().await?;

    let state = AppState {
        storage,
        admin_token: std::env::var("ILLUIN_ADMIN_TOKEN").ok().or_else(|| {
            config
                .as_ref()
                .and_then(|config| config.server.admin_token.clone())
        }),
        mcp: McpConfig::from_env(),
        auth: illuin_web::auth::AuthConfig::from_env(),
        runtime: runtime.clone(),
    };

    let app = build_router(state);

    let host = args
        .host
        .clone()
        .or_else(|| std::env::var("ILLUIN_HOST").ok())
        .or_else(|| restored_settings.server_host.clone())
        .or_else(|| config.as_ref().map(|config| config.server.host.clone()))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = args
        .port
        .or_else(|| {
            std::env::var("ILLUIN_PORT")
                .ok()
                .and_then(|p| p.parse::<u16>().ok())
        })
        .or(restored_settings.server_port)
        .or_else(|| config.as_ref().map(|config| config.server.port))
        .unwrap_or(8080);

    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Listening on http://{}", addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    runtime.stop().await;
    tracing::info!("Illuin stopped");
    Ok(())
}

pub(crate) fn load_config(path: &Path) -> anyhow::Result<Option<Config>> {
    match std::fs::metadata(path) {
        Ok(_) => Config::load(path).map(Some).map_err(|errors| {
            let details = errors
                .iter()
                .map(|error| error.to_string())
                .collect::<Vec<_>>()
                .join("\n");
            anyhow!("Invalid configuration:\n{details}")
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(
                path = %path.display(),
                "Config file not found; starting without configuration"
            );
            Ok(None)
        }
        Err(error) => {
            Err(error).with_context(|| format!("Failed to access config file {}", path.display()))
        }
    }
}

pub(crate) async fn sync_monitors(
    storage: &dyn Storage,
    entries: &[MonitorEntry],
) -> anyhow::Result<()> {
    let existing_monitors = storage.list_monitors().await?;

    for entry in entries {
        let mut monitor = entry.to_monitor();
        let existing_monitor = existing_monitors.iter().find(|existing| {
            entry.id == Some(existing.id) || (entry.id.is_none() && existing.name == entry.name)
        });
        if let Some(existing_monitor) = existing_monitor {
            monitor.id = existing_monitor.id;
            storage
                .update_monitor(&monitor)
                .await
                .with_context(|| format!("Failed to update configured monitor '{}'", entry.name))?;
        } else {
            storage
                .create_monitor(&monitor)
                .await
                .with_context(|| format!("Failed to create configured monitor '{}'", entry.name))?;
        }
    }

    Ok(())
}

async fn sync_maintenance(
    storage: &Arc<dyn Storage>,
    entries: &[MaintenanceWindow],
) -> anyhow::Result<()> {
    let existing = storage.list_maintenance_windows().await?;
    let mut configured = Vec::with_capacity(entries.len());

    for entry in entries {
        let mut window = entry.clone();
        if window.id.is_nil() {
            window.id = existing
                .iter()
                .find(|candidate| candidate.name == window.name)
                .map(|candidate| candidate.id)
                .unwrap_or_else(uuid::Uuid::new_v4);
        }
        validate_maintenance_window(storage, &window).await?;
        if existing.iter().any(|candidate| candidate.id == window.id) {
            storage
                .update_maintenance_window(&window)
                .await
                .with_context(|| {
                    format!("Failed to update maintenance window '{}'", window.name)
                })?;
        } else {
            storage
                .create_maintenance_window(&window)
                .await
                .with_context(|| {
                    format!("Failed to create maintenance window '{}'", window.name)
                })?;
        }
        configured.push(window);
    }

    let configured_ids: HashSet<uuid::Uuid> = configured.iter().map(|window| window.id).collect();
    for window in existing {
        if !configured_ids.contains(&window.id) {
            storage.delete_maintenance_window(window.id).await?;
        }
    }

    Ok(())
}

fn build_notifier(config: &NotificationConfig) -> anyhow::Result<Box<dyn Notifier>> {
    let notifier: Box<dyn Notifier> = match config {
        NotificationConfig::Webhook { url } => Box::new(WebhookNotifier::new(url.clone())),
        NotificationConfig::Discord { webhook_url } => {
            Box::new(DiscordNotifier::new(webhook_url.clone()))
        }
        NotificationConfig::Slack { webhook_url } => {
            Box::new(SlackNotifier::new(webhook_url.clone()))
        }
        NotificationConfig::Ntfy { topic_url } => Box::new(NtfyNotifier::new(topic_url.clone())),
        NotificationConfig::Smtp {
            host,
            port,
            sender,
            recipients,
            username_env,
            password_env,
            tls,
        } => {
            let credentials = smtp_credentials(username_env, password_env)?;
            Box::new(SmtpNotifier::new(
                SmtpNotifierConfig {
                    host: host.clone(),
                    port: *port,
                    sender: sender.clone(),
                    recipients: recipients.clone(),
                    tls: *tls,
                },
                credentials,
            )?)
        }
        NotificationConfig::Telegram { chat_id, token_env } => {
            let bot_token = telegram_bot_token(token_env)?;
            Box::new(TelegramNotifier::new(
                TelegramNotifierConfig {
                    chat_id: chat_id.clone(),
                },
                bot_token,
            )?)
        }
    };
    Ok(notifier)
}

fn smtp_credentials(
    username_env: &str,
    password_env: &str,
) -> anyhow::Result<Option<(String, String)>> {
    match (
        std::env::var(username_env),
        std::env::var(password_env),
    ) {
        (Ok(username), Ok(password)) => Ok(Some((username, password))),
        (
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        ) => Ok(None),
        _ => Err(anyhow!(
            "SMTP credentials require both {username_env} and {password_env} to be set with valid Unicode values"
        )),
    }
}

fn telegram_bot_token(token_env: &str) -> anyhow::Result<String> {
    match std::env::var(token_env) {
        Ok(token) if !token.is_empty() && !token.chars().any(char::is_whitespace) => Ok(token),
        Ok(_) => Err(anyhow!(
            "Telegram bot token environment variable {token_env} must contain a non-empty token without whitespace"
        )),
        Err(std::env::VarError::NotPresent) => Err(anyhow!(
            "Telegram bot token environment variable {token_env} must be set"
        )),
        Err(std::env::VarError::NotUnicode(_)) => Err(anyhow!(
            "Telegram bot token environment variable {token_env} must contain valid Unicode"
        )),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("Shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::*;
    use illuin_core::{MaintenanceRecurrence, MonitorConfig};

    fn http_entry(name: &str, url: &str) -> MonitorEntry {
        MonitorEntry {
            id: None,
            name: name.to_string(),
            config: MonitorConfig::Http {
                url: url.to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: None,
                basic_auth_password: None,
                headers: Vec::new(),
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 30,
            retries: 3,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn test_default_args_use_standard_config_path() {
        assert_eq!(ServeArgs::default().config, "illuin.toml");
    }

    #[test]
    fn test_missing_config_is_optional() {
        let directory = tempfile::tempdir().expect("Temporary directory should be created");
        let config = load_config(&directory.path().join("missing.toml"))
            .expect("A missing config should be optional");
        assert!(config.is_none());
    }

    #[test]
    fn test_invalid_config_is_rejected() {
        let directory = tempfile::tempdir().expect("Temporary directory should be created");
        let path = directory.path().join("illuin.toml");
        std::fs::write(
            &path,
            "[[monitors]]\nname = \"Broken\"\ntype = \"http\"\nurl = \"invalid\"\n",
        )
        .expect("Test config should be written");

        let error = load_config(&path).expect_err("Invalid config should be rejected");
        assert!(error.to_string().contains("Invalid configuration"));
        assert!(error
            .to_string()
            .contains("Line 4: Monitor 'Broken': HTTP URL must start"));
    }

    #[tokio::test]
    async fn test_sync_monitors_is_idempotent_and_preserves_api_monitors() {
        let storage = SqliteStorage::new_in_memory()
            .await
            .expect("In-memory storage should be created");
        storage.migrate().await.expect("Migrations should run");

        let api_monitor = http_entry("API monitor", "https://api.example.com").to_monitor();
        storage
            .create_monitor(&api_monitor)
            .await
            .expect("API monitor should be created");

        sync_monitors(&storage, &[http_entry("Website", "https://example.com")])
            .await
            .expect("Configured monitor should be created");

        let created = storage
            .list_monitors()
            .await
            .expect("Monitors should be listed")
            .into_iter()
            .find(|monitor| monitor.name == "Website")
            .expect("Configured monitor should exist");

        let mut updated_entry = http_entry("Website", "https://example.org");
        updated_entry.interval_seconds = 30;
        sync_monitors(&storage, &[updated_entry.clone()])
            .await
            .expect("Configured monitor should be updated");
        sync_monitors(&storage, &[updated_entry])
            .await
            .expect("Repeated synchronization should succeed");

        let monitors = storage
            .list_monitors()
            .await
            .expect("Monitors should be listed");
        assert_eq!(monitors.len(), 2);
        assert!(monitors.iter().any(|monitor| monitor.id == api_monitor.id));

        let updated = monitors
            .iter()
            .find(|monitor| monitor.name == "Website")
            .expect("Configured monitor should exist");
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.interval_seconds, 30);
        match &updated.config {
            MonitorConfig::Http { url, .. } => assert_eq!(url, "https://example.org"),
            _ => panic!("Expected an HTTP monitor"),
        }
    }

    #[tokio::test]
    async fn test_sync_maintenance_supports_crud_and_validates_references() {
        let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let dyn_storage: Arc<dyn Storage> = storage.clone();
        let monitor_id = uuid::Uuid::new_v4();
        let mut entry = http_entry("Website", "https://example.com");
        entry.id = Some(monitor_id);
        sync_monitors(storage.as_ref(), &[entry]).await.unwrap();
        assert_eq!(storage.list_monitors().await.unwrap()[0].id, monitor_id);

        let window = MaintenanceWindow {
            id: uuid::Uuid::new_v4(),
            name: "Deploy".to_string(),
            monitor_id: Some(monitor_id),
            group: None,
            start: "2026-01-01T00:00:00Z".parse().unwrap(),
            end: "2026-01-01T01:00:00Z".parse().unwrap(),
            recurrence: MaintenanceRecurrence::Daily,
            timezone: "Europe/Paris".to_string(),
        };
        sync_maintenance(&dyn_storage, std::slice::from_ref(&window))
            .await
            .unwrap();
        assert_eq!(
            storage.list_maintenance_windows().await.unwrap(),
            vec![window.clone()]
        );

        let mut updated = window.clone();
        updated.name = "Updated deploy".to_string();
        updated.recurrence = MaintenanceRecurrence::Weekly;
        sync_maintenance(&dyn_storage, &[updated.clone()])
            .await
            .unwrap();
        sync_maintenance(&dyn_storage, &[updated.clone()])
            .await
            .unwrap();
        assert_eq!(
            storage.list_maintenance_windows().await.unwrap(),
            vec![updated]
        );

        let anonymous = MaintenanceWindow {
            id: uuid::Uuid::nil(),
            name: "Anonymous deploy".to_string(),
            ..window.clone()
        };
        sync_maintenance(&dyn_storage, std::slice::from_ref(&anonymous))
            .await
            .unwrap();
        let created = storage.list_maintenance_windows().await.unwrap();
        assert_eq!(created.len(), 1);
        assert!(!created[0].id.is_nil());
        sync_maintenance(&dyn_storage, &[anonymous]).await.unwrap();
        assert_eq!(storage.list_maintenance_windows().await.unwrap(), created);

        sync_maintenance(&dyn_storage, &[]).await.unwrap();
        assert!(storage.list_maintenance_windows().await.unwrap().is_empty());

        let unknown = MaintenanceWindow {
            monitor_id: Some(uuid::Uuid::new_v4()),
            ..window
        };
        let error = sync_maintenance(&dyn_storage, &[unknown])
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("Maintenance window monitor does not exist"));
    }

    #[test]
    fn test_smtp_environment_credentials_are_complete_and_redacted() {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let username_env = format!("ILLUIN_TEST_SMTP_USERNAME_{suffix}");
        let password_env = format!("ILLUIN_TEST_SMTP_PASSWORD_{suffix}");
        std::env::remove_var(&username_env);
        std::env::remove_var(&password_env);
        assert!(smtp_credentials(&username_env, &password_env)
            .unwrap()
            .is_none());

        std::env::set_var(&username_env, "smtp-user-secret");
        let error = smtp_credentials(&username_env, &password_env).unwrap_err();
        assert!(error.to_string().contains(&username_env));
        assert!(error.to_string().contains(&password_env));
        assert!(!error.to_string().contains("smtp-user-secret"));

        std::env::set_var(&password_env, "smtp-password-secret");
        assert!(smtp_credentials(&username_env, &password_env)
            .unwrap()
            .is_some());
        let config = NotificationConfig::Smtp {
            host: "smtp.example.com".to_string(),
            port: 25,
            sender: "sender@example.com".to_string(),
            recipients: vec!["recipient@example.com".to_string()],
            username_env: username_env.clone(),
            password_env: password_env.clone(),
            tls: illuin_core::SmtpTlsMode::None,
        };
        let error = build_notifier(&config).err().unwrap();
        assert!(!error.to_string().contains("smtp-user-secret"));
        assert!(!error.to_string().contains("smtp-password-secret"));

        std::env::remove_var(&username_env);
        std::env::remove_var(&password_env);
    }

    #[test]
    fn test_telegram_environment_token_is_required_and_redacted() {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let token_env = format!("ILLUIN_TEST_TELEGRAM_TOKEN_{suffix}");
        let token = "telegram-startup-token-secret";
        let config = NotificationConfig::Telegram {
            chat_id: "-100123456789".to_string(),
            token_env: token_env.clone(),
        };
        std::env::remove_var(&token_env);

        let error = build_notifier(&config).err().unwrap();
        assert!(error.to_string().contains(&token_env));
        assert!(error.to_string().contains("must be set"));

        std::env::set_var(&token_env, token);
        assert!(build_notifier(&config).is_ok());
        let serialized = serde_json::to_string(&config).unwrap();
        let debug = format!("{config:?}");
        assert!(!serialized.contains(token));
        assert!(!debug.contains(token));

        let invalid = NotificationConfig::Telegram {
            chat_id: "invalid".to_string(),
            token_env: token_env.clone(),
        };
        let error = build_notifier(&invalid).err().unwrap();
        assert!(error.to_string().contains("chat ID"));
        assert!(!error.to_string().contains(token));

        std::env::set_var(&token_env, "");
        let error = build_notifier(&config).err().unwrap();
        assert!(error.to_string().contains(&token_env));
        assert!(error.to_string().contains("non-empty"));
        std::env::remove_var(&token_env);
    }
}
