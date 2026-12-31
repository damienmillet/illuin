use clap::Args;
use illuin_storage::{SqliteStorage, Storage};
use illuin_web::{build_router, AppState};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Args, Debug, Default)]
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

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    tracing::info!("Illuin starting...");

    let db_path = args
        .database
        .clone()
        .or_else(|| std::env::var("ILLUIN_DATABASE").ok())
        .unwrap_or_else(|| "illuin.db".to_string());

    let storage = Arc::new(SqliteStorage::new(&db_path).await?);
    storage.migrate().await?;
    tracing::info!("Database migrated");

    let state = AppState {
        storage: storage as Arc<dyn Storage>,
        admin_token: std::env::var("ILLUIN_ADMIN_TOKEN").ok(),
    };

    let app = build_router(state);

    let host = args
        .host
        .clone()
        .or_else(|| std::env::var("ILLUIN_HOST").ok())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = args
        .port
        .or_else(|| {
            std::env::var("ILLUIN_PORT")
                .ok()
                .and_then(|p| p.parse::<u16>().ok())
        })
        .unwrap_or(8080);

    let addr = format!("{}:{}", host, port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Listening on http://{}", addr);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("Illuin stopped");
    Ok(())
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
