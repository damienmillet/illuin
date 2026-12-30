use illuin_storage::{SqliteStorage, Storage};
use illuin_web::{build_router, AppState};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    tracing::info!("Illuin starting...");

    // Initialize storage
    let storage = Arc::new(SqliteStorage::new("illuin.db").await?);
    storage.migrate().await?;
    tracing::info!("Database migrated");

    // Build app state
    let state = AppState {
        storage: storage as Arc<dyn Storage>,
        admin_token: std::env::var("ILLUIN_ADMIN_TOKEN").ok(),
    };

    // Build router
    let app = build_router(state);

    // Start server
    let host = std::env::var("ILLUIN_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = std::env::var("ILLUIN_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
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
