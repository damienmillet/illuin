//! Server-rendered dashboard.

use crate::AppState;
use axum::{extract::State, http::StatusCode, response::Html, routing::get, Router};

/// Dashboard routes.
pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/monitors", get(monitors_page))
        .with_state(state)
}

async fn index(State(state): State<AppState>) -> Result<Html<String>, StatusCode> {
    let monitors = state
        .storage
        .list_monitors()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut html = String::from(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Illuin — Uptime Monitor</title>
    <script src="https://unpkg.com/htmx.org@2.0.4"></script>
    <style>
        :root { color-scheme: light dark; }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 2rem; max-width: 1200px; margin: 0 auto; }
        h1 { margin-bottom: 0.5rem; }
        .subtitle { color: #888; margin-bottom: 2rem; }
        .monitor-grid { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); }
        .monitor-card { border: 1px solid #ddd; border-radius: 8px; padding: 1rem; }
        .monitor-card.up { border-left: 4px solid #22c55e; }
        .monitor-card.down { border-left: 4px solid #ef4444; }
        .monitor-name { font-weight: 600; margin-bottom: 0.25rem; }
        .monitor-type { font-size: 0.85rem; color: #888; }
        .status-badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
        .status-badge.up { background: #dcfce7; color: #166534; }
        .status-badge.down { background: #fee2e2; color: #991b1b; }
        @media (prefers-color-scheme: dark) {
            .monitor-card { border-color: #333; }
            .status-badge.up { background: #166534; color: #dcfce7; }
            .status-badge.down { background: #991b1b; color: #fee2e2; }
        }
    </style>
</head>
<body>
    <h1>Illuin</h1>
    <p class="subtitle">Self-hosted uptime monitor</p>
    <div class="monitor-grid">
"#,
    );

    for monitor in &monitors {
        let status_class = if monitor.enabled { "up" } else { "down" };
        let status_text = if monitor.enabled { "Up" } else { "Paused" };
        html.push_str(&format!(
            r#"        <div class="monitor-card {}">
            <div class="monitor-name">{}</div>
            <div class="monitor-type">{:?}</div>
            <span class="status-badge {}">{}</span>
        </div>
"#,
            status_class, monitor.name, monitor.monitor_type, status_class, status_text
        ));
    }

    html.push_str(
        r#"    </div>
</body>
</html>"#,
    );

    Ok(Html(html))
}

async fn monitors_page(State(state): State<AppState>) -> Result<Html<String>, StatusCode> {
    index(State(state)).await
}
