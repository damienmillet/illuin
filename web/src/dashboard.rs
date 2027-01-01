//! Server-rendered dashboard.

use crate::auth::{escape_html, AuthContext};
use crate::AppState;
use axum::{extract::State, http::StatusCode, response::Html, routing::get, Extension, Router};

/// Dashboard routes.
pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/monitors", get(monitors_page))
        .with_state(state)
}

pub(crate) fn auth_bar(ctx: &AuthContext) -> String {
    match ctx {
        AuthContext::Authenticated(user) => format!(
            r#"<div class="auth-bar">
            <span>Signed in as <strong>{}</strong></span>
            <form method="post" action="/logout"><button type="submit" class="link-button">Sign out</button></form>
        </div>"#,
            escape_html(&user.username)
        ),
        AuthContext::SetupMode => r#"<div class="setup-banner" role="alert">
            <strong>Setup mode:</strong> no user account exists yet, so this dashboard is unprotected.
            Create one with <code>illuin user add &lt;username&gt;</code> on the server to enable authentication.
        </div>"#
            .to_string(),
    }
}

async fn index(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Html<String>, StatusCode> {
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
        .auth-bar { display: flex; justify-content: flex-end; align-items: center; gap: 1rem; margin-bottom: 1rem; font-size: 0.9rem; color: #888; }
        .link-button { background: none; border: none; color: #2563eb; cursor: pointer; font-size: 0.9rem; padding: 0; text-decoration: underline; }
        .setup-banner { border: 1px solid #f59e0b; background: #fef3c7; color: #92400e; border-radius: 8px; padding: 1rem; margin-bottom: 1.5rem; font-size: 0.9rem; }
        .setup-banner code { background: rgba(0,0,0,0.06); padding: 0.1rem 0.3rem; border-radius: 4px; }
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
            .setup-banner { background: #451a03; color: #fbbf24; border-color: #92400e; }
        }
    </style>
</head>
<body>
    <h1>Illuin</h1>
    <p class="subtitle">Self-hosted uptime monitor</p>
"#,
    );

    html.push_str(&auth_bar(&ctx));
    html.push_str(r#"    <p><a href="/dashboard/status-pages">Manage status pages</a></p>"#);

    html.push_str(
        r#"    <div class="monitor-grid">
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
            status_class,
            escape_html(&monitor.name),
            monitor.monitor_type,
            status_class,
            status_text
        ));
    }

    html.push_str(
        r#"    </div>
</body>
</html>"#,
    );

    Ok(Html(html))
}

async fn monitors_page(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Html<String>, StatusCode> {
    index(State(state), Extension(ctx)).await
}
