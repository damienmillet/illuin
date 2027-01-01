//! Web server, REST API and dashboard for Illuin.

pub mod api;
pub mod api_tokens;
pub mod auth;
pub mod authorization;
pub mod dashboard;
pub mod health;
pub(crate) mod i18n;
pub mod latency;
pub mod mcp;
pub(crate) mod monitor_dashboard;
pub mod notifications;
pub mod public_metrics;
pub mod runtime;
pub mod status_pages;
pub mod users;

rust_i18n::i18n!("locales", fallback = "en");

use auth::AuthConfig;
use axum::{
    http::{StatusCode, Uri},
    middleware,
    response::{Html, IntoResponse, Response},
    Json, Router,
};
use illuin_storage::Storage;
use mcp::McpConfig;
use runtime::MonitorRuntime;
use serde_json::json;
use std::sync::Arc;

/// Application state shared across handlers.
#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<dyn Storage>,
    pub admin_token: Option<String>,
    pub mcp: McpConfig,
    pub auth: AuthConfig,
    pub runtime: Arc<MonitorRuntime>,
}

/// Build the full application router.
pub fn build_router(state: AppState) -> Router {
    let dashboard = dashboard::routes(state.clone())
        .merge(latency::routes(state.clone()))
        .merge(status_pages::dashboard_routes(state.clone()))
        .merge(users::dashboard_routes(state.clone()))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));
    Router::new()
        .merge(health::routes())
        .merge(api::routes(state.clone()))
        .merge(mcp::routes(state.clone()))
        .merge(auth::routes(state.clone()))
        .merge(public_metrics::routes(state.clone()))
        .merge(status_pages::public_routes(state.clone()))
        .merge(dashboard::asset_routes())
        .merge(dashboard)
        .fallback(not_found)
}

/// Handle requests that match no registered route.
async fn not_found(uri: Uri) -> Response {
    if uri.path().starts_with("/api/") {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not found", "path": uri.path() })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Html(
                r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Illuin — Not Found</title>
    <style>
        :root { color-scheme: light dark; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 2rem; max-width: 1200px; margin: 0 auto; }
    </style>
</head>
<body>
    <h1>404 — Not Found</h1>
    <p>The requested page does not exist.</p>
    <p><a href="/">Back to dashboard</a></p>
</body>
</html>"#,
            ),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn unknown_api_route_returns_json_404() {
        let uri: Uri = "/api/does-not-exist".parse().unwrap();
        let response = not_found(uri).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/json"
        );

        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "not found");
        assert_eq!(json["path"], "/api/does-not-exist");
    }

    #[tokio::test]
    async fn unknown_page_returns_html_404() {
        let uri: Uri = "/does-not-exist".parse().unwrap();
        let response = not_found(uri).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html"));

        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("404"));
    }
}
