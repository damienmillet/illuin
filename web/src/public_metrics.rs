//! Anonymous, explicitly public monitor badges and metrics.

use crate::{auth::escape_html, AppState};
use axum::{
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use illuin_core::MonitorState;
use serde::Serialize;
use uuid::Uuid;

const SUCCESS_CACHE: &str = "public, max-age=30, stale-while-revalidate=60";

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PublicMonitorState {
    Up,
    Down,
    Degraded,
    Maintenance,
    Paused,
    Unknown,
}

impl PublicMonitorState {
    fn label(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Degraded => "degraded",
            Self::Maintenance => "maintenance",
            Self::Paused => "paused",
            Self::Unknown => "unknown",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Self::Up => "#217a55",
            Self::Down => "#b83c36",
            Self::Degraded => "#a96d14",
            Self::Maintenance => "#5b5fc7",
            Self::Paused | Self::Unknown => "#667085",
        }
    }
}

#[derive(Debug, Serialize)]
struct PublicUptime {
    #[serde(rename = "24h")]
    h24: Option<f64>,
    #[serde(rename = "7d")]
    h168: Option<f64>,
    #[serde(rename = "30d")]
    h720: Option<f64>,
    #[serde(rename = "90d")]
    h2160: Option<f64>,
}

#[derive(Debug, Serialize)]
struct PublicMonitorReading {
    id: Uuid,
    name: String,
    state: PublicMonitorState,
    uptime: PublicUptime,
}

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/badge/{*id}", get(public_badge))
        .route("/metrics/{*id}", get(public_metrics))
        .with_state(state)
}

fn log_storage_error(error: anyhow::Error, operation: &str) -> StatusCode {
    tracing::error!(%error, operation, "Public monitor storage operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
    )
        .into_response()
}

fn internal_error(status: StatusCode) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
    )
        .into_response()
}

async fn public_uptime(
    state: &AppState,
    monitor_id: Uuid,
    period_hours: u32,
) -> Result<Option<f64>, StatusCode> {
    let summary = state
        .storage
        .get_uptime_summary(monitor_id, period_hours)
        .await
        .map_err(|error| log_storage_error(error, "get_uptime_summary"))?;
    Ok((summary.total_checks > 0).then_some(summary.uptime_percent))
}

async fn public_reading(
    state: &AppState,
    monitor_id: Uuid,
) -> Result<Option<PublicMonitorReading>, StatusCode> {
    let monitor = state
        .storage
        .get_monitor(monitor_id)
        .await
        .map_err(|error| log_storage_error(error, "get_monitor"))?;
    let Some(monitor) = monitor else {
        return Ok(None);
    };
    let public = state
        .storage
        .is_monitor_public(monitor_id)
        .await
        .map_err(|error| log_storage_error(error, "is_monitor_public"))?;
    if !public {
        return Ok(None);
    }
    let current_state = state
        .storage
        .get_monitor_state(monitor_id)
        .await
        .map_err(|error| log_storage_error(error, "get_monitor_state"))?;
    let has_history = !state
        .storage
        .get_checks(monitor_id, 1)
        .await
        .map_err(|error| log_storage_error(error, "get_checks"))?
        .is_empty()
        || !state
            .storage
            .list_hourly_aggregates(monitor_id)
            .await
            .map_err(|error| log_storage_error(error, "list_hourly_aggregates"))?
            .is_empty()
        || !state
            .storage
            .list_incidents(monitor_id)
            .await
            .map_err(|error| log_storage_error(error, "list_incidents"))?
            .is_empty();
    let public_state = if !monitor.enabled {
        PublicMonitorState::Paused
    } else if !has_history {
        PublicMonitorState::Unknown
    } else {
        match current_state {
            Some(MonitorState::Up) => PublicMonitorState::Up,
            Some(MonitorState::Down) => PublicMonitorState::Down,
            Some(MonitorState::Degraded) => PublicMonitorState::Degraded,
            Some(MonitorState::Maintenance) => PublicMonitorState::Maintenance,
            None => PublicMonitorState::Unknown,
        }
    };
    let uptime = PublicUptime {
        h24: public_uptime(state, monitor_id, 24).await?,
        h168: public_uptime(state, monitor_id, 168).await?,
        h720: public_uptime(state, monitor_id, 720).await?,
        h2160: public_uptime(state, monitor_id, 2160).await?,
    };
    Ok(Some(PublicMonitorReading {
        id: monitor.id,
        name: monitor.name,
        state: public_state,
        uptime,
    }))
}

async fn public_badge(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(id) = id.strip_suffix(".svg") else {
        return not_found();
    };
    let Ok(monitor_id) = Uuid::parse_str(id) else {
        return not_found();
    };
    match public_reading(&state, monitor_id).await {
        Ok(Some(reading)) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("image/svg+xml; charset=utf-8"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(SUCCESS_CACHE),
                ),
            ],
            render_badge(&reading),
        )
            .into_response(),
        Ok(None) => not_found(),
        Err(status) => internal_error(status),
    }
}

async fn public_metrics(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(id) = id.strip_suffix(".json") else {
        return not_found();
    };
    let Ok(monitor_id) = Uuid::parse_str(id) else {
        return not_found();
    };
    match public_reading(&state, monitor_id).await {
        Ok(Some(reading)) => {
            let mut response = Json(reading).into_response();
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static(SUCCESS_CACHE),
            );
            response
        }
        Ok(None) => not_found(),
        Err(status) => internal_error(status),
    }
}

fn render_badge(reading: &PublicMonitorReading) -> String {
    let state = reading.state.label();
    let uptime = reading.uptime.h24.map_or_else(
        || "24h uptime: no data".to_string(),
        |uptime| format!("24h uptime: {uptime:.2}%"),
    );
    let full_name = escape_html(&reading.name);
    let mut short_name = reading.name.chars().take(48).collect::<String>();
    if reading.name.chars().count() > 48 {
        short_name.push('…');
    }
    let short_name = escape_html(&short_name);
    let color = reading.state.color();
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="720" height="80" viewBox="0 0 720 80" role="img" aria-labelledby="badge-title badge-description">
  <title id="badge-title">{full_name}: {state}</title>
  <desc id="badge-description">Current status is {state}. {uptime}.</desc>
  <rect x="1" y="1" width="718" height="78" rx="8" fill="#f3f0e7" stroke="{color}" stroke-width="2"/>
  <text x="20" y="32" fill="#102a2d" font-family="sans-serif" font-size="18" font-weight="600">{short_name}</text>
  <text x="20" y="60" fill="{color}" font-family="sans-serif" font-size="16" font-weight="700">{state}</text>
  <text x="700" y="60" text-anchor="end" fill="#102a2d" font-family="sans-serif" font-size="14">{uptime}</text>
</svg>"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, mcp::McpConfig, runtime::MonitorRuntime};
    use axum::{
        body::{to_bytes, Body},
        http::{Request, StatusCode},
    };
    use illuin_core::{
        CheckDetails, CheckResult, Monitor, MonitorConfig, MonitorType, StatusPage,
        StatusPageMonitor,
    };
    use illuin_storage::{SqliteStorage, Storage};
    use serde_json::Value;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn test_state() -> (AppState, Arc<SqliteStorage>) {
        let concrete = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        concrete.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = concrete.clone();
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        (
            AppState {
                storage,
                admin_token: Some("admin-test-token".to_string()),
                mcp: McpConfig::default(),
                auth: crate::auth::AuthConfig::default(),
                runtime,
            },
            concrete,
        )
    }

    fn test_monitor(name: &str) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: name.to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url: "https://user:password@internal.example/secret".to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: false,
                basic_auth_user: None,
                basic_auth_password: Some("basic-secret".to_string()),
                headers: vec![(
                    "Authorization".to_string(),
                    "Bearer header-secret".to_string(),
                )],
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 30,
            retries: 1,
            enabled: true,
            group: Some("private-group".to_string()),
            tags: vec!["private-tag".to_string()],
        }
    }

    async fn publish(storage: &SqliteStorage, monitor_id: Uuid, public: bool) {
        let page = StatusPage::new("Public".to_string(), format!("page-{public}"), None, public);
        storage
            .create_status_page(
                &page,
                &[StatusPageMonitor {
                    status_page_id: page.id,
                    monitor_id,
                    display_order: 0,
                }],
            )
            .await
            .unwrap();
    }

    async fn record_check(storage: &SqliteStorage, monitor_id: Uuid, success: bool) {
        storage
            .record_check(&CheckResult {
                monitor_id,
                timestamp: jiff::Timestamp::now(),
                success,
                latency_ms: 10,
                error: None,
                cause: None,
                details: CheckDetails::default(),
            })
            .await
            .unwrap();
    }

    async fn body(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn reading(state: PublicMonitorState) -> PublicMonitorReading {
        PublicMonitorReading {
            id: Uuid::nil(),
            name: "API <script>alert(1)</script> & primary".to_string(),
            state,
            uptime: PublicUptime {
                h24: None,
                h168: None,
                h720: None,
                h2160: None,
            },
        }
    }

    #[test]
    fn every_state_renders_an_accessible_parseable_badge() {
        for state in [
            PublicMonitorState::Up,
            PublicMonitorState::Down,
            PublicMonitorState::Degraded,
            PublicMonitorState::Maintenance,
            PublicMonitorState::Paused,
            PublicMonitorState::Unknown,
        ] {
            let svg = render_badge(&reading(state));
            let document = roxmltree::Document::parse(&svg).unwrap();
            let root = document.root_element();
            assert_eq!(root.tag_name().name(), "svg");
            assert_eq!(root.attribute("role"), Some("img"));
            assert!(svg.contains(&format!("Current status is {}.", state.label())));
            assert!(svg.contains("24h uptime: no data"));
            assert!(svg.contains("API &lt;script&gt;alert(1)&lt;/script&gt; &amp; primary"));
            assert!(!svg.contains("<script>alert"));
            for forbidden in ["<script", "<foreignObject", "<image", "<iframe", "href="] {
                assert!(!svg.contains(forbidden));
            }
        }
    }

    #[tokio::test]
    async fn public_badge_and_metrics_are_cached_and_redacted() {
        let (state, storage) = test_state().await;
        let monitor = test_monitor("API <script>alert(1)</script> & primary");
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_monitor_state(monitor.id, MonitorState::Down)
            .await
            .unwrap();
        record_check(&storage, monitor.id, true).await;
        record_check(&storage, monitor.id, false).await;
        let app = build_router(state);
        let badge_uri = format!("/badge/{}.svg", monitor.id);
        let metrics_uri = format!("/metrics/{}.json", monitor.id);

        for uri in [&badge_uri, &metrics_uri] {
            let response = app
                .clone()
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        publish(&storage, monitor.id, true).await;

        let response = app
            .clone()
            .oneshot(Request::get(&badge_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "image/svg+xml; charset=utf-8"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], SUCCESS_CACHE);
        let svg = body(response).await;
        roxmltree::Document::parse(&svg).unwrap();
        assert!(svg.contains("down"));
        assert!(svg.contains("50.00%"));
        assert!(!svg.contains("<script>alert"));

        let response = app
            .clone()
            .oneshot(Request::get(&metrics_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], SUCCESS_CACHE);
        assert!(response.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json"));
        let json: Value = serde_json::from_str(&body(response).await).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 4);
        assert_eq!(json["id"], monitor.id.to_string());
        assert_eq!(json["state"], "down");
        assert_eq!(json["uptime"].as_object().unwrap().len(), 4);
        assert_eq!(json["uptime"]["24h"], 50.0);
        assert_eq!(json["uptime"]["7d"], 50.0);
        assert_eq!(json["uptime"]["30d"], 50.0);
        assert_eq!(json["uptime"]["90d"], 50.0);
        for secret in [
            "internal.example",
            "password",
            "basic-secret",
            "header-secret",
            "private-group",
            "private-tag",
            "config",
            "headers",
        ] {
            assert!(!svg.contains(secret));
            assert!(!json.to_string().contains(secret));
        }

        let response = app
            .oneshot(Request::get("/api/monitors").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn metrics_handle_no_data_paused_and_invalid_or_private_monitors() {
        let (state, storage) = test_state().await;
        let monitor = test_monitor("No data");
        storage.create_monitor(&monitor).await.unwrap();
        publish(&storage, monitor.id, true).await;
        let app = build_router(state);
        let uri = format!("/metrics/{}.json", monitor.id);
        let response = app
            .clone()
            .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let json: Value = serde_json::from_str(&body(response).await).unwrap();
        assert_eq!(json["state"], "unknown");
        for period in ["24h", "7d", "30d", "90d"] {
            assert!(json["uptime"][period].is_null());
        }

        let mut paused = monitor.clone();
        paused.enabled = false;
        storage.update_monitor(&paused).await.unwrap();
        let response = app
            .clone()
            .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let json: Value = serde_json::from_str(&body(response).await).unwrap();
        assert_eq!(json["state"], "paused");

        let private = test_monitor("Private");
        storage.create_monitor(&private).await.unwrap();
        publish(&storage, private.id, false).await;
        for uri in [
            format!("/metrics/{}.json", private.id),
            format!("/badge/{}.svg", private.id),
            format!("/metrics/{}.json", Uuid::new_v4()),
            "/metrics/not-a-uuid.json".to_string(),
            "/badge/not-a-uuid.svg".to_string(),
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
    }
}
