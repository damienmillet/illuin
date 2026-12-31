//! REST API endpoints.

use crate::AppState;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Json,
    routing::{get, post},
    Router,
};
use illuin_core::{Monitor, MonitorState};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// API routes.
pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/api/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/api/monitors/{id}",
            get(get_monitor).put(update_monitor).delete(delete_monitor),
        )
        .route("/api/monitors/{id}/pause", post(pause_monitor))
        .route("/api/monitors/{id}/resume", post(resume_monitor))
        .route("/api/monitors/{id}/check", post(run_check))
        .route("/api/incidents", get(list_incidents))
        .route("/api/status", get(global_status))
        .with_state(state)
}

/// Verify the admin token from the Authorization header.
fn verify_token(headers: &HeaderMap, state: &AppState) -> Result<(), StatusCode> {
    match &state.admin_token {
        None => Ok(()),
        Some(expected) => {
            let auth = headers
                .get("Authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == format!("Bearer {expected}") {
                Ok(())
            } else {
                Err(StatusCode::UNAUTHORIZED)
            }
        }
    }
}

#[derive(Serialize)]
struct MonitorListResponse {
    monitors: Vec<Monitor>,
}

async fn list_monitors(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MonitorListResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    let monitors = state
        .storage
        .list_monitors()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(MonitorListResponse { monitors }))
}

async fn get_monitor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Monitor>, StatusCode> {
    verify_token(&headers, &state)?;
    let monitor = state
        .storage
        .get_monitor(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(monitor))
}

#[derive(Deserialize)]
struct CreateMonitorRequest {
    name: String,
    #[serde(flatten)]
    config: illuin_core::MonitorConfig,
    #[serde(default = "default_interval")]
    interval_seconds: u64,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
    #[serde(default = "default_retries")]
    retries: u32,
}

fn default_interval() -> u64 {
    60
}
fn default_timeout() -> u64 {
    30
}
fn default_retries() -> u32 {
    3
}

async fn create_monitor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateMonitorRequest>,
) -> Result<(StatusCode, Json<Monitor>), StatusCode> {
    verify_token(&headers, &state)?;

    let monitor_type = match &req.config {
        illuin_core::MonitorConfig::Http { .. } => illuin_core::MonitorType::Http,
        illuin_core::MonitorConfig::Tcp { .. } => illuin_core::MonitorType::Tcp,
        illuin_core::MonitorConfig::Icmp { .. } => illuin_core::MonitorType::Icmp,
    };

    let monitor = Monitor {
        id: Uuid::new_v4(),
        name: req.name,
        monitor_type,
        config: req.config,
        interval_seconds: req.interval_seconds,
        timeout_seconds: req.timeout_seconds,
        retries: req.retries,
        enabled: true,
        group: None,
        tags: Vec::new(),
    };

    if let Err(errors) = monitor.validate() {
        tracing::warn!("Monitor validation failed: {:?}", errors);
        return Err(StatusCode::BAD_REQUEST);
    }

    state
        .runtime
        .create_monitor(monitor.clone())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok((StatusCode::CREATED, Json(monitor)))
}

async fn update_monitor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(monitor): Json<Monitor>,
) -> Result<Json<Monitor>, StatusCode> {
    verify_token(&headers, &state)?;

    if monitor.id != id {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Err(errors) = monitor.validate() {
        tracing::warn!("Monitor validation failed: {:?}", errors);
        return Err(StatusCode::BAD_REQUEST);
    }

    state
        .runtime
        .update_monitor(monitor.clone())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(monitor))
}

async fn delete_monitor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    verify_token(&headers, &state)?;
    state
        .runtime
        .delete_monitor(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn pause_monitor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    verify_token(&headers, &state)?;
    state
        .runtime
        .set_monitor_state(id, MonitorState::Maintenance)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::OK)
}

async fn resume_monitor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    verify_token(&headers, &state)?;
    state
        .runtime
        .set_monitor_state(id, MonitorState::Up)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::OK)
}

async fn run_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<illuin_core::CheckResult>), StatusCode> {
    verify_token(&headers, &state)?;
    match state.runtime.run_now(id).await {
        Ok(Some(result)) => Ok((StatusCode::OK, Json(result))),
        Ok(None) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[derive(Serialize)]
struct IncidentListResponse {
    incidents: Vec<illuin_core::Incident>,
}

async fn list_incidents(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<IncidentListResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    let incidents = state
        .storage
        .list_ongoing_incidents()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(IncidentListResponse { incidents }))
}

#[derive(Serialize)]
struct GlobalStatusResponse {
    status: String,
    total_monitors: usize,
    monitors_up: usize,
    monitors_down: usize,
    ongoing_incidents: usize,
}

async fn global_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<GlobalStatusResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    let monitors = state
        .storage
        .list_monitors()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let incidents = state
        .storage
        .list_ongoing_incidents()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let total = monitors.len();
    let down = incidents.len();
    let up = total.saturating_sub(down);

    let status = if down > 0 { "degraded" } else { "operational" };

    Ok(Json(GlobalStatusResponse {
        status: status.to_string(),
        total_monitors: total,
        monitors_up: up,
        monitors_down: down,
        ongoing_incidents: incidents.len(),
    }))
}
