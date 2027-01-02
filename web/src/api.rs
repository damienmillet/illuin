//! REST API endpoints.

use crate::{
    notifications::NotificationTestResult,
    runtime::{validate_maintenance_window, HeartbeatOutcome, MonitorInMaintenance},
    status_pages::{
        create_page, delete_page, list_pages, load_page, update_page, StatusPageInput,
        StatusPageResponse,
    },
    AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    middleware,
    response::Json,
    routing::{get, post},
    Router,
};
use illuin_core::{
    is_supported_latency_period, Incident, LatencySummary, MaintenanceWindow, Monitor,
    MonitorFilter, MonitorState, MonitorStatusFilter,
};
use illuin_storage::AcknowledgementOutcome;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// API routes.
pub fn routes(state: AppState) -> Router {
    let app = Router::new()
        .route("/api/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/api/monitors/{id}",
            get(get_monitor).put(update_monitor).delete(delete_monitor),
        )
        .route("/api/monitors/{id}/pause", post(pause_monitor))
        .route("/api/monitors/{id}/resume", post(resume_monitor))
        .route("/api/monitors/{id}/check", post(run_check))
        .route("/api/monitors/{id}/latency", get(get_latency_summary))
        .route("/api/monitors/{id}/push-token", post(rotate_push_token))
        .route("/api/push/{id}", post(record_heartbeat))
        .route(
            "/api/maintenance",
            get(list_maintenance_windows).post(create_maintenance_window),
        )
        .route(
            "/api/maintenance/{id}",
            get(get_maintenance_window)
                .put(update_maintenance_window)
                .delete(delete_maintenance_window),
        )
        .route("/api/notifications/test", post(test_notifications))
        .route("/api/incidents", get(list_incidents))
        .route("/api/incidents/{id}", get(get_incident))
        .route(
            "/api/incidents/{id}/acknowledge",
            post(acknowledge_incident),
        )
        .route("/api/status", get(global_status))
        .route(
            "/api/status-pages",
            get(list_status_pages).post(create_status_page),
        )
        .route(
            "/api/status-pages/{id}",
            get(get_status_page)
                .put(update_status_page)
                .delete(delete_status_page),
        )
        .merge(crate::api_tokens::management_routes())
        .merge(crate::users::api_routes())
        .with_state(state.clone());
    app.layer(middleware::from_fn_with_state(
        state,
        crate::api_tokens::authorize,
    ))
}

#[derive(Serialize)]
struct StatusPageListResponse {
    pages: Vec<StatusPageResponse>,
}

async fn list_status_pages(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<StatusPageListResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    Ok(Json(StatusPageListResponse {
        pages: list_pages(&state).await?,
    }))
}

async fn create_status_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<StatusPageInput>,
) -> Result<(StatusCode, Json<StatusPageResponse>), StatusCode> {
    verify_token(&headers, &state)?;
    Ok((StatusCode::CREATED, Json(create_page(&state, input).await?)))
}

async fn get_status_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<StatusPageResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    Ok(Json(load_page(&state, id).await?))
}

async fn update_status_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<StatusPageInput>,
) -> Result<Json<StatusPageResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    Ok(Json(update_page(&state, id, input).await?))
}

async fn delete_status_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    verify_token(&headers, &state)?;
    delete_page(&state, id).await?;
    Ok(StatusCode::NO_CONTENT)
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

#[derive(Deserialize)]
struct NotificationTestQuery {
    channel: Option<String>,
}

#[derive(Serialize)]
struct NotificationTestResponse {
    results: Vec<NotificationTestResult>,
}

async fn test_notifications(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<NotificationTestQuery>,
) -> Result<Json<NotificationTestResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    let results = state
        .runtime
        .send_notification_tests(query.channel.as_deref())
        .await
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(NotificationTestResponse { results }))
}

#[derive(Serialize)]
struct MonitorListResponse {
    monitors: Vec<Monitor>,
}

#[derive(Default, Deserialize)]
struct MonitorListQuery {
    q: Option<String>,
    group: Option<String>,
    status: Option<String>,
}

impl MonitorListQuery {
    fn filter(&self) -> Result<MonitorFilter, StatusCode> {
        let status = self
            .status
            .as_deref()
            .map(|status| MonitorStatusFilter::parse(status).ok_or(StatusCode::BAD_REQUEST))
            .transpose()?;
        Ok(MonitorFilter {
            q: self.q.clone(),
            group: self.group.clone(),
            status,
        })
    }
}

#[derive(Serialize)]
struct CreateMonitorResponse {
    #[serde(flatten)]
    monitor: Monitor,
    #[serde(skip_serializing_if = "Option::is_none")]
    push_token: Option<String>,
}

#[derive(Serialize)]
struct PushTokenResponse {
    push_token: String,
}

async fn list_monitors(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<MonitorListQuery>,
) -> Result<Json<MonitorListResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    let monitors = state
        .storage
        .list_monitors_filtered(&query.filter()?)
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
struct LatencyQuery {
    #[serde(default = "default_latency_period")]
    period_hours: u32,
}

fn default_latency_period() -> u32 {
    24
}

async fn get_latency_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(query): Query<LatencyQuery>,
) -> Result<Json<LatencySummary>, StatusCode> {
    verify_token(&headers, &state)?;
    if !is_supported_latency_period(query.period_hours) {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .storage
        .get_monitor(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let summary = state
        .storage
        .get_latency_summary(id, query.period_hours)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(summary))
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
) -> Result<(StatusCode, Json<CreateMonitorResponse>), StatusCode> {
    verify_token(&headers, &state)?;

    let monitor_type = match &req.config {
        illuin_core::MonitorConfig::Http { .. } => illuin_core::MonitorType::Http,
        illuin_core::MonitorConfig::Tcp { .. } => illuin_core::MonitorType::Tcp,
        illuin_core::MonitorConfig::Icmp { .. } => illuin_core::MonitorType::Icmp,
        illuin_core::MonitorConfig::Tls { .. } => illuin_core::MonitorType::Tls,
        illuin_core::MonitorConfig::StartTls { .. } => illuin_core::MonitorType::StartTls,
        illuin_core::MonitorConfig::Postgres(_) => illuin_core::MonitorType::Postgres,
        illuin_core::MonitorConfig::Mysql(_) => illuin_core::MonitorType::Mysql,
        illuin_core::MonitorConfig::Udp(_) => illuin_core::MonitorType::Udp,
        illuin_core::MonitorConfig::Grpc(_) => illuin_core::MonitorType::Grpc,
        illuin_core::MonitorConfig::Ntp(_) => illuin_core::MonitorType::Ntp,
        illuin_core::MonitorConfig::Dns { .. } => illuin_core::MonitorType::Dns,
        illuin_core::MonitorConfig::Push { .. } => illuin_core::MonitorType::Push,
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

    let push_token = state
        .runtime
        .create_monitor_with_token(monitor.clone())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok((
        StatusCode::CREATED,
        Json(CreateMonitorResponse {
            monitor,
            push_token,
        }),
    ))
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
        Err(error) if error.downcast_ref::<MonitorInMaintenance>().is_some() => {
            Err(StatusCode::CONFLICT)
        }
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn rotate_push_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<PushTokenResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    match state.runtime.rotate_push_token(id).await {
        Ok(Some(push_token)) => Ok(Json(PushTokenResponse { push_token })),
        Ok(None) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn record_heartbeat(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> StatusCode {
    let Some(token) = headers
        .get("Authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return StatusCode::UNAUTHORIZED;
    };

    match state.runtime.record_heartbeat(id, token).await {
        Ok(HeartbeatOutcome::Recorded) => StatusCode::NO_CONTENT,
        Ok(HeartbeatOutcome::Unauthorized) => StatusCode::UNAUTHORIZED,
        Ok(HeartbeatOutcome::Disabled) => StatusCode::CONFLICT,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[derive(Serialize)]
struct MaintenanceListResponse {
    windows: Vec<MaintenanceWindow>,
}

async fn list_maintenance_windows(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MaintenanceListResponse>, StatusCode> {
    verify_token(&headers, &state)?;
    let windows = state
        .storage
        .list_maintenance_windows()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(MaintenanceListResponse { windows }))
}

async fn get_maintenance_window(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<MaintenanceWindow>, StatusCode> {
    verify_token(&headers, &state)?;
    let window = state
        .storage
        .get_maintenance_window(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(window))
}

async fn create_maintenance_window(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(window): Json<MaintenanceWindow>,
) -> Result<(StatusCode, Json<MaintenanceWindow>), StatusCode> {
    verify_token(&headers, &state)?;
    validate_maintenance_window(&state.storage, &window)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "Maintenance window validation failed");
            StatusCode::BAD_REQUEST
        })?;
    let window = state
        .runtime
        .create_maintenance_window(window)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((StatusCode::CREATED, Json(window)))
}

async fn update_maintenance_window(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(window): Json<MaintenanceWindow>,
) -> Result<Json<MaintenanceWindow>, StatusCode> {
    verify_token(&headers, &state)?;
    if window.id != id {
        return Err(StatusCode::BAD_REQUEST);
    }
    validate_maintenance_window(&state.storage, &window)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "Maintenance window validation failed");
            StatusCode::BAD_REQUEST
        })?;
    let updated = state
        .runtime
        .update_maintenance_window(window.clone())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !updated {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(window))
}

async fn delete_maintenance_window(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    verify_token(&headers, &state)?;
    let deleted = state
        .runtime
        .delete_maintenance_window(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !deleted {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(StatusCode::NO_CONTENT)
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

async fn get_incident(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Incident>, StatusCode> {
    verify_token(&headers, &state)?;
    let incident = state
        .storage
        .get_incident(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(incident))
}

async fn acknowledge_incident(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Incident>, StatusCode> {
    verify_token(&headers, &state)?;
    match state
        .runtime
        .acknowledge_incident(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        AcknowledgementOutcome::Acknowledged => {}
        AcknowledgementOutcome::NotFound => return Err(StatusCode::NOT_FOUND),
        AcknowledgementOutcome::Resolved => return Err(StatusCode::CONFLICT),
    }
    let incident = state
        .storage
        .get_incident(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(incident))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        build_router,
        mcp::McpConfig,
        notifications::{
            notification_channel_keys,
            test_support::{count, failing_first_manager, manager, CallLog},
        },
        runtime::MonitorRuntime,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header, Request},
        response::Response,
    };
    use illuin_core::{
        CheckDetails, CheckResult, Incident, IncidentCause, MonitorConfig, MonitorType,
        NotificationConfig,
    };
    use illuin_notify::NotificationManager;
    use illuin_storage::{NotificationKind, SqliteStorage, Storage};
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::{sync::Arc, time::Duration};
    use tower::ServiceExt;

    #[test]
    fn icmp_create_request_preserves_jitter_tolerance() {
        let request: CreateMonitorRequest = serde_json::from_value(serde_json::json!({
            "name": "Gateway",
            "type": "icmp",
            "host": "192.0.2.1",
            "jitter_tolerance_ms": 25
        }))
        .unwrap();

        match request.config {
            MonitorConfig::Icmp {
                jitter_tolerance_ms,
                ..
            } => assert_eq!(jitter_tolerance_ms, Some(25)),
            _ => panic!("expected ICMP config"),
        }
    }

    async fn test_app() -> (Router, Arc<SqliteStorage>) {
        let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        let state = AppState {
            storage: storage.clone(),
            admin_token: Some("admin-test-token".to_string()),
            auth: crate::auth::AuthConfig::default(),
            mcp: McpConfig::default(),
            runtime,
        };
        (build_router(state), storage)
    }

    async fn send(app: &Router, request: Request<Body>) -> Response {
        app.clone().oneshot(request).await.unwrap()
    }

    async fn read_json(response: Response) -> Value {
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn admin_request(method: &str, uri: &str, body: Option<String>) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer admin-test-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map(Body::from).unwrap_or_else(Body::empty))
            .unwrap()
    }

    async fn spawn_version_http_server(
        observed_version: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            loop {
                let read = stream.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let body = "super-secret-body";
            let response = format!(
                "HTTP/1.1 200 OK\r\nX-Service-Version: {observed_version}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        (address, handle)
    }

    #[tokio::test]
    async fn http_version_mismatch_is_degraded_in_rest_and_storage() {
        let (address, server) = spawn_version_http_server("2.0.0").await;
        let (app, storage) = test_app().await;
        let input = format!(
            r#"{{"name":"HTTP version","type":"http","url":"http://{address}/health","version_header":"X-Service-Version","expected_version":"1.0.0","interval_seconds":60,"timeout_seconds":2,"retries":1}}"#
        );
        let response = send(&app, admin_request("POST", "/api/monitors", Some(input))).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = read_json(response).await;
        assert_eq!(created["config"]["version_header"], "X-Service-Version");
        assert_eq!(created["config"]["expected_version"], "1.0.0");
        let id = created["id"].as_str().unwrap().to_string();
        let monitor_id = id.parse().unwrap();

        let response = send(
            &app,
            admin_request("POST", &format!("/api/monitors/{id}/check"), None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let result = read_json(response).await;
        assert_eq!(result["success"], true);
        assert_eq!(result["cause"], "version_mismatch");
        assert_eq!(result["details"]["state"], "degraded");
        assert_eq!(
            result["details"]["extra"]["service_version_status"],
            "mismatch"
        );
        assert_eq!(
            result["details"]["extra"]["service_version_observed"],
            "2.0.0"
        );
        assert_eq!(
            result["details"]["extra"]["service_version_expected"],
            "1.0.0"
        );
        assert!(!result.to_string().contains("super-secret-body"));
        assert_eq!(
            storage.get_monitor_state(monitor_id).await.unwrap(),
            Some(illuin_core::MonitorState::Degraded)
        );
        let incidents = storage.list_ongoing_incidents().await.unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].cause, IncidentCause::VersionMismatch);
        assert_eq!(incidents[0].state, illuin_core::MonitorState::Degraded);
        let checks = storage.get_checks(monitor_id, 1).await.unwrap();
        assert_eq!(checks[0].cause, Some(IncidentCause::VersionMismatch));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn push_monitor_http_lifecycle_protects_tokens() {
        let (app, storage) = test_app().await;
        let response = send(
            &app,
            admin_request(
                "POST",
                "/api/monitors",
                Some(
                    r#"{"name":"Nightly job","type":"push","interval_seconds":3600,"timeout_seconds":0,"retries":1,"grace_seconds":30}"#
                        .to_string(),
                ),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = read_json(response).await;
        let id = created["id"].as_str().unwrap().to_string();
        let token = created["push_token"].as_str().unwrap().to_string();
        assert_eq!(token.len(), 64);
        let token_hash = format!("{:x}", Sha256::digest(token.as_bytes()));

        for uri in ["/api/monitors".to_string(), format!("/api/monitors/{id}")] {
            let response = send(&app, admin_request("GET", &uri, None)).await;
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(!body.contains(&token));
            assert!(!body.contains(&token_hash));
            assert!(!body.contains("token_hash"));
        }

        let heartbeat_uri = format!("/api/push/{id}");
        let response = send(
            &app,
            Request::post(heartbeat_uri.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = send(
            &app,
            Request::post(heartbeat_uri.as_str())
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = send(
            &app,
            Request::post(heartbeat_uri.as_str())
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let pause_uri = format!("/api/monitors/{id}/pause");
        let response = send(&app, admin_request("POST", &pause_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = send(
            &app,
            Request::post(heartbeat_uri.as_str())
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let response = send(
            &app,
            Request::post(heartbeat_uri.as_str())
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let resume_uri = format!("/api/monitors/{id}/resume");
        let response = send(&app, admin_request("POST", &resume_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);

        let rotate_uri = format!("/api/monitors/{id}/push-token");
        let response = send(
            &app,
            Request::post(rotate_uri.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = send(&app, admin_request("POST", &rotate_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let rotated = read_json(response).await;
        let rotated_token = rotated["push_token"].as_str().unwrap().to_string();
        assert_ne!(rotated_token, token);

        let response = send(
            &app,
            Request::post(heartbeat_uri.as_str())
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = send(
            &app,
            Request::post(heartbeat_uri.as_str())
                .header(header::AUTHORIZATION, format!("Bearer {rotated_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            storage
                .get_checks(created["id"].as_str().unwrap().parse().unwrap(), 10)
                .await
                .unwrap()
                .iter()
                .filter(|check| check.success)
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn incident_acknowledgement_rest_is_idempotent_and_preserves_resolution() {
        let (app, storage) = test_app().await;
        let monitor = Monitor::new(
            "Incident target".to_string(),
            MonitorType::Push,
            MonitorConfig::Push { grace_seconds: 30 },
        );
        storage.create_monitor(&monitor).await.unwrap();
        let incident = Incident::new(
            monitor.id,
            IncidentCause::Timeout,
            "Service unavailable".to_string(),
        );
        storage.create_incident(&incident).await.unwrap();
        let incident_uri = format!("/api/incidents/{}", incident.id);
        let acknowledge_uri = format!("{incident_uri}/acknowledge");

        let response = send(
            &app,
            Request::post(&acknowledge_uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = send(
            &app,
            Request::post(&acknowledge_uri)
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = send(&app, admin_request("POST", &acknowledge_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let first = read_json(response).await;
        assert_eq!(first["id"], incident.id.to_string());
        assert!(first["acknowledged"].as_bool().unwrap());
        assert!(first["resolved_at"].is_null());

        let response = send(&app, admin_request("POST", &acknowledge_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let second = read_json(response).await;
        assert_eq!(second, first);

        let response = send(&app, admin_request("GET", &incident_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(read_json(response).await["acknowledged"].as_bool().unwrap());
        let response = send(&app, admin_request("GET", "/api/incidents", None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let listed = read_json(response).await;
        assert_eq!(listed["incidents"].as_array().unwrap().len(), 1);
        assert!(listed["incidents"][0]["acknowledged"].as_bool().unwrap());

        let unknown_uri = format!("/api/incidents/{}", Uuid::new_v4());
        let response = send(
            &app,
            admin_request("POST", &format!("{unknown_uri}/acknowledge"), None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = send(&app, admin_request("GET", &unknown_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        storage.resolve_incident(incident.id).await.unwrap();
        let resolved_at = storage
            .get_incident(incident.id)
            .await
            .unwrap()
            .unwrap()
            .resolved_at;
        assert!(resolved_at.is_some());
        let response = send(&app, admin_request("POST", &acknowledge_uri, None)).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            storage
                .get_incident(incident.id)
                .await
                .unwrap()
                .unwrap()
                .resolved_at,
            resolved_at
        );

        let response = send(&app, admin_request("GET", &incident_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!read_json(response).await["resolved_at"].is_null());
        let response = send(&app, admin_request("GET", "/api/incidents", None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(read_json(response).await["incidents"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn maintenance_rest_crud_validates_and_reconciles_runtime() {
        let (app, storage) = test_app().await;
        let response = send(
            &app,
            admin_request(
                "POST",
                "/api/monitors",
                Some(
                    r#"{"name":"Maintenance target","type":"http","url":"http://127.0.0.1:9","interval_seconds":60,"timeout_seconds":5,"retries":1}"#
                        .to_string(),
                ),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let monitor = read_json(response).await;
        let monitor_id = monitor["id"].as_str().unwrap();

        let invalid = serde_json::json!({
            "name": "Invalid target",
            "monitor_id": monitor_id,
            "group": "web",
            "start": "2000-01-01T00:00:00Z",
            "end": "2099-01-01T00:00:00Z",
            "recurrence": "none",
            "timezone": "UTC"
        });
        let response = send(
            &app,
            admin_request("POST", "/api/maintenance", Some(invalid.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let unknown = serde_json::json!({
            "name": "Unknown target",
            "monitor_id": Uuid::new_v4(),
            "start": "2000-01-01T00:00:00Z",
            "end": "2099-01-01T00:00:00Z",
            "recurrence": "none",
            "timezone": "UTC"
        });
        let response = send(
            &app,
            admin_request("POST", "/api/maintenance", Some(unknown.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let valid = serde_json::json!({
            "name": "Deploy",
            "monitor_id": monitor_id,
            "start": "2000-01-01T00:00:00Z",
            "end": "2099-01-01T00:00:00Z",
            "recurrence": "none",
            "timezone": "UTC"
        });
        let response = send(
            &app,
            admin_request("POST", "/api/maintenance", Some(valid.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let mut created = read_json(response).await;
        let window_id = created["id"].as_str().unwrap().to_string();
        let window_uri = format!("/api/maintenance/{window_id}");
        assert_eq!(
            storage
                .get_monitor_state(monitor_id.parse().unwrap())
                .await
                .unwrap(),
            Some(MonitorState::Maintenance)
        );

        let response = send(&app, admin_request("GET", "/api/maintenance", None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let listed = read_json(response).await;
        assert_eq!(listed["windows"].as_array().unwrap().len(), 1);
        let response = send(&app, admin_request("GET", &window_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = send(
            &app,
            admin_request("POST", &format!("/api/monitors/{monitor_id}/check"), None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(storage
            .get_checks(monitor_id.parse().unwrap(), 10)
            .await
            .unwrap()
            .is_empty());
        let response = send(
            &app,
            admin_request("POST", &format!("/api/monitors/{monitor_id}/resume"), None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            storage
                .get_monitor_state(monitor_id.parse().unwrap())
                .await
                .unwrap(),
            Some(MonitorState::Maintenance)
        );

        created["name"] = Value::String("Recurring deploy".to_string());
        created["start"] = Value::String("2024-01-01T00:00:00Z".to_string());
        created["end"] = Value::String("2024-01-01T01:00:00Z".to_string());
        created["recurrence"] = Value::String("daily".to_string());
        created["timezone"] = Value::String("Europe/Paris".to_string());
        let response = send(
            &app,
            admin_request("PUT", &window_uri, Some(created.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(read_json(response).await["recurrence"], "daily");

        created["start"] = Value::String("2000-01-01T00:00:00Z".to_string());
        created["end"] = Value::String("2000-01-01T01:00:00Z".to_string());
        created["recurrence"] = Value::String("none".to_string());
        created["timezone"] = Value::String("UTC".to_string());
        let response = send(
            &app,
            admin_request("PUT", &window_uri, Some(created.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            storage
                .get_monitor_state(monitor_id.parse().unwrap())
                .await
                .unwrap(),
            Some(MonitorState::Up)
        );

        let response = send(&app, admin_request("DELETE", &window_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = send(&app, admin_request("GET", &window_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = send(
            &app,
            admin_request("PUT", &window_uri, Some(created.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = send(&app, admin_request("DELETE", &window_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn latency_summary_rest_supports_standard_periods_and_rejects_others() {
        let (app, storage) = test_app().await;
        let response = send(
            &app,
            admin_request(
                "POST",
                "/api/monitors",
                Some(
                    r#"{"name":"Latency","type":"http","url":"http://127.0.0.1:9","interval_seconds":60,"timeout_seconds":5,"retries":1}"#
                        .to_string(),
                ),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = read_json(response).await;
        let id = created["id"].as_str().unwrap().parse::<Uuid>().unwrap();
        let latency_uri = format!("/api/monitors/{id}/latency");

        let response = send(&app, admin_request("GET", &latency_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let empty = read_json(response).await;
        assert_eq!(empty["monitor_id"], id.to_string());
        assert_eq!(empty["period_hours"], 24);
        assert_eq!(empty["sample_count"], 0);
        assert!(empty["p50_ms"].is_null());
        assert!(empty["p95_ms"].is_null());

        for latency in [40, 10, 30, 20] {
            storage
                .record_check(&CheckResult::success(id, latency, CheckDetails::default()))
                .await
                .unwrap();
        }
        storage
            .record_check(&CheckResult::failure(
                id,
                999,
                "failed".to_string(),
                IncidentCause::Unknown,
                CheckDetails::default(),
            ))
            .await
            .unwrap();

        for period in illuin_core::LATENCY_PERIODS_HOURS {
            let uri = format!("{latency_uri}?period_hours={period}");
            let response = send(&app, admin_request("GET", &uri, None)).await;
            assert_eq!(response.status(), StatusCode::OK);
            let summary = read_json(response).await;
            assert_eq!(summary["monitor_id"], id.to_string());
            assert_eq!(summary["period_hours"], period);
            assert_eq!(summary["sample_count"], 4);
            assert_eq!(summary["p50_ms"], 20);
            assert_eq!(summary["p95_ms"], 40);
        }

        let response = send(
            &app,
            admin_request("GET", &format!("{latency_uri}?period_hours=1"), None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = send(
            &app,
            admin_request(
                "GET",
                &format!("/api/monitors/{}/latency", Uuid::new_v4()),
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn dns_monitor_rest_crud_uses_the_dns_domain_type() {
        let (app, _) = test_app().await;
        let response = send(
            &app,
            admin_request(
                "POST",
                "/api/monitors",
                Some(
                    r#"{"name":"Service address","type":"dns","host":"example.com","record_type":"A","expected_value":"192.0.2.1","resolver":"127.0.0.1:5353","interval_seconds":30,"timeout_seconds":5,"retries":1}"#
                        .to_string(),
                ),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let mut created = read_json(response).await;
        assert_eq!(created["monitor_type"], "dns");
        assert_eq!(created["config"]["type"], "dns");
        assert_eq!(created["config"]["record_type"], "A");
        let id = created["id"].as_str().unwrap().to_string();
        let monitor_uri = format!("/api/monitors/{id}");

        created["name"] = Value::String("Updated address".to_string());
        created["config"]["expected_value"] = Value::String("192.0.2.2".to_string());
        let response = send(
            &app,
            admin_request("PUT", &monitor_uri, Some(created.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let updated = read_json(response).await;
        assert_eq!(updated["name"], "Updated address");
        assert_eq!(updated["config"]["expected_value"], "192.0.2.2");

        let response = send(&app, admin_request("DELETE", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = send(&app, admin_request("GET", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    async fn notification_test_app(
        manager: NotificationManager,
        channel_keys: Vec<String>,
    ) -> (Router, Arc<SqliteStorage>) {
        let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let runtime = Arc::new(MonitorRuntime::new_with_notifications(
            storage.clone(),
            90,
            Duration::from_secs(300),
            manager,
            channel_keys,
        ));
        let state = AppState {
            storage: storage.clone(),
            admin_token: Some("admin-test-token".to_string()),
            auth: crate::auth::AuthConfig::default(),
            mcp: McpConfig::default(),
            runtime,
        };
        (build_router(state), storage)
    }

    async fn seed_monitoring(storage: &Arc<SqliteStorage>) -> (Monitor, Incident) {
        let monitor = Monitor::new(
            "Notification test target".to_string(),
            MonitorType::Push,
            MonitorConfig::Push { grace_seconds: 30 },
        );
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_monitor_state(monitor.id, MonitorState::Down)
            .await
            .unwrap();
        let incident = Incident::new(
            monitor.id,
            IncidentCause::Timeout,
            "Service unavailable".to_string(),
        );
        storage.create_incident(&incident).await.unwrap();
        storage
            .record_check(&CheckResult::success(
                monitor.id,
                42,
                CheckDetails::default(),
            ))
            .await
            .unwrap();
        storage
            .record_notification_attempt(
                incident.id,
                "webhook:hash",
                NotificationKind::Initial,
                jiff::Timestamp::now(),
                true,
            )
            .await
            .unwrap();
        (monitor, incident)
    }

    async fn monitoring_snapshot(
        storage: &Arc<SqliteStorage>,
        monitor_id: Uuid,
        incident_id: Uuid,
    ) -> (usize, usize, u32, usize) {
        let checks = storage.get_checks(monitor_id, 10).await.unwrap().len();
        let incidents = storage.list_incidents(monitor_id).await.unwrap().len();
        let notifications = storage
            .get_incident(incident_id)
            .await
            .unwrap()
            .unwrap()
            .notifications_sent;
        let deliveries = storage
            .list_notification_deliveries(incident_id)
            .await
            .unwrap()
            .len();
        (checks, incidents, notifications, deliveries)
    }

    #[tokio::test]
    async fn notification_test_rest_requires_auth_and_rejects_unknown_channels() {
        let calls = CallLog::default();
        let configs = vec![
            NotificationConfig::Webhook {
                url: "https://hooks.example.com/secret".to_string(),
            },
            NotificationConfig::Slack {
                webhook_url: "https://hooks.example.com/other".to_string(),
            },
        ];
        let (app, storage) =
            notification_test_app(manager(&calls, false), notification_channel_keys(&configs))
                .await;
        let (monitor, incident) = seed_monitoring(&storage).await;
        let before = monitoring_snapshot(&storage, monitor.id, incident.id).await;

        let response = send(
            &app,
            Request::post("/api/notifications/test")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = send(
            &app,
            Request::post("/api/notifications/test")
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = send(
            &app,
            admin_request("POST", "/api/notifications/test?channel=missing", None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        assert_eq!(count(&calls, "test:a").await, 0);
        assert_eq!(count(&calls, "test:b").await, 0);
        assert_eq!(
            monitoring_snapshot(&storage, monitor.id, incident.id).await,
            before
        );
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Down)
        );
    }

    #[tokio::test]
    async fn notification_test_rest_reports_safe_partial_results_without_side_effects() {
        let calls = CallLog::default();
        let configs = vec![
            NotificationConfig::Telegram {
                chat_id: "-100123456789".to_string(),
                token_env: "ILLUIN_TEST_TELEGRAM_TOKEN".to_string(),
            },
            NotificationConfig::Webhook {
                url: "https://hooks.example.com/secret".to_string(),
            },
        ];
        let (app, storage) = notification_test_app(
            failing_first_manager(&calls),
            notification_channel_keys(&configs),
        )
        .await;
        let (monitor, incident) = seed_monitoring(&storage).await;
        let before = monitoring_snapshot(&storage, monitor.id, incident.id).await;

        let response = send(&app, admin_request("POST", "/api/notifications/test", None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let raw = String::from_utf8(body.to_vec()).unwrap();
        let json: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(json["results"].as_array().unwrap().len(), 2);
        assert_eq!(json["results"][0]["channel"], "telegram");
        assert_eq!(json["results"][0]["success"], false);
        assert_eq!(json["results"][0]["error"], "Notification delivery failed");
        assert_eq!(json["results"][1]["channel"], "webhook");
        assert_eq!(json["results"][1]["success"], true);
        assert!(!raw.contains("secret-token"));
        assert!(!raw.contains("fake test delivery"));
        assert!(!raw.contains("hooks.example.com"));
        assert_eq!(count(&calls, "test:telegram").await, 1);
        assert_eq!(count(&calls, "test:other").await, 1);

        let response = send(
            &app,
            admin_request("POST", "/api/notifications/test?channel=webhook", None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let selected = read_json(response).await;
        assert_eq!(selected["results"].as_array().unwrap().len(), 1);
        assert_eq!(selected["results"][0]["channel"], "webhook");
        assert_eq!(selected["results"][0]["success"], true);
        assert_eq!(count(&calls, "test:telegram").await, 1);
        assert_eq!(count(&calls, "test:other").await, 2);

        assert_eq!(
            monitoring_snapshot(&storage, monitor.id, incident.id).await,
            before
        );
        assert_eq!(
            storage.get_monitor_state(monitor.id).await.unwrap(),
            Some(MonitorState::Down)
        );
    }

    #[tokio::test]
    async fn tls_monitor_rest_crud_defaults_and_updates_warning_days() {
        let (app, _) = test_app().await;
        let response = send(
            &app,
            admin_request(
                "POST",
                "/api/monitors",
                Some(
                    r#"{"name":"Website certificate","type":"tls","host":"example.com","port":443,"interval_seconds":3600,"timeout_seconds":10,"retries":1}"#
                        .to_string(),
                ),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let mut created = read_json(response).await;
        assert_eq!(created["monitor_type"], "tls");
        assert_eq!(created["config"]["warning_days"], 21);
        let id = created["id"].as_str().unwrap().to_string();
        let monitor_uri = format!("/api/monitors/{id}");

        let response = send(&app, admin_request("GET", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        created["config"]["warning_days"] = Value::from(14);
        let response = send(
            &app,
            admin_request("PUT", &monitor_uri, Some(created.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let updated = read_json(response).await;
        assert_eq!(updated["config"]["warning_days"], 14);

        let response = send(&app, admin_request("DELETE", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn starttls_monitor_rest_crud_preserves_type_and_redacts_invalid_hosts() {
        let (app, _) = test_app().await;
        let response = send(
            &app,
            admin_request(
                "POST",
                "/api/monitors",
                Some(
                    r#"{"name":"Submission","type":"starttls","host":"127.0.0.1","port":587,"protocol":"smtp","server_name":"localhost","interval_seconds":60,"timeout_seconds":10,"retries":1}"#
                        .to_string(),
                ),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let mut created = read_json(response).await;
        assert_eq!(created["monitor_type"], "starttls");
        assert_eq!(created["config"]["type"], "starttls");
        assert_eq!(created["config"]["protocol"], "smtp");
        assert_eq!(created["config"]["server_name"], "localhost");
        let id = created["id"].as_str().unwrap().to_string();
        let monitor_uri = format!("/api/monitors/{id}");

        let response = send(&app, admin_request("GET", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let stored = read_json(response).await;
        assert_eq!(stored["monitor_type"], "starttls");
        assert_eq!(stored["config"]["type"], "starttls");

        created["config"]["port"] = Value::from(389);
        created["config"]["protocol"] = Value::String("ldap".to_string());
        let response = send(
            &app,
            admin_request("PUT", &monitor_uri, Some(created.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let updated = read_json(response).await;
        assert_eq!(updated["monitor_type"], "starttls");
        assert_eq!(updated["config"]["port"], 389);
        assert_eq!(updated["config"]["protocol"], "ldap");

        let response = send(
            &app,
            admin_request(
                "POST",
                "/api/monitors",
                Some(
                    r#"{"name":"Invalid","type":"starttls","host":"user:super-secret@example.com","port":587,"protocol":"smtp"}"#
                        .to_string(),
                ),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(!body.contains("super-secret"));
        assert!(!body.contains("user:"));

        let response = send(&app, admin_request("DELETE", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn grpc_monitor_rest_crud_preserves_service_and_tls() {
        let (app, storage) = test_app().await;
        let input = r#"{"name":"gRPC health","type":"grpc","host":"127.0.0.1","port":50051,"interval_seconds":60,"timeout_seconds":2,"retries":1}"#;
        let response = send(
            &app,
            admin_request("POST", "/api/monitors", Some(input.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let mut created = read_json(response).await;
        assert_eq!(created["monitor_type"], "grpc");
        assert_eq!(created["config"]["service"], "");
        assert_eq!(created["config"]["tls"], false);
        let id = created["id"].as_str().unwrap().to_string();
        let monitor_uri = format!("/api/monitors/{id}");

        created["config"]["service"] = Value::String("example.health".to_string());
        created["config"]["tls"] = Value::Bool(true);
        let response = send(
            &app,
            admin_request("PUT", &monitor_uri, Some(created.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let updated = read_json(response).await;
        assert_eq!(updated["config"]["service"], "example.health");
        assert_eq!(updated["config"]["tls"], true);

        let response = send(&app, admin_request("GET", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let stored = read_json(response).await;
        assert_eq!(stored["config"]["service"], "example.health");

        for input in [
            r#"{"name":"Invalid gRPC","type":"grpc","host":"127.0.0.1","port":50051,"service":"super secret"}"#,
            r#"{"name":"Invalid gRPC","type":"grpc","host":"user:super-secret@example.com","port":50051}"#,
        ] {
            let response = send(
                &app,
                admin_request("POST", "/api/monitors", Some(input.to_string())),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(!body.contains("super"));
        }

        let response = send(&app, admin_request("DELETE", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(storage.list_monitors().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ntp_monitor_rest_crud_preserves_threshold_and_rejects_invalid_config() {
        let (app, storage) = test_app().await;
        let input = r#"{"name":"NTP clock","type":"ntp","host":"127.0.0.1","interval_seconds":60,"timeout_seconds":2,"retries":1}"#;
        let response = send(
            &app,
            admin_request("POST", "/api/monitors", Some(input.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let mut created = read_json(response).await;
        assert_eq!(created["monitor_type"], "ntp");
        assert_eq!(created["config"]["port"], 123);
        assert_eq!(created["config"]["max_offset_ms"], 100.0);
        let id = created["id"].as_str().unwrap().to_string();
        let monitor_uri = format!("/api/monitors/{id}");

        created["config"]["port"] = Value::from(1123);
        created["config"]["max_offset_ms"] = Value::from(25.5);
        let response = send(
            &app,
            admin_request("PUT", &monitor_uri, Some(created.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let updated = read_json(response).await;
        assert_eq!(updated["config"]["port"], 1123);
        assert_eq!(updated["config"]["max_offset_ms"], 25.5);

        for input in [
            r#"{"name":"Invalid NTP","type":"ntp","host":"127.0.0.1","max_offset_ms":-1}"#,
            r#"{"name":"Invalid NTP","type":"ntp","host":"user:super-secret@example.com"}"#,
        ] {
            let response = send(
                &app,
                admin_request("POST", "/api/monitors", Some(input.to_string())),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(!body.contains("super-secret"));
        }

        let response = send(&app, admin_request("DELETE", &monitor_uri, None)).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(storage.list_monitors().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn udp_monitor_rest_crud_preserves_modes_and_rejects_invalid_payloads() {
        let (app, storage) = test_app().await;
        for (name, payload, payload_encoding, expected, response_encoding, send_only) in [
            ("UDP hex", "00ff10", "hex", Some("80ff"), "hex", false),
            ("UDP send only", "ping", "text", None, "text", true),
        ] {
            let expected = expected
                .map(|value| format!("\"{value}\""))
                .unwrap_or_else(|| "null".to_string());
            let input = format!(
                r#"{{"name":"{name}","type":"udp","host":"127.0.0.1","port":9000,"payload":"{payload}","payload_encoding":"{payload_encoding}","expected_response":{expected},"response_encoding":"{response_encoding}","max_response_bytes":128,"send_only":{send_only},"interval_seconds":60,"timeout_seconds":2,"retries":1}}"#
            );
            let response = send(&app, admin_request("POST", "/api/monitors", Some(input))).await;
            assert_eq!(response.status(), StatusCode::CREATED);
            let mut created = read_json(response).await;
            assert_eq!(created["monitor_type"], "udp");
            assert_eq!(created["config"]["type"], "udp");
            assert_eq!(created["config"]["payload"], payload);
            assert_eq!(created["config"]["send_only"], send_only);
            let id = created["id"].as_str().unwrap().to_string();
            let monitor_uri = format!("/api/monitors/{id}");

            let response = send(&app, admin_request("GET", &monitor_uri, None)).await;
            assert_eq!(response.status(), StatusCode::OK);
            let stored = read_json(response).await;
            assert_eq!(stored["config"]["max_response_bytes"], 128);

            created["config"]["max_response_bytes"] = Value::from(256);
            let response = send(
                &app,
                admin_request("PUT", &monitor_uri, Some(created.to_string())),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let updated = read_json(response).await;
            assert_eq!(updated["config"]["max_response_bytes"], 256);

            let response = send(&app, admin_request("DELETE", &monitor_uri, None)).await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        for input in [
            r#"{"name":"Ambiguous UDP","type":"udp","host":"127.0.0.1","port":9000,"payload":"super-secret-payload","payload_encoding":"text","expected_response":"super-secret-response","response_encoding":"text","send_only":true}"#,
            r#"{"name":"Malformed UDP","type":"udp","host":"127.0.0.1","port":9000,"payload":"super-secret-payload","payload_encoding":"hex","expected_response":"80ff","response_encoding":"hex","send_only":false}"#,
        ] {
            let response = send(
                &app,
                admin_request("POST", "/api/monitors", Some(input.to_string())),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(!body.contains("super-secret"));
        }
        assert!(storage.list_monitors().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn sql_monitor_rest_crud_uses_environment_names_and_rejects_custom_queries() {
        let (app, _) = test_app().await;
        for (monitor_type, port) in [("postgres", 5432), ("mysql", 3306)] {
            let input = format!(
                r#"{{"name":"SQL health","type":"{monitor_type}","host":"127.0.0.1","port":{port},"database":"app","username":"monitor","password_env":"ILLUIN_TEST_SQL_PASSWORD","tls":true,"interval_seconds":60,"timeout_seconds":10,"retries":1}}"#
            );
            let response = send(&app, admin_request("POST", "/api/monitors", Some(input))).await;
            assert_eq!(response.status(), StatusCode::CREATED);
            let mut created = read_json(response).await;
            assert_eq!(created["monitor_type"], monitor_type);
            assert_eq!(created["config"]["type"], monitor_type);
            assert_eq!(
                created["config"]["password_env"],
                "ILLUIN_TEST_SQL_PASSWORD"
            );
            assert!(created["config"].get("password").is_none());
            let id = created["id"].as_str().unwrap().to_string();
            let monitor_uri = format!("/api/monitors/{id}");

            let response = send(&app, admin_request("GET", &monitor_uri, None)).await;
            assert_eq!(response.status(), StatusCode::OK);
            let stored = read_json(response).await;
            assert_eq!(stored["monitor_type"], monitor_type);
            assert_eq!(stored["config"]["type"], monitor_type);

            created["config"]["database"] = Value::String("updated".to_string());
            created["config"]["tls"] = Value::Bool(false);
            let response = send(
                &app,
                admin_request("PUT", &monitor_uri, Some(created.to_string())),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let updated = read_json(response).await;
            assert_eq!(updated["config"]["database"], "updated");
            assert_eq!(updated["config"]["tls"], false);

            let invalid = format!(
                r#"{{"name":"Invalid SQL","type":"{monitor_type}","host":"127.0.0.1","port":{port},"database":"app","username":"monitor","password_env":"ILLUIN_TEST_SQL_PASSWORD","query":"DELETE FROM app"}}"#
            );
            let response = send(&app, admin_request("POST", "/api/monitors", Some(invalid))).await;
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(!body.contains("DELETE FROM app"));

            let response = send(&app, admin_request("DELETE", &monitor_uri, None)).await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }
    }

    #[tokio::test]
    async fn monitor_list_filters_are_composable_and_backward_compatible() {
        let (app, storage) = test_app().await;
        let production = Monitor {
            id: Uuid::new_v4(),
            name: "API Production".to_string(),
            monitor_type: MonitorType::Push,
            config: MonitorConfig::Push { grace_seconds: 30 },
            interval_seconds: 60,
            timeout_seconds: 0,
            retries: 1,
            enabled: true,
            group: Some("Infra".to_string()),
            tags: vec!["prod".to_string()],
        };
        let other = Monitor {
            id: Uuid::new_v4(),
            name: "Worker".to_string(),
            monitor_type: MonitorType::Push,
            config: MonitorConfig::Push { grace_seconds: 30 },
            interval_seconds: 60,
            timeout_seconds: 0,
            retries: 1,
            enabled: true,
            group: Some("Other".to_string()),
            tags: Vec::new(),
        };
        storage.create_monitor(&production).await.unwrap();
        storage.create_monitor(&other).await.unwrap();
        storage
            .set_monitor_state(production.id, MonitorState::Down)
            .await
            .unwrap();

        let response = send(&app, admin_request("GET", "/api/monitors", None)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            read_json(response).await["monitors"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let response = send(
            &app,
            admin_request("GET", "/api/monitors?q=PROD&group=Infra&status=down", None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = read_json(response).await;
        assert_eq!(json["monitors"].as_array().unwrap().len(), 1);
        assert_eq!(json["monitors"][0]["id"], production.id.to_string());

        let response = send(
            &app,
            admin_request("GET", "/api/monitors?status=unknown", None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = send(
            &app,
            admin_request("GET", "/api/monitors?q=no-such-monitor", None),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(read_json(response).await["monitors"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}
