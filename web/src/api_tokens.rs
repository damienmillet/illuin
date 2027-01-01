//! Scoped API token authentication and owner-only token management.

use crate::{
    auth::{extract_cookie, generate_session_token, hash_token, SESSION_COOKIE},
    authorization::{allows, api_permission, Access},
    AppState,
};
use axum::{
    extract::{Path, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use illuin_storage::{ApiTokenRecord, ApiTokenScope};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

fn constant_time_eq(first: &str, second: &str) -> bool {
    first.as_bytes().ct_eq(second.as_bytes()).into()
}

fn bearer(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

pub async fn authorize(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    if request.uri().path().starts_with("/api/push/") {
        return next.run(request).await;
    }
    let supplied = bearer(&request).map(str::to_string);
    let session_token = extract_cookie(request.headers(), SESSION_COOKIE);
    let admin = state.admin_token.as_deref().filter(|expected| {
        supplied
            .as_deref()
            .is_some_and(|token| constant_time_eq(token, expected))
    });
    let access = if admin.is_some() {
        Access::Owner
    } else if let Some(raw) = supplied.as_deref() {
        let hash = hash_token(raw);
        let tokens = match state.storage.list_api_tokens().await {
            Ok(tokens) => tokens,
            Err(error) => {
                tracing::error!(%error, "Failed to list API tokens for authentication");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        let token = tokens
            .into_iter()
            .find(|token| token.revoked_at.is_none() && constant_time_eq(&hash, &token.token_hash));
        match token {
            Some(token) if token.scope == ApiTokenScope::Read => Access::Viewer,
            Some(token) if token.scope == ApiTokenScope::Write => Access::Admin,
            _ => return StatusCode::UNAUTHORIZED.into_response(),
        }
    } else {
        match session_access(&state, session_token).await {
            Ok(Some(access)) => access,
            Ok(None) => {
                if state.admin_token.is_some() {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                match state.storage.count_users().await {
                    Ok(0) => Access::LegacyOpen,
                    Ok(_) => return StatusCode::UNAUTHORIZED.into_response(),
                    Err(error) => {
                        tracing::error!(%error, "Failed to count users for API authentication");
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                }
            }
            Err(status) => return status.into_response(),
        }
    };
    let permission = api_permission(request.method(), request.uri().path());
    if !allows(access, permission) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(expected) = state.admin_token.as_deref() {
        if let Ok(value) = HeaderValue::from_str(&format!("Bearer {expected}")) {
            request.headers_mut().insert(header::AUTHORIZATION, value);
        }
    }
    next.run(request).await
}

async fn session_access(
    state: &AppState,
    token: Option<String>,
) -> Result<Option<Access>, StatusCode> {
    let Some(token) = token else {
        return Ok(None);
    };
    match state.storage.get_session_user(&hash_token(&token)).await {
        Ok(Some(user)) => Ok(Some(user.role.into())),
        Ok(None) => Ok(None),
        Err(error) => {
            tracing::error!(%error, "Failed to load session user for API authentication");
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

pub fn management_routes() -> Router<AppState> {
    Router::new()
        .route("/api/tokens", get(list_tokens).post(create_token))
        .route("/api/tokens/{id}", post(revoke_token).delete(revoke_token))
}

#[derive(Deserialize)]
struct CreateTokenRequest {
    name: String,
    scope: RequestScope,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum RequestScope {
    Read,
    Write,
}

impl From<RequestScope> for ApiTokenScope {
    fn from(scope: RequestScope) -> Self {
        match scope {
            RequestScope::Read => Self::Read,
            RequestScope::Write => Self::Write,
        }
    }
}

impl From<ApiTokenScope> for RequestScope {
    fn from(scope: ApiTokenScope) -> Self {
        match scope {
            ApiTokenScope::Read => Self::Read,
            ApiTokenScope::Write => Self::Write,
        }
    }
}

#[derive(Serialize)]
struct TokenMetadata {
    id: Uuid,
    name: String,
    scope: RequestScope,
    created_at: jiff::Timestamp,
    revoked_at: Option<jiff::Timestamp>,
}

impl From<ApiTokenRecord> for TokenMetadata {
    fn from(token: ApiTokenRecord) -> Self {
        Self {
            id: token.id,
            name: token.name,
            scope: token.scope.into(),
            created_at: token.created_at,
            revoked_at: token.revoked_at,
        }
    }
}

#[derive(Serialize)]
struct TokenListResponse {
    tokens: Vec<TokenMetadata>,
}

#[derive(Serialize)]
struct CreatedTokenResponse {
    #[serde(flatten)]
    metadata: TokenMetadata,
    token: String,
}

async fn list_tokens(State(state): State<AppState>) -> Result<Json<TokenListResponse>, StatusCode> {
    let tokens = state
        .storage
        .list_api_tokens()
        .await
        .map_err(|error| {
            tracing::error!(%error, "Failed to list API tokens");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .into_iter()
        .map(TokenMetadata::from)
        .collect();
    Ok(Json(TokenListResponse { tokens }))
}

async fn create_token(
    State(state): State<AppState>,
    Json(request): Json<CreateTokenRequest>,
) -> Result<(StatusCode, Json<CreatedTokenResponse>), StatusCode> {
    let name = request.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let raw = format!("illuin_api_{}", generate_session_token());
    let record = ApiTokenRecord {
        id: Uuid::new_v4(),
        name: name.to_string(),
        token_hash: hash_token(&raw),
        scope: request.scope.into(),
        created_at: jiff::Timestamp::now(),
        revoked_at: None,
    };
    state
        .storage
        .create_api_token(&record)
        .await
        .map_err(|error| {
            tracing::error!(%error, "Failed to create API token");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let metadata = TokenMetadata::from(record);
    Ok((
        StatusCode::CREATED,
        Json(CreatedTokenResponse {
            metadata,
            token: raw,
        }),
    ))
}

async fn revoke_token(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    let revoked = state
        .storage
        .revoke_api_token(id, jiff::Timestamp::now())
        .await
        .map_err(|error| {
            tracing::error!(%error, "Failed to revoke API token");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    if revoked {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, mcp::McpConfig, runtime::MonitorRuntime};
    use axum::{
        body::{to_bytes, Body},
        http::{Method, Request},
    };
    use illuin_storage::{SqliteStorage, Storage};
    use serde_json::Value;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn app() -> Router {
        let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        build_router(AppState {
            storage,
            admin_token: Some("admin-test-token".to_string()),
            mcp: McpConfig::default(),
            auth: crate::auth::AuthConfig::default(),
            runtime,
        })
    }

    fn request(method: Method, uri: &str, token: &str, body: Option<String>) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map(Body::from).unwrap_or_else(Body::empty))
            .unwrap()
    }

    async fn json(response: Response) -> Value {
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap()
    }

    async fn create(app: &Router, scope: &str) -> (String, String) {
        let response = app
            .clone()
            .oneshot(request(
                Method::POST,
                "/api/tokens",
                "admin-test-token",
                Some(format!("{{\"name\":\"CI\",\"scope\":\"{scope}\"}}")),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let json = json(response).await;
        (
            json["id"].as_str().unwrap().to_string(),
            json["token"].as_str().unwrap().to_string(),
        )
    }

    #[tokio::test]
    async fn scopes_management_revocation_and_redaction_are_enforced_centrally() {
        let app = app().await;
        let (read_id, read_token) = create(&app, "read").await;
        let (_, write_token) = create(&app, "write").await;

        let response = app
            .clone()
            .oneshot(request(
                Method::GET,
                "/api/tokens",
                "admin-test-token",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let list = json(response).await;
        assert_eq!(list["tokens"].as_array().unwrap().len(), 2);
        assert!(!list.to_string().contains(&read_token));
        assert!(!list.to_string().contains(&write_token));
        assert!(!list.to_string().contains("token_hash"));

        let response = app
            .clone()
            .oneshot(request(Method::GET, "/api/monitors", &read_token, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(request(
                Method::POST,
                "/api/monitors",
                &read_token,
                Some("{\"name\":\"job\",\"type\":\"push\",\"grace_seconds\":30}".to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = app
            .clone()
            .oneshot(request(Method::GET, "/api/tokens", &read_token, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .clone()
            .oneshot(request(
                Method::POST,
                "/api/monitors",
                &write_token,
                Some("{\"name\":\"job\",\"type\":\"push\",\"grace_seconds\":30}".to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let response = app
            .clone()
            .oneshot(request(Method::GET, "/api/monitors", &write_token, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(request(Method::GET, "/api/tokens", &write_token, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .clone()
            .oneshot(request(
                Method::DELETE,
                &format!("/api/tokens/{read_id}"),
                "admin-test-token",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = app
            .clone()
            .oneshot(request(Method::GET, "/api/monitors", &read_token, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = app
            .clone()
            .oneshot(request(Method::GET, "/api/monitors", "unknown", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = app
            .oneshot(request(
                Method::GET,
                "/api/monitors",
                "admin-test-token",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
