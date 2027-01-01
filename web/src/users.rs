//! Owner-only user and role management.

use crate::{
    auth::{escape_html, AuthContext},
    dashboard::auth_bar,
    AppState,
};
use axum::{
    extract::{Form, Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
    Extension, Json, Router,
};
use illuin_core::{User, UserRole};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/api/users", get(list_users))
        .route("/api/users/{id}/role", post(update_role))
        .route("/api/users/{id}", delete(delete_user))
}

pub fn dashboard_routes(state: AppState) -> Router {
    Router::new()
        .route("/dashboard/users", get(dashboard_index))
        .route("/dashboard/users/{id}/role", post(dashboard_update_role))
        .route("/dashboard/users/{id}/delete", post(dashboard_delete_user))
        .with_state(state)
}

#[derive(Serialize)]
struct UserResponse {
    id: Uuid,
    username: String,
    role: UserRole,
    created_at: jiff::Timestamp,
}

impl From<User> for UserResponse {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            username: user.username,
            role: user.role,
            created_at: user.created_at,
        }
    }
}

#[derive(Serialize)]
struct UserListResponse {
    users: Vec<UserResponse>,
}

#[derive(Deserialize)]
struct RoleRequest {
    role: UserRole,
}

#[derive(Deserialize)]
struct RoleForm {
    role: String,
}

fn management_error(error: anyhow::Error, operation: &str) -> StatusCode {
    if error.to_string().contains("last owner") {
        StatusCode::CONFLICT
    } else {
        tracing::error!(%error, operation, "User management operation failed");
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

async fn find_user(state: &AppState, id: Uuid) -> Result<User, StatusCode> {
    state
        .storage
        .list_users()
        .await
        .map_err(|error| management_error(error, "list_users"))?
        .into_iter()
        .find(|user| user.id == id)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn change_role(state: &AppState, id: Uuid, role: UserRole) -> Result<User, StatusCode> {
    let updated = state
        .storage
        .update_user_role(id, role)
        .await
        .map_err(|error| management_error(error, "update_user_role"))?;
    if !updated {
        return Err(StatusCode::NOT_FOUND);
    }
    find_user(state, id).await
}

async fn list_users(State(state): State<AppState>) -> Result<Json<UserListResponse>, StatusCode> {
    let users = state
        .storage
        .list_users()
        .await
        .map_err(|error| management_error(error, "list_users"))?
        .into_iter()
        .map(UserResponse::from)
        .collect();
    Ok(Json(UserListResponse { users }))
}

async fn update_role(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(request): Json<RoleRequest>,
) -> Result<Json<UserResponse>, StatusCode> {
    Ok(Json(UserResponse::from(
        change_role(&state, id, request.role).await?,
    )))
}

async fn delete_user(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    find_user(&state, id).await?;
    state
        .storage
        .delete_user(id)
        .await
        .map_err(|error| management_error(error, "delete_user"))?;
    Ok(StatusCode::NO_CONTENT)
}

fn dashboard_layout(ctx: &AuthContext, content: &str) -> String {
    format!(
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Illuin — Users</title><style>body{{font-family:sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem}}table{{border-collapse:collapse;width:100%}}th,td{{padding:.6rem;border-bottom:1px solid #ddd;text-align:left}}form{{display:inline}}select,button{{font:inherit}}</style></head><body><h1>User management</h1>{}{}<p><a href="/">Back to dashboard</a></p></body></html>"#,
        auth_bar(ctx),
        content
    )
}

async fn dashboard_index(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let users = match state.storage.list_users().await {
        Ok(users) => users,
        Err(error) => return management_error(error, "list_users").into_response(),
    };
    let rows = users
        .iter()
        .map(|user| {
            let options = UserRole::ALL
                .into_iter()
                .map(|role| {
                    format!(
                        "<option value=\"{}\"{}>{}</option>",
                        role.as_str(),
                        if role == user.role { " selected" } else { "" },
                        role.as_str()
                    )
                })
                .collect::<Vec<_>>()
                .join("");
            format!(
                "<tr><td>{}</td><td><form method=\"post\" action=\"/dashboard/users/{}/role\"><select name=\"role\">{}</select><button type=\"submit\">Change role</button></form></td><td><form method=\"post\" action=\"/dashboard/users/{}/delete\"><button type=\"submit\">Delete</button></form></td></tr>",
                escape_html(&user.username),
                user.id,
                options,
                user.id,
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let content = format!(
        "<p>Owners can manage roles and users. The last owner cannot be demoted or deleted.</p><table><thead><tr><th>User</th><th>Role</th><th>Actions</th></tr></thead><tbody>{}</tbody></table>",
        rows
    );
    (StatusCode::OK, Html(dashboard_layout(&ctx, &content))).into_response()
}

async fn dashboard_update_role(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Form(form): Form<RoleForm>,
) -> Response {
    let role = match form.role.parse::<UserRole>() {
        Ok(role) => role,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    match change_role(&state, id, role).await {
        Ok(_) => Redirect::to("/dashboard/users").into_response(),
        Err(status) => status.into_response(),
    }
}

async fn dashboard_delete_user(State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match delete_user(State(state), Path(id)).await {
        Ok(_) => Redirect::to("/dashboard/users").into_response(),
        Err(status) => status.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::{hash_token, SESSION_COOKIE},
        build_router,
        mcp::McpConfig,
        runtime::MonitorRuntime,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request},
    };
    use illuin_storage::{ApiTokenRecord, ApiTokenScope, SqliteStorage, Storage};
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn app() -> (Router, Arc<SqliteStorage>) {
        let concrete = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        concrete.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = concrete.clone();
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        (
            build_router(AppState {
                storage,
                admin_token: None,
                mcp: McpConfig::default(),
                auth: crate::auth::AuthConfig::default(),
                runtime,
            }),
            concrete,
        )
    }

    async fn user(storage: &SqliteStorage, username: &str, role: UserRole) -> User {
        let user = User::new(username.to_string(), "unused".to_string(), role);
        storage.create_user(&user).await.unwrap();
        user
    }

    async fn session(storage: &SqliteStorage, user: &User, token: &str) -> String {
        storage
            .create_session(
                &hash_token(token),
                user.id,
                jiff::Timestamp::now() + jiff::Span::new().hours(1),
            )
            .await
            .unwrap();
        format!("{SESSION_COOKIE}={token}")
    }

    fn request(method: Method, uri: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        builder.body(Body::from(body.to_string())).unwrap()
    }

    async fn send(app: &Router, request: Request<Body>) -> StatusCode {
        app.clone().oneshot(request).await.unwrap().status()
    }

    async fn api_token(storage: &SqliteStorage, raw: &str, scope: ApiTokenScope) {
        storage
            .create_api_token(&ApiTokenRecord {
                id: Uuid::new_v4(),
                name: raw.to_string(),
                token_hash: hash_token(raw),
                scope,
                created_at: jiff::Timestamp::now(),
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    fn bearer(raw: &str) -> String {
        format!("Bearer {raw}")
    }

    #[tokio::test]
    async fn role_matrix_blocks_direct_request_forgery_and_escalation() {
        let (app, storage) = app().await;
        user(&storage, "owner", UserRole::Owner).await;
        let admin = user(&storage, "admin", UserRole::Admin).await;
        let viewer = user(&storage, "viewer", UserRole::Viewer).await;
        let owner = storage
            .get_user_by_username("owner")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(owner.role, UserRole::Owner);
        let owner_cookie = session(&storage, &owner, "owner-session").await;
        let admin_cookie = session(&storage, &admin, "admin-session").await;
        let viewer_cookie = session(&storage, &viewer, "viewer-session").await;

        assert_eq!(
            send(
                &app,
                request(Method::GET, "/api/monitors", Some(&viewer_cookie), "")
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::POST,
                    "/api/monitors",
                    Some(&viewer_cookie),
                    "{\"name\":\"forbidden\",\"type\":\"push\",\"grace_seconds\":30}",
                ),
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::GET,
                    "/dashboard/status-pages",
                    Some(&viewer_cookie),
                    ""
                )
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::GET,
                    &format!("/dashboard/status-pages/{}/edit", Uuid::new_v4()),
                    Some(&viewer_cookie),
                    "",
                )
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::POST,
                    "/dashboard/status-pages",
                    Some(&viewer_cookie),
                    "name=forbidden&slug=forbidden",
                ),
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &app,
                request(Method::GET, "/dashboard/users", Some(&viewer_cookie), "")
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::POST,
                    &format!("/api/users/{}/role", viewer.id),
                    Some(&admin_cookie),
                    "{\"role\":\"owner\"}",
                ),
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &app,
                request(Method::GET, "/api/users", Some(&admin_cookie), "")
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &app,
                request(Method::GET, "/api/tokens", Some(&admin_cookie), "")
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::DELETE,
                    &format!("/api/users/{}", viewer.id),
                    Some(&viewer_cookie),
                    "",
                )
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::POST,
                    "/api/monitors",
                    Some(&admin_cookie),
                    "{\"name\":\"allowed\",\"type\":\"push\",\"grace_seconds\":30}",
                ),
            )
            .await,
            StatusCode::CREATED
        );

        let response = app
            .clone()
            .oneshot(request(Method::GET, "/api/users", Some(&owner_cookie), ""))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(!body.contains("password_hash"));
        assert!(!body.contains("unused"));
        assert_eq!(
            send(
                &app,
                request(
                    Method::POST,
                    &format!("/api/users/{}/role", viewer.id),
                    Some(&owner_cookie),
                    "{\"role\":\"admin\"}",
                ),
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            send(
                &app,
                request(
                    Method::POST,
                    "/api/monitors",
                    Some(&viewer_cookie),
                    "{\"name\":\"now-allowed\",\"type\":\"push\",\"grace_seconds\":30}",
                ),
            )
            .await,
            StatusCode::CREATED
        );

        assert_eq!(
            send(&app, request(Method::GET, "/", None, "")).await,
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            send(&app, request(Method::GET, "/api/monitors", None, "")).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn scoped_tokens_inherit_viewer_and_admin_permissions() {
        let (app, storage) = app().await;
        user(&storage, "owner", UserRole::Owner).await;
        api_token(&storage, "read-token", ApiTokenScope::Read).await;
        api_token(&storage, "write-token", ApiTokenScope::Write).await;

        for (token, expected) in [
            ("read-token", StatusCode::FORBIDDEN),
            ("write-token", StatusCode::CREATED),
        ] {
            let mut req = request(
                Method::POST,
                "/api/monitors",
                None,
                "{\"name\":\"scoped\",\"type\":\"push\",\"grace_seconds\":30}",
            );
            req.headers_mut()
                .insert(header::AUTHORIZATION, bearer(token).parse().unwrap());
            assert_eq!(send(&app, req).await, expected);
        }
        for token in ["read-token", "write-token"] {
            let mut req = request(Method::GET, "/api/users", None, "");
            req.headers_mut()
                .insert(header::AUTHORIZATION, bearer(token).parse().unwrap());
            assert_eq!(send(&app, req).await, StatusCode::FORBIDDEN);
        }
        for token in ["read-token", "write-token"] {
            let mut req = request(Method::GET, "/api/tokens", None, "");
            req.headers_mut()
                .insert(header::AUTHORIZATION, bearer(token).parse().unwrap());
            assert_eq!(send(&app, req).await, StatusCode::FORBIDDEN);
        }
    }
}
