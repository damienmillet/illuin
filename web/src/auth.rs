//! Dashboard authentication: user accounts, login page and cookie sessions.
//!
//! While no user account exists, the dashboard stays reachable in "setup
//! mode" (with a visible warning banner) so existing installations are not
//! locked out after upgrading. Authentication is enforced as soon as the
//! first user is created with `illuin user add`.

use crate::{
    authorization::{allows, dashboard_permission, Access},
    i18n::text,
    AppState,
};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::{
    extract::{Form, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use illuin_core::User;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::time::Duration;
use uuid::Uuid;

fn tr_html(key: &'static str) -> String {
    escape_html(text(key).as_ref())
}

/// Name of the session cookie.
pub const SESSION_COOKIE: &str = "illuin_session";

const DEFAULT_SESSION_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Authentication configuration.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Session duration.
    pub session_ttl: Duration,
    /// Whether to set the `Secure` attribute on the session cookie.
    /// Enable this when Illuin is served over HTTPS (e.g. behind a reverse
    /// proxy); leave it off for plain-HTTP local access.
    pub secure_cookies: bool,
}

impl AuthConfig {
    pub fn from_env() -> Self {
        let session_ttl = std::env::var("ILLUIN_SESSION_TTL_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(DEFAULT_SESSION_TTL_SECS));
        let secure_cookies = std::env::var("ILLUIN_SECURE_COOKIES")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Self {
            session_ttl,
            secure_cookies,
        }
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_ttl: Duration::from_secs(DEFAULT_SESSION_TTL_SECS),
            secure_cookies: false,
        }
    }
}

/// Authentication state attached to requests that passed the middleware.
#[derive(Debug, Clone)]
pub enum AuthContext {
    /// A valid session; contains the authenticated user.
    Authenticated(User),
    /// No user account exists yet; the dashboard is in setup mode.
    SetupMode,
}

impl AuthContext {
    pub fn access(&self) -> Option<Access> {
        match self {
            Self::Authenticated(user) => Some(user.role.into()),
            Self::SetupMode => None,
        }
    }

    pub fn can_write(&self) -> bool {
        match self {
            Self::Authenticated(user) => user.role.can_write(),
            Self::SetupMode => true,
        }
    }
}

/// Hash a password with argon2id.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("Failed to hash password: {e}"))?;
    Ok(hash.to_string())
}

/// Verify a password against an argon2 hash.
pub fn verify_password(password: &str, password_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Generate a new random session token.
pub fn generate_session_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Hash a session token for storage (only the hash is persisted).
pub fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Escape a string for safe inclusion in HTML.
pub fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Authentication routes (login page, login submit, logout).
pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout))
        .with_state(state)
}

/// Middleware protecting the dashboard routes.
///
/// Requests with a valid session cookie proceed with an [`AuthContext`] in
/// their extensions. When no user account exists yet, requests proceed in
/// setup mode. Otherwise they are redirected to the login page.
pub async fn require_auth(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if let Some(token) = extract_cookie(request.headers(), SESSION_COOKIE) {
        let token_hash = hash_token(&token);
        if let Ok(Some(user)) = state.storage.get_session_user(&token_hash).await {
            return next_with_context(request, next, AuthContext::Authenticated(user)).await;
        }
    }

    match state.storage.count_users().await {
        Ok(0) => next_with_context(request, next, AuthContext::SetupMode).await,
        Ok(_) => Redirect::to("/login").into_response(),
        Err(error) => {
            tracing::error!(%error, "Failed to count users");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn next_with_context(mut request: Request, next: Next, context: AuthContext) -> Response {
    if let Some(access) = context.access() {
        let permission = dashboard_permission(request.method(), request.uri().path());
        if !allows(access, permission) {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    request.extensions_mut().insert(context);
    next.run(request).await
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

async fn login_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_cookie(&headers, SESSION_COOKIE) {
        if let Ok(Some(_)) = state.storage.get_session_user(&hash_token(&token)).await {
            return Redirect::to("/").into_response();
        }
    }
    (StatusCode::OK, Html(login_html(None))).into_response()
}

async fn login_submit(State(state): State<AppState>, Form(form): Form<LoginForm>) -> Response {
    let user = match state.storage.get_user_by_username(&form.username).await {
        Ok(Some(user)) => user,
        Ok(None) => return login_error(),
        Err(error) => {
            tracing::error!(%error, "Failed to look up user");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    if !verify_password(&form.password, &user.password_hash) {
        return login_error();
    }

    let token = generate_session_token();
    let token_hash = hash_token(&token);
    let ttl_seconds = state.auth.session_ttl.as_secs() as i64;
    let expires_at = jiff::Timestamp::now() + jiff::Span::new().seconds(ttl_seconds);

    if let Err(error) = state
        .storage
        .create_session(&token_hash, user.id, expires_at)
        .await
    {
        tracing::error!(%error, "Failed to create session");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let _ = state.storage.delete_expired_sessions().await;

    tracing::info!(username = %user.username, "User logged in");

    let cookie = session_cookie(&state.auth, &token);
    (
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, cookie),
            (header::LOCATION, "/".to_string()),
        ],
    )
        .into_response()
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_cookie(&headers, SESSION_COOKIE) {
        if let Err(error) = state.storage.delete_session(&hash_token(&token)).await {
            tracing::error!(%error, "Failed to delete session");
        }
    }

    let cleared = format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    (
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, cleared),
            (header::LOCATION, "/login".to_string()),
        ],
    )
        .into_response()
}

fn login_error() -> Response {
    let message = text("auth.invalid_credentials");
    (
        StatusCode::UNAUTHORIZED,
        Html(login_html(Some(message.as_ref()))),
    )
        .into_response()
}

fn session_cookie(config: &AuthConfig, token: &str) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        config.session_ttl.as_secs()
    );
    if config.secure_cookies {
        cookie.push_str("; Secure");
    }
    cookie
}

pub(crate) fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
}

fn login_html(error: Option<&str>) -> String {
    let error_block = error
        .map(|message| {
            format!(
                r#"<p class="error" role="alert">{}</p>"#,
                escape_html(message)
            )
        })
        .unwrap_or_default();
    let page_title = tr_html("auth.page_title");
    let subtitle = tr_html("auth.subtitle");
    let username = tr_html("auth.username");
    let password = tr_html("auth.password");
    let sign_in = tr_html("auth.sign_in");

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{page_title}</title>
    <style>
        :root {{ color-scheme: light dark; }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 2rem; max-width: 400px; margin: 4rem auto; }}
        h1 {{ margin-bottom: 0.5rem; }}
        .subtitle {{ color: #888; margin-bottom: 2rem; }}
        form {{ display: flex; flex-direction: column; gap: 1rem; }}
        label {{ font-weight: 600; font-size: 0.9rem; display: flex; flex-direction: column; gap: 0.35rem; }}
        input {{ padding: 0.6rem; border: 1px solid #ddd; border-radius: 6px; font-size: 1rem; background: transparent; color: inherit; }}
        button {{ padding: 0.7rem; border: none; border-radius: 6px; background: #2563eb; color: #fff; font-size: 1rem; font-weight: 600; cursor: pointer; }}
        button:hover {{ background: #1d4ed8; }}
        .error {{ color: #ef4444; font-size: 0.9rem; }}
        @media (prefers-color-scheme: dark) {{
            input {{ border-color: #333; }}
        }}
    </style>
</head>
<body>
    <h1>Illuin</h1>
    <p class="subtitle">{subtitle}</p>
    {error_block}
    <form method="post" action="/login">
        <label>{username}
            <input type="text" name="username" autocomplete="username" required autofocus>
        </label>
        <label>{password}
            <input type="password" name="password" autocomplete="current-password" required>
        </label>
        <button type="submit">{sign_in}</button>
    </form>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, mcp::McpConfig, runtime::MonitorRuntime};
    use axum::body::Body;
    use illuin_core::UserRole;
    use illuin_storage::{SqliteStorage, Storage};
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn test_state() -> AppState {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        AppState {
            storage,
            admin_token: None,
            mcp: McpConfig::default(),
            auth: AuthConfig::default(),
            runtime,
        }
    }

    async fn create_user(state: &AppState, username: &str, password: &str) -> User {
        let user = User::new(
            username.to_string(),
            hash_password(password).unwrap(),
            UserRole::Admin,
        );
        state.storage.create_user(&user).await.unwrap();
        user
    }

    fn login_request(username: &str, password: &str) -> Request {
        Request::post("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "username={username}&password={password}"
            )))
            .unwrap()
    }

    fn cookie_from_response(response: &Response) -> String {
        response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    #[test]
    fn password_hash_roundtrip() {
        let hash = hash_password("s3cret").unwrap();
        assert!(verify_password("s3cret", &hash));
        assert!(!verify_password("wrong", &hash));
        assert!(!verify_password("s3cret", "not-a-hash"));
    }

    #[test]
    fn session_tokens_are_unique_and_hashable() {
        let a = generate_session_token();
        let b = generate_session_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        assert_eq!(hash_token(&a).len(), 64);
        assert_ne!(hash_token(&a), hash_token(&b));
    }

    #[tokio::test]
    async fn login_page_is_public() {
        let app = build_router(test_state().await);
        let response = app
            .oneshot(Request::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn login_rejects_invalid_credentials() {
        let state = test_state().await;
        create_user(&state, "alice", "s3cret").await;
        let app = build_router(state);

        let response = app.oneshot(login_request("alice", "wrong")).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let app = build_router(test_state().await);
        let response = app.oneshot(login_request("bob", "s3cret")).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_success_sets_session_cookie() {
        let state = test_state().await;
        create_user(&state, "alice", "s3cret").await;
        let app = build_router(state);

        let response = app.oneshot(login_request("alice", "s3cret")).await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/");
        let cookie = cookie_from_response(&response);
        assert!(cookie.starts_with("illuin_session="));
        assert!(response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("HttpOnly"));
    }

    #[tokio::test]
    async fn dashboard_redirects_to_login_when_users_exist() {
        let state = test_state().await;
        create_user(&state, "alice", "s3cret").await;
        let app = build_router(state);

        let response = app
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/login");
    }

    #[tokio::test]
    async fn dashboard_allows_valid_session() {
        let state = test_state().await;
        create_user(&state, "alice", "s3cret").await;
        let app = build_router(state);

        let login = app
            .clone()
            .oneshot(login_request("alice", "s3cret"))
            .await
            .unwrap();
        let cookie = cookie_from_response(&login);

        let response = app
            .oneshot(
                Request::get("/")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn dashboard_setup_mode_when_no_users() {
        let app = build_router(test_state().await);
        let response = app
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Setup mode"));
    }

    #[tokio::test]
    async fn logout_invalidates_session() {
        let state = test_state().await;
        create_user(&state, "alice", "s3cret").await;
        let app = build_router(state);

        let login = app
            .clone()
            .oneshot(login_request("alice", "s3cret"))
            .await
            .unwrap();
        let cookie = cookie_from_response(&login);

        let response = app
            .clone()
            .oneshot(
                Request::post("/logout")
                    .header(header::COOKIE, cookie.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let response = app
            .oneshot(
                Request::get("/")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/login");
    }

    #[tokio::test]
    async fn expired_session_redirects_to_login() {
        let state = test_state().await;
        let user = create_user(&state, "alice", "s3cret").await;
        let token = generate_session_token();
        state
            .storage
            .create_session(
                &hash_token(&token),
                user.id,
                jiff::Timestamp::now() - jiff::Span::new().seconds(60),
            )
            .await
            .unwrap();
        let app = build_router(state);

        let response = app
            .oneshot(
                Request::get("/")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/login");
    }

    #[tokio::test]
    async fn login_page_redirects_when_already_authenticated() {
        let state = test_state().await;
        create_user(&state, "alice", "s3cret").await;
        let app = build_router(state);

        let login = app
            .clone()
            .oneshot(login_request("alice", "s3cret"))
            .await
            .unwrap();
        let cookie = cookie_from_response(&login);

        let response = app
            .oneshot(
                Request::get("/login")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/");
    }
}
