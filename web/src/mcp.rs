use crate::AppState;

mod oauth;

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use illuin_core::{is_supported_latency_period, Monitor, MonitorConfig, MonitorState, MonitorType};
pub use oauth::OAuthConfig;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{ServerCapabilities, ServerConfig},
    schemars::JsonSchema,
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        session::never::NeverSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    },
    Json, ServerHandler,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

const REDACTED: &str = "[redacted]";
const MAX_MCP_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpAccess {
    Read,
    ReadWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpAuthError {
    Unauthorized,
    InsufficientScope(&'static str),
}

#[derive(Clone)]
pub struct McpConfig {
    pub token: Option<String>,
    pub write_token: Option<String>,
    pub oauth: Option<OAuthConfig>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
}

impl McpConfig {
    pub fn from_env() -> Self {
        let token = env_token("ILLUIN_MCP_TOKEN");
        let write_token = env_token("ILLUIN_MCP_WRITE_TOKEN");
        let oauth = OAuthConfig::from_env();
        let allowed_hosts = env_list("ILLUIN_MCP_ALLOWED_HOSTS")
            .filter(|hosts| !hosts.is_empty())
            .unwrap_or_else(default_allowed_hosts);
        let allowed_origins = env_list("ILLUIN_MCP_ALLOWED_ORIGINS").unwrap_or_default();

        Self {
            token,
            write_token,
            oauth,
            allowed_hosts,
            allowed_origins,
        }
    }
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            token: None,
            write_token: None,
            oauth: None,
            allowed_hosts: default_allowed_hosts(),
            allowed_origins: Vec::new(),
        }
    }
}

fn env_token(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn default_allowed_hosts() -> Vec<String> {
    vec!["localhost".into(), "127.0.0.1".into(), "::1".into()]
}

fn env_list(name: &str) -> Option<Vec<String>> {
    std::env::var(name).ok().map(|value| {
        value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_string)
            .collect()
    })
}

pub fn routes(state: AppState) -> Router {
    let handler_state = state.clone();
    let allowed_hosts = state.mcp.allowed_hosts.clone();
    let allowed_origins = state.mcp.allowed_origins.clone();
    let service = StreamableHttpService::new(
        move || Ok(IlluinMcp::new(handler_state.clone())),
        Arc::new(NeverSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_sse_keep_alive(None)
            .with_allowed_hosts(allowed_hosts)
            .with_allowed_origins(allowed_origins),
    );

    let mcp = Router::new()
        .route_service("/mcp", service)
        .layer(middleware::from_fn_with_state(state.clone(), authenticate));
    let metadata = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .with_state(state);

    Router::new().merge(metadata).merge(mcp)
}

async fn protected_resource_metadata(
    State(state): State<AppState>,
) -> Result<axum::Json<Value>, StatusCode> {
    let oauth = state.mcp.oauth.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    Ok(axum::Json(json!({
        "resource": oauth.resource_url,
        "authorization_servers": [oauth.issuer],
        "scopes_supported": ["mcp:read", "mcp:write"],
        "bearer_methods_supported": ["header"],
    })))
}

impl McpConfig {
    async fn access(&self, headers: &HeaderMap) -> Result<McpAccess, McpAuthError> {
        let provided = bearer_token(headers).ok_or(McpAuthError::Unauthorized)?;
        let write_match = token_matches(self.write_token.as_deref(), provided);
        let read_match = token_matches(self.token.as_deref(), provided);
        if write_match {
            return Ok(McpAccess::ReadWrite);
        }
        if read_match {
            return Ok(McpAccess::Read);
        }
        if let Some(oauth) = &self.oauth {
            return oauth.access(provided).await;
        }
        Err(McpAuthError::Unauthorized)
    }
}

fn token_matches(expected: Option<&str>, provided: &str) -> bool {
    expected.is_some_and(|expected| bool::from(provided.as_bytes().ct_eq(expected.as_bytes())))
}

async fn authenticate(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let access = match state.mcp.access(&parts.headers).await {
        Ok(access) => access,
        Err(McpAuthError::Unauthorized) => {
            return unauthorized_response(
                &state.mcp,
                parts.headers.contains_key(header::AUTHORIZATION),
            );
        }
        Err(McpAuthError::InsufficientScope(scope)) => {
            return forbidden_response(&state.mcp, scope);
        }
    };
    let body = match to_bytes(body, MAX_MCP_BODY_BYTES).await {
        Ok(body) => body,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };

    if access == McpAccess::Read && is_write_request(&parts.method, &body) {
        return forbidden_response(&state.mcp, "mcp:write");
    }

    let mut request = Request::from_parts(parts, Body::from(body));
    request.extensions_mut().insert(access);
    next.run(request).await
}

fn unauthorized_response(config: &McpConfig, had_credentials: bool) -> Response {
    let mut parameters = Vec::new();
    if had_credentials {
        parameters.push("error=\"invalid_token\"".to_string());
    }
    if let Some(oauth) = &config.oauth {
        parameters.push(format!(
            "resource_metadata=\"{}\"",
            oauth.resource_metadata_url
        ));
        parameters.push("scope=\"mcp:read\"".to_string());
    }
    let challenge = if parameters.is_empty() {
        "Bearer".to_string()
    } else {
        format!("Bearer {}", parameters.join(", "))
    };
    challenge_response(StatusCode::UNAUTHORIZED, challenge)
}

fn forbidden_response(config: &McpConfig, scope: &str) -> Response {
    let challenge = config.oauth.as_ref().map_or_else(
        || format!("Bearer error=\"insufficient_scope\", scope=\"{scope}\""),
        |oauth| {
            format!(
                "Bearer error=\"insufficient_scope\", scope=\"{scope}\", resource_metadata=\"{}\"",
                oauth.resource_metadata_url
            )
        },
    );
    challenge_response(StatusCode::FORBIDDEN, challenge)
}

fn challenge_response(status: StatusCode, challenge: String) -> Response {
    let mut response = status.into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    response
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(token)
}

fn is_write_request(method: &Method, body: &[u8]) -> bool {
    if method != Method::POST {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    value_requires_write(&value)
}

fn value_requires_write(value: &Value) -> bool {
    match value {
        Value::Array(values) => values.iter().any(value_requires_write),
        Value::Object(_) => {
            value.get("method").and_then(Value::as_str) == Some("tools/call")
                && value
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .is_some_and(is_write_tool)
        }
        _ => false,
    }
}

fn is_write_tool(name: &str) -> bool {
    matches!(
        name,
        "create_monitor"
            | "update_monitor"
            | "delete_monitor"
            | "pause_monitor"
            | "resume_monitor"
            | "run_check"
    )
}

#[derive(Clone)]
pub struct IlluinMcp {
    state: AppState,
    tool_router: ToolRouter<Self>,
}

impl IlluinMcp {
    pub fn new(state: AppState) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    async fn sanitized_with_storage<T: Serialize>(&self, value: &T) -> Result<Json<Value>, String> {
        let monitors = self
            .state
            .storage
            .list_monitors()
            .await
            .map_err(|_| "Internal storage error".to_string())?;
        sanitized(value, &monitors)
    }

    async fn require_monitor(&self, id: Uuid) -> Result<Monitor, String> {
        self.state
            .storage
            .get_monitor(id)
            .await
            .map_err(|_| "Internal storage error".to_string())?
            .ok_or_else(|| "Monitor not found".to_string())
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MonitorIdRequest {
    id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct GetChecksRequest {
    id: String,
    #[serde(default = "default_check_limit")]
    limit: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct GetUptimeRequest {
    id: String,
    period_hours: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct MonitorDefinition {
    name: String,
    #[serde(flatten)]
    config: MonitorConfig,
    #[serde(default = "default_interval")]
    interval_seconds: u64,
    #[serde(default = "default_timeout")]
    timeout_seconds: u64,
    #[serde(default = "default_retries")]
    retries: u32,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct UpdateMonitorRequest {
    id: String,
    #[serde(flatten)]
    definition: MonitorDefinition,
}

impl MonitorDefinition {
    fn into_monitor(self, id: Uuid) -> Monitor {
        let monitor_type = match &self.config {
            MonitorConfig::Http { .. } => MonitorType::Http,
            MonitorConfig::Tcp { .. } => MonitorType::Tcp,
            MonitorConfig::Icmp { .. } => MonitorType::Icmp,
            MonitorConfig::Tls { .. } => MonitorType::Tls,
            MonitorConfig::StartTls { .. } => MonitorType::StartTls,
            MonitorConfig::Postgres(_) => MonitorType::Postgres,
            MonitorConfig::Mysql(_) => MonitorType::Mysql,
            MonitorConfig::Udp(_) => MonitorType::Udp,
            MonitorConfig::Grpc(_) => MonitorType::Grpc,
            MonitorConfig::Ntp(_) => MonitorType::Ntp,
            MonitorConfig::Dns { .. } => MonitorType::Dns,
            MonitorConfig::Push { .. } => MonitorType::Push,
        };
        Monitor {
            id,
            name: self.name,
            monitor_type,
            config: self.config,
            interval_seconds: self.interval_seconds,
            timeout_seconds: self.timeout_seconds,
            retries: self.retries,
            enabled: self.enabled,
            group: self.group,
            tags: self.tags,
        }
    }
}

fn default_check_limit() -> usize {
    20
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

fn default_enabled() -> bool {
    true
}

#[tool_router]
impl IlluinMcp {
    #[tool(
        name = "list_monitors",
        description = "List all Illuin monitors with credentials redacted"
    )]
    async fn list_monitors(&self) -> Result<Json<Value>, String> {
        let monitors = self
            .state
            .storage
            .list_monitors()
            .await
            .map_err(|_| "Internal storage error".to_string())?;
        sanitized(&json!({ "monitors": &monitors }), &monitors)
    }

    #[tool(
        name = "get_monitor",
        description = "Get one Illuin monitor with credentials redacted"
    )]
    async fn get_monitor(
        &self,
        Parameters(request): Parameters<MonitorIdRequest>,
    ) -> Result<Json<Value>, String> {
        let id = parse_id(&request.id)?;
        let monitor = self
            .state
            .storage
            .get_monitor(id)
            .await
            .map_err(|_| "Internal storage error".to_string())?
            .ok_or_else(|| "Monitor not found".to_string())?;
        sanitized(&monitor, std::slice::from_ref(&monitor))
    }

    #[tool(
        name = "global_status",
        description = "Get the global Illuin status summary"
    )]
    async fn global_status(&self) -> Result<Json<Value>, String> {
        let monitors = self
            .state
            .storage
            .list_monitors()
            .await
            .map_err(|_| "Internal storage error".to_string())?;
        let incidents = self
            .state
            .storage
            .list_ongoing_incidents()
            .await
            .map_err(|_| "Internal storage error".to_string())?;
        let down = incidents.len();
        let status = if down > 0 { "degraded" } else { "operational" };
        sanitized(
            &json!({
                "status": status,
                "total_monitors": monitors.len(),
                "monitors_up": monitors.len().saturating_sub(down),
                "monitors_down": down,
                "ongoing_incidents": down,
            }),
            &monitors,
        )
    }

    #[tool(name = "list_incidents", description = "List ongoing Illuin incidents")]
    async fn list_incidents(&self) -> Result<Json<Value>, String> {
        let incidents = self
            .state
            .storage
            .list_ongoing_incidents()
            .await
            .map_err(|_| "Internal storage error".to_string())?;
        self.sanitized_with_storage(&json!({ "incidents": incidents }))
            .await
    }

    #[tool(
        name = "get_checks",
        description = "Get recent check results for an Illuin monitor"
    )]
    async fn get_checks(
        &self,
        Parameters(request): Parameters<GetChecksRequest>,
    ) -> Result<Json<Value>, String> {
        let id = parse_id(&request.id)?;
        let checks = self
            .state
            .storage
            .get_checks(id, request.limit.clamp(1, 100))
            .await
            .map_err(|_| "Internal storage error".to_string())?;
        self.sanitized_with_storage(&json!({ "checks": checks }))
            .await
    }

    #[tool(
        name = "get_uptime",
        description = "Get uptime and standard-period latency summaries for an Illuin monitor"
    )]
    async fn get_uptime(
        &self,
        Parameters(request): Parameters<GetUptimeRequest>,
    ) -> Result<Json<Value>, String> {
        if !(1..=8760).contains(&request.period_hours) {
            return Err("period_hours must be between 1 and 8760".to_string());
        }
        let id = parse_id(&request.id)?;
        let uptime = self
            .state
            .storage
            .get_uptime_summary(id, request.period_hours)
            .await
            .map_err(|_| "Internal storage error".to_string())?;
        let mut value = serde_json::to_value(&uptime)
            .map_err(|_| "Failed to serialize tool response".to_string())?;
        if is_supported_latency_period(request.period_hours) {
            let latency = self
                .state
                .storage
                .get_latency_summary(id, request.period_hours)
                .await
                .map_err(|_| "Internal storage error".to_string())?;
            value["latency"] = serde_json::to_value(&latency)
                .map_err(|_| "Failed to serialize tool response".to_string())?;
        }
        self.sanitized_with_storage(&value).await
    }

    #[tool(name = "create_monitor", description = "Create an Illuin monitor")]
    async fn create_monitor(
        &self,
        Parameters(definition): Parameters<MonitorDefinition>,
    ) -> Result<Json<Value>, String> {
        let monitor = definition.into_monitor(Uuid::new_v4());
        validate_monitor(&monitor)?;
        let push_token = self
            .state
            .runtime
            .create_monitor_with_token(monitor.clone())
            .await
            .map_err(|_| "Internal runtime error".to_string())?;
        let mut value = serde_json::to_value(&monitor)
            .map_err(|_| "Failed to serialize tool response".to_string())?;
        if let Some(token) = push_token {
            value["push_token"] = Value::String(token);
        }
        sanitized(&value, std::slice::from_ref(&monitor))
    }

    #[tool(name = "update_monitor", description = "Update an Illuin monitor")]
    async fn update_monitor(
        &self,
        Parameters(request): Parameters<UpdateMonitorRequest>,
    ) -> Result<Json<Value>, String> {
        let id = parse_id(&request.id)?;
        self.require_monitor(id).await?;
        let monitor = request.definition.into_monitor(id);
        validate_monitor(&monitor)?;
        self.state
            .runtime
            .update_monitor(monitor.clone())
            .await
            .map_err(|_| "Internal runtime error".to_string())?;
        sanitized(&monitor, std::slice::from_ref(&monitor))
    }

    #[tool(name = "delete_monitor", description = "Delete an Illuin monitor")]
    async fn delete_monitor(
        &self,
        Parameters(request): Parameters<MonitorIdRequest>,
    ) -> Result<Json<Value>, String> {
        let id = parse_id(&request.id)?;
        let monitor = self.require_monitor(id).await?;
        self.state
            .runtime
            .delete_monitor(id)
            .await
            .map_err(|_| "Internal runtime error".to_string())?;
        sanitized(&json!({ "deleted": id }), std::slice::from_ref(&monitor))
    }

    #[tool(name = "pause_monitor", description = "Pause an Illuin monitor")]
    async fn pause_monitor(
        &self,
        Parameters(request): Parameters<MonitorIdRequest>,
    ) -> Result<Json<Value>, String> {
        let id = parse_id(&request.id)?;
        let monitor = self.require_monitor(id).await?;
        self.state
            .runtime
            .set_monitor_state(id, MonitorState::Maintenance)
            .await
            .map_err(|_| "Internal runtime error".to_string())?;
        sanitized(
            &json!({ "id": id, "state": MonitorState::Maintenance }),
            std::slice::from_ref(&monitor),
        )
    }

    #[tool(name = "resume_monitor", description = "Resume an Illuin monitor")]
    async fn resume_monitor(
        &self,
        Parameters(request): Parameters<MonitorIdRequest>,
    ) -> Result<Json<Value>, String> {
        let id = parse_id(&request.id)?;
        let monitor = self.require_monitor(id).await?;
        self.state
            .runtime
            .set_monitor_state(id, MonitorState::Up)
            .await
            .map_err(|_| "Internal runtime error".to_string())?;
        sanitized(
            &json!({ "id": id, "state": MonitorState::Up }),
            std::slice::from_ref(&monitor),
        )
    }

    #[tool(
        name = "run_check",
        description = "Run and persist an immediate check for an Illuin monitor"
    )]
    async fn run_check(
        &self,
        Parameters(request): Parameters<MonitorIdRequest>,
    ) -> Result<Json<Value>, String> {
        let id = parse_id(&request.id)?;
        self.require_monitor(id).await?;
        let result = self
            .state
            .runtime
            .run_now(id)
            .await
            .map_err(|_| "Internal runtime error".to_string())?
            .ok_or_else(|| "Monitor not found".to_string())?;
        self.sanitized_with_storage(&result).await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for IlluinMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("Illuin monitoring data with scoped read and write access")
    }
}

fn validate_monitor(monitor: &Monitor) -> Result<(), String> {
    monitor.validate().map_err(|errors| errors.join(", "))
}

fn parse_id(value: &str) -> Result<Uuid, String> {
    Uuid::parse_str(value).map_err(|_| "Invalid monitor id".to_string())
}

fn sanitized<T: Serialize>(value: &T, monitors: &[Monitor]) -> Result<Json<Value>, String> {
    let value =
        serde_json::to_value(value).map_err(|_| "Failed to serialize tool response".to_string())?;
    let mut secrets: Vec<String> = monitors.iter().flat_map(monitor_secrets).collect();
    secrets.dedup();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    Ok(Json(sanitize_value(value, &secrets)))
}

fn monitor_secrets(monitor: &Monitor) -> Vec<String> {
    let mut secrets = Vec::new();
    match &monitor.config {
        MonitorConfig::Http {
            url,
            basic_auth_user,
            basic_auth_password,
            headers,
            ..
        } => {
            if let Some(username) = basic_auth_user {
                secrets.push(username.clone());
            }
            if let Some(password) = basic_auth_password {
                secrets.push(password.clone());
            }
            secrets.extend(headers.iter().map(|(_, value)| value.clone()));
            if let Ok(parsed) = Url::parse(url) {
                if !parsed.username().is_empty() {
                    secrets.push(parsed.username().to_string());
                }
                if let Some(password) = parsed.password() {
                    secrets.push(password.to_string());
                }
            }
        }
        MonitorConfig::Postgres(config) | MonitorConfig::Mysql(config) => {
            secrets.push(config.username.clone());
            secrets.push(config.password_env.clone());
        }
        MonitorConfig::Udp(config) => {
            secrets.push(config.payload.clone());
            if let Some(response) = &config.expected_response {
                secrets.push(response.clone());
            }
        }
        _ => {}
    }
    secrets.retain(|secret| !secret.is_empty());
    secrets
}

fn sanitize_value(value: Value, secrets: &[String]) -> Value {
    match value {
        Value::Object(values) => Value::Object(
            values
                .into_iter()
                .map(|(key, value)| {
                    if sensitive_key(&key) {
                        (key, Value::String(REDACTED.to_string()))
                    } else if key.eq_ignore_ascii_case("url") {
                        let value = match value {
                            Value::String(url) => Value::String(sanitize_url(&url)),
                            other => other,
                        };
                        (key, sanitize_value(value, secrets))
                    } else {
                        (key, sanitize_value(value, secrets))
                    }
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(
            values
                .into_iter()
                .map(|value| sanitize_value(value, secrets))
                .collect(),
        ),
        Value::String(value) => Value::String(redact_secrets(&value, secrets)),
        other => other,
    }
}

fn sensitive_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "basic_auth_user"
            | "basic_auth_password"
            | "headers"
            | "authorization"
            | "password"
            | "password_env"
            | "username"
            | "payload"
            | "expected_response"
            | "token"
            | "secret"
            | "api_key"
    )
}

fn sanitize_url(value: &str) -> String {
    match Url::parse(value) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("");
                let _ = parsed.set_password(None);
            }
            parsed.to_string()
        }
        Err(_) => value.to_string(),
    }
}

fn redact_secrets(value: &str, secrets: &[String]) -> String {
    let mut redacted = value.to_string();
    for secret in secrets {
        redacted = redacted.replace(secret, REDACTED);
    }
    redacted
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Method};
    use illuin_core::{
        CheckDetails, CheckResult, Incident, IncidentCause, MonitorState, MonitorType,
    };
    use illuin_storage::{SqliteStorage, Storage};
    use jsonwebtoken::{
        encode, get_current_timestamp,
        jwk::{Jwk, JwkSet, PublicKeyUse},
        Algorithm, EncodingKey, Header as JwtHeader,
    };
    use rsa::{
        pkcs8::{EncodePrivateKey, LineEnding},
        PrivateKey,
    };
    use std::sync::OnceLock;
    use tower::ServiceExt;

    use crate::runtime::MonitorRuntime;

    const TOKEN: &str = "mcp-test-token";
    const WRITE_TOKEN: &str = "mcp-write-test-token";
    const ISSUER: &str = "https://issuer.example.com";
    const AUDIENCE: &str = "https://illuin.example.com/mcp";

    struct TestIdentity {
        encoding: EncodingKey,
        jwks: JwkSet,
    }

    impl TestIdentity {
        fn new() -> Self {
            let private = PrivateKey::new(&mut rand::rng(), 2048).unwrap();
            let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap();
            let encoding = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
            let mut jwk = Jwk::from_encoding_key(&encoding, Algorithm::RS256).unwrap();
            jwk.common.key_id = Some("test-key".to_string());
            jwk.common.public_key_use = Some(PublicKeyUse::Signature);
            let jwks = JwkSet { keys: vec![jwk] };
            Self { encoding, jwks }
        }
    }

    fn identity() -> &'static TestIdentity {
        static IDENTITY: OnceLock<TestIdentity> = OnceLock::new();
        IDENTITY.get_or_init(TestIdentity::new)
    }

    async fn enable_oauth(state: &mut AppState, identity: &TestIdentity) {
        let oauth = OAuthConfig::new(
            ISSUER.to_string(),
            AUDIENCE.to_string(),
            "https://issuer.example.com/jwks".to_string(),
            AUDIENCE.to_string(),
        )
        .unwrap();
        oauth.set_jwks(identity.jwks.clone()).await;
        state.mcp.oauth = Some(oauth);
    }

    async fn oauth_test_state() -> AppState {
        let mut state = test_state(Some(TOKEN)).await;
        enable_oauth(&mut state, identity()).await;
        state
    }

    fn jwt_with_claims(identity: &TestIdentity, claims: Value) -> String {
        let mut header = JwtHeader::new(Algorithm::RS256);
        header.kid = Some("test-key".to_string());
        encode(&header, &claims, &identity.encoding).unwrap()
    }

    fn access_token(identity: &TestIdentity, scope: &str) -> String {
        jwt_with_claims(
            identity,
            json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "exp": get_current_timestamp() + 3600,
                "scope": scope
            }),
        )
    }

    async fn test_state(token: Option<&str>) -> AppState {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        AppState {
            storage,
            admin_token: Some("admin-test-token".to_string()),
            auth: crate::auth::AuthConfig::default(),
            mcp: McpConfig {
                token: token.map(str::to_string),
                write_token: Some(WRITE_TOKEN.to_string()),
                oauth: None,
                allowed_hosts: vec!["localhost".to_string()],
                allowed_origins: Vec::new(),
            },
            runtime,
        }
    }

    fn test_monitor() -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Example".to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url: "https://secret-user:super-secret-password@example.com/health".to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: Some("secret-user".to_string()),
                basic_auth_password: Some("super-secret-password".to_string()),
                headers: vec![("X-Api-Key".to_string(), "super-secret-header".to_string())],
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 30,
            retries: 3,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn icmp_monitor_definition_preserves_jitter_tolerance() {
        let definition: MonitorDefinition = serde_json::from_value(json!({
            "name": "Gateway",
            "type": "icmp",
            "host": "192.0.2.1",
            "jitter_tolerance_ms": 25
        }))
        .unwrap();

        let monitor = definition.into_monitor(Uuid::new_v4());
        match monitor.config {
            MonitorConfig::Icmp {
                jitter_tolerance_ms,
                ..
            } => assert_eq!(jitter_tolerance_ms, Some(25)),
            _ => panic!("expected ICMP config"),
        }
    }

    #[test]
    fn grpc_monitor_definition_preserves_service_and_tls() {
        let definition: MonitorDefinition = serde_json::from_value(json!({
            "name": "gRPC health",
            "type": "grpc",
            "host": "127.0.0.1",
            "port": 50051,
            "service": "example.health",
            "tls": true
        }))
        .unwrap();

        let monitor = definition.into_monitor(Uuid::new_v4());
        assert_eq!(monitor.monitor_type, MonitorType::Grpc);
        match monitor.config {
            MonitorConfig::Grpc(config) => {
                assert_eq!(config.service, "example.health");
                assert!(config.tls);
            }
            _ => panic!("expected gRPC config"),
        }
    }

    #[test]
    fn http_version_monitor_definition_preserves_extractor_and_expected_version() {
        let definition: MonitorDefinition = serde_json::from_value(json!({
            "name": "HTTP version",
            "type": "http",
            "url": "https://example.com/health",
            "version_json_path": "service.build.version",
            "expected_version": "1.2.3"
        }))
        .unwrap();

        let monitor = definition.into_monitor(Uuid::new_v4());
        match monitor.config {
            MonitorConfig::Http {
                version_header,
                version_json_path,
                expected_version,
                ..
            } => {
                assert_eq!(version_header, None);
                assert_eq!(version_json_path.as_deref(), Some("service.build.version"));
                assert_eq!(expected_version.as_deref(), Some("1.2.3"));
            }
            _ => panic!("expected HTTP config"),
        }
    }

    #[test]
    fn ntp_monitor_definition_preserves_threshold() {
        let definition: MonitorDefinition = serde_json::from_value(json!({
            "name": "NTP clock",
            "type": "ntp",
            "host": "127.0.0.1",
            "port": 123,
            "max_offset_ms": 25.5
        }))
        .unwrap();

        let monitor = definition.into_monitor(Uuid::new_v4());
        assert_eq!(monitor.monitor_type, MonitorType::Ntp);
        match monitor.config {
            MonitorConfig::Ntp(config) => assert_eq!(config.max_offset_ms, 25.5),
            _ => panic!("expected NTP config"),
        }
    }

    fn initialize_body() -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0" }
            }
        })
    }

    fn tool_call_body(id: u64, name: &str, arguments: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        })
    }

    async fn post(state: AppState, body: Value, token: Option<&str>, host: &str) -> Response {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/mcp")
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        crate::build_router(state).oneshot(request).await.unwrap()
    }

    async fn get(state: AppState, uri: &str) -> Response {
        let request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::HOST, "localhost")
            .body(Body::empty())
            .unwrap();
        crate::build_router(state).oneshot(request).await.unwrap()
    }

    async fn body_text(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn health_server() -> (
        String,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        (format!("http://{address}/health"), shutdown_tx, handle)
    }

    async fn jwks_server(
        jwks: JwkSet,
    ) -> (
        String,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || {
                let jwks = jwks.clone();
                async move { axum::Json(jwks) }
            }),
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });
        (format!("http://{address}/jwks"), shutdown_tx, handle)
    }

    fn monitor_definition(name: &str, url: &str) -> Value {
        json!({
            "name": name,
            "type": "http",
            "url": url,
            "interval_seconds": 86400,
            "timeout_seconds": 30,
            "retries": 3,
            "enabled": true
        })
    }

    #[tokio::test]
    async fn authentication_fails_closed() {
        let response = post(test_state(None).await, initialize_body(), None, "localhost").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = post(
            test_state(Some(TOKEN)).await,
            initialize_body(),
            None,
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = post(
            test_state(Some(TOKEN)).await,
            initialize_body(),
            Some("wrong-token"),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = post(
            test_state(Some(TOKEN)).await,
            initialize_body(),
            Some("admin-test-token"),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn initialize_and_list_scoped_tools() {
        let state = test_state(Some(TOKEN)).await;
        let response = post(state.clone(), initialize_body(), Some(TOKEN), "localhost").await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = post(
            state,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
            Some(TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        let mut names: Vec<&str> = body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec![
                "create_monitor",
                "delete_monitor",
                "get_checks",
                "get_monitor",
                "get_uptime",
                "global_status",
                "list_incidents",
                "list_monitors",
                "pause_monitor",
                "resume_monitor",
                "run_check",
                "update_monitor"
            ]
        );
    }

    #[tokio::test]
    async fn every_read_tool_returns_a_result() {
        let state = test_state(Some(TOKEN)).await;
        let monitor = test_monitor();
        let id = monitor.id;
        state.storage.create_monitor(&monitor).await.unwrap();
        state
            .storage
            .record_check(&CheckResult::success(id, 10, CheckDetails::default()))
            .await
            .unwrap();
        state
            .storage
            .create_incident(&Incident::new(
                id,
                IncidentCause::Timeout,
                "timeout".to_string(),
            ))
            .await
            .unwrap();

        let calls = vec![
            ("list_monitors", json!({})),
            ("get_monitor", json!({ "id": id })),
            ("global_status", json!({})),
            ("list_incidents", json!({})),
            ("get_checks", json!({ "id": id, "limit": 10 })),
            ("get_uptime", json!({ "id": id, "period_hours": 24 })),
        ];

        for (index, (name, arguments)) in calls.into_iter().enumerate() {
            let response = post(
                state.clone(),
                tool_call_body(index as u64 + 1, name, arguments),
                Some(TOKEN),
                "localhost",
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "{name}");
            let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
            assert!(body["error"].is_null(), "{name}: {body}");
            assert_ne!(
                body["result"]["isError"],
                Value::Bool(true),
                "{name}: {body}"
            );
        }
    }

    #[tokio::test]
    async fn monitor_credentials_are_redacted() {
        let state = test_state(Some(TOKEN)).await;
        let monitor = test_monitor();
        let id = monitor.id;
        state.storage.create_monitor(&monitor).await.unwrap();

        for (index, name) in ["list_monitors", "get_monitor"].into_iter().enumerate() {
            let arguments = if name == "get_monitor" {
                json!({ "id": id })
            } else {
                json!({})
            };
            let response = post(
                state.clone(),
                tool_call_body(index as u64 + 1, name, arguments),
                Some(TOKEN),
                "localhost",
            )
            .await;
            let body = body_text(response).await;
            assert!(!body.contains("super-secret-password"), "{body}");
            assert!(!body.contains("super-secret-header"), "{body}");
            assert!(!body.contains("secret-user"), "{body}");
            assert!(body.contains(REDACTED), "{body}");
        }
    }

    #[tokio::test]
    async fn check_reads_include_timings_and_redact_secrets() {
        let state = test_state(Some(TOKEN)).await;
        let monitor = test_monitor();
        let id = monitor.id;
        state.storage.create_monitor(&monitor).await.unwrap();
        let details = CheckDetails {
            dns_ms: Some(1),
            connect_ms: Some(2),
            tls_ms: None,
            ttfb_ms: Some(4),
            ..CheckDetails::default()
        };
        state
            .storage
            .record_check(&CheckResult::failure(
                id,
                7,
                "secret-user super-secret-password super-secret-header".to_string(),
                IncidentCause::Unknown,
                details,
            ))
            .await
            .unwrap();

        let response = post(
            state,
            tool_call_body(1, "get_checks", json!({ "id": id, "limit": 10 })),
            Some(TOKEN),
            "localhost",
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_text(response).await;
        assert!(!body.contains("super-secret-password"), "{body}");
        assert!(!body.contains("super-secret-header"), "{body}");
        assert!(!body.contains("secret-user"), "{body}");
        assert!(body.contains(REDACTED), "{body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        let details = &body["result"]["structuredContent"]["checks"][0]["details"];
        assert_eq!(details["dns_ms"], 1);
        assert_eq!(details["connect_ms"], 2);
        assert!(details["tls_ms"].is_null());
        assert_eq!(details["ttfb_ms"], 4);
    }

    #[test]
    fn udp_payloads_and_expected_responses_are_redacted() {
        for send_only in [false, true] {
            let expected_response = (!send_only).then(|| "super-secret-response".to_string());
            let monitor = Monitor {
                monitor_type: MonitorType::Udp,
                config: MonitorConfig::Udp(illuin_core::UdpMonitorConfig {
                    host: "127.0.0.1".to_string(),
                    port: 9000,
                    payload: "super-secret-payload".to_string(),
                    payload_encoding: illuin_core::UdpEncoding::Text,
                    expected_response,
                    response_encoding: illuin_core::UdpEncoding::Text,
                    max_response_bytes: 1024,
                    send_only,
                }),
                ..test_monitor()
            };
            let error = if send_only {
                "super-secret-payload"
            } else {
                "super-secret-payload super-secret-response"
            };
            let input = json!({
                "config": serde_json::to_value(&monitor.config).unwrap(),
                "error": error
            });
            let Json(value) = sanitized(&input, std::slice::from_ref(&monitor)).unwrap();
            let output = value.to_string();
            assert!(!output.contains("super-secret-payload"), "{output}");
            assert!(!output.contains("super-secret-response"), "{output}");
            assert!(output.contains(REDACTED), "{output}");
        }
    }

    #[test]
    fn sql_monitor_credentials_are_redacted() {
        for (monitor_type, config) in [
            (
                MonitorType::Postgres,
                MonitorConfig::Postgres(illuin_core::SqlMonitorConfig {
                    host: "127.0.0.1".to_string(),
                    port: 5432,
                    database: "app".to_string(),
                    username: "secret-sql-user".to_string(),
                    password_env: "SECRET_SQL_PASSWORD".to_string(),
                    tls: true,
                }),
            ),
            (
                MonitorType::Mysql,
                MonitorConfig::Mysql(illuin_core::SqlMonitorConfig {
                    host: "127.0.0.1".to_string(),
                    port: 3306,
                    database: "app".to_string(),
                    username: "secret-sql-user".to_string(),
                    password_env: "SECRET_SQL_PASSWORD".to_string(),
                    tls: true,
                }),
            ),
        ] {
            let monitor = Monitor {
                monitor_type,
                config,
                ..test_monitor()
            };
            let input = json!({
                "config": serde_json::to_value(&monitor.config).unwrap(),
                "error": "secret-sql-user SECRET_SQL_PASSWORD"
            });
            let Json(value) = sanitized(&input, std::slice::from_ref(&monitor)).unwrap();
            let output = value.to_string();
            assert!(!output.contains("secret-sql-user"), "{output}");
            assert!(!output.contains("SECRET_SQL_PASSWORD"), "{output}");
            assert!(output.contains(REDACTED), "{output}");
        }
    }

    #[tokio::test]
    async fn disallowed_host_is_rejected() {
        let response = post(
            test_state(Some(TOKEN)).await,
            initialize_body(),
            Some(TOKEN),
            "evil.example",
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn invalid_uptime_period_is_rejected() {
        let state = test_state(Some(TOKEN)).await;
        let monitor = test_monitor();
        let id = monitor.id;
        state.storage.create_monitor(&monitor).await.unwrap();
        state
            .storage
            .set_monitor_state(id, MonitorState::Up)
            .await
            .unwrap();

        let response = post(
            state,
            tool_call_body(1, "get_uptime", json!({ "id": id, "period_hours": 0 })),
            Some(TOKEN),
            "localhost",
        )
        .await;
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        assert_eq!(body["result"]["isError"], Value::Bool(true));
    }

    #[tokio::test]
    async fn uptime_reads_include_standard_latency_summaries() {
        let state = test_state(Some(TOKEN)).await;
        let monitor = test_monitor();
        let id = monitor.id;
        state.storage.create_monitor(&monitor).await.unwrap();
        for latency in [40, 10, 30, 20] {
            state
                .storage
                .record_check(&CheckResult::success(id, latency, CheckDetails::default()))
                .await
                .unwrap();
        }

        for (index, period) in illuin_core::LATENCY_PERIODS_HOURS.into_iter().enumerate() {
            let response = post(
                state.clone(),
                tool_call_body(
                    index as u64 + 1,
                    "get_uptime",
                    json!({ "id": id, "period_hours": period }),
                ),
                Some(TOKEN),
                "localhost",
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
            let summary = &body["result"]["structuredContent"];
            assert_eq!(summary["total_checks"], 4, "{body}");
            assert_eq!(summary["latency"]["period_hours"], period, "{body}");
            assert_eq!(summary["latency"]["sample_count"], 4, "{body}");
            assert_eq!(summary["latency"]["p50_ms"], 20, "{body}");
            assert_eq!(summary["latency"]["p95_ms"], 40, "{body}");
        }

        let response = post(
            state,
            tool_call_body(5, "get_uptime", json!({ "id": id, "period_hours": 12 })),
            Some(TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        let summary = &body["result"]["structuredContent"];
        assert_eq!(summary["period_hours"], 12);
        assert_eq!(summary["total_checks"], 4);
        assert!(summary.get("latency").is_none());
    }

    #[tokio::test]
    async fn read_token_gets_403_for_every_write_tool() {
        let state = test_state(Some(TOKEN)).await;
        let write_tools = [
            "create_monitor",
            "update_monitor",
            "delete_monitor",
            "pause_monitor",
            "resume_monitor",
            "run_check",
        ];

        for (index, name) in write_tools.into_iter().enumerate() {
            let response = post(
                state.clone(),
                tool_call_body(index as u64 + 1, name, json!({})),
                Some(TOKEN),
                "localhost",
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}");
            assert!(response.headers()[header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .contains("insufficient_scope"));
        }

        let batch = json!([
            { "jsonrpc": "2.0", "id": 90, "method": "tools/list", "params": {} },
            {
                "jsonrpc": "2.0",
                "id": 91,
                "method": "tools/call",
                "params": { "name": "delete_monitor", "arguments": {} }
            }
        ]);
        let response = post(state.clone(), batch, Some(TOKEN), "localhost").await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(state.storage.list_monitors().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn write_tools_manage_monitor_lifecycle() {
        let state = test_state(Some(TOKEN)).await;
        let response = post(
            state.clone(),
            tool_call_body(
                1,
                "create_monitor",
                monitor_definition("Created", "https://example.com"),
            ),
            Some(WRITE_TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        let id = body["result"]["structuredContent"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let id = Uuid::parse_str(&id).unwrap();
        assert_eq!(
            state.storage.get_monitor(id).await.unwrap().unwrap().name,
            "Created"
        );

        let mut update = monitor_definition("Updated", "https://example.org");
        update["id"] = json!(id);
        let response = post(
            state.clone(),
            tool_call_body(2, "update_monitor", update),
            Some(WRITE_TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            state.storage.get_monitor(id).await.unwrap().unwrap().name,
            "Updated"
        );

        let response = post(
            state.clone(),
            tool_call_body(3, "pause_monitor", json!({ "id": id })),
            Some(WRITE_TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            state.storage.get_monitor_state(id).await.unwrap(),
            Some(MonitorState::Maintenance)
        );

        let response = post(
            state.clone(),
            tool_call_body(4, "resume_monitor", json!({ "id": id })),
            Some(WRITE_TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            state.storage.get_monitor_state(id).await.unwrap(),
            Some(MonitorState::Up)
        );

        let response = post(
            state.clone(),
            tool_call_body(5, "delete_monitor", json!({ "id": id })),
            Some(WRITE_TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(state.storage.get_monitor(id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn invalid_write_does_not_create_a_monitor() {
        let state = test_state(Some(TOKEN)).await;
        let mut definition = monitor_definition("Invalid", "https://example.com");
        definition["interval_seconds"] = json!(0);
        let response = post(
            state.clone(),
            tool_call_body(1, "create_monitor", definition),
            Some(WRITE_TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        assert_eq!(body["result"]["isError"], Value::Bool(true));
        assert!(state.storage.list_monitors().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn mcp_run_check_executes_and_persists() {
        let (url, shutdown_tx, server) = health_server().await;
        let state = test_state(Some(TOKEN)).await;
        let mut monitor = test_monitor();
        monitor.interval_seconds = 86400;
        let MonitorConfig::Http {
            url: monitor_url, ..
        } = &mut monitor.config
        else {
            unreachable!();
        };
        *monitor_url = url;
        let id = monitor.id;
        state.runtime.create_monitor(monitor).await.unwrap();

        let response = post(
            state.clone(),
            tool_call_body(1, "run_check", json!({ "id": id })),
            Some(WRITE_TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        assert_ne!(body["result"]["isError"], Value::Bool(true), "{body}");
        let details = &body["result"]["structuredContent"]["details"];
        assert!(details["connect_ms"].is_number(), "{body}");
        assert!(details["ttfb_ms"].is_number(), "{body}");
        assert!(details["dns_ms"].is_null(), "{body}");
        assert!(details["tls_ms"].is_null(), "{body}");
        assert!(!body.to_string().contains("super-secret"));
        let checks = state.storage.get_checks(id, 10).await.unwrap();
        assert_eq!(checks.len(), 1);
        assert!(checks[0].success);

        let response = post(
            state.clone(),
            tool_call_body(2, "get_checks", json!({ "id": id, "limit": 10 })),
            Some(TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        let details = &body["result"]["structuredContent"]["checks"][0]["details"];
        assert!(details["connect_ms"].is_number(), "{body}");
        assert!(details["ttfb_ms"].is_number(), "{body}");
        assert!(details["dns_ms"].is_null(), "{body}");
        assert!(details["tls_ms"].is_null(), "{body}");

        shutdown_tx.send(()).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rest_run_check_uses_the_same_runtime() {
        let (url, shutdown_tx, server) = health_server().await;
        let state = test_state(Some(TOKEN)).await;
        let mut monitor = test_monitor();
        monitor.interval_seconds = 86400;
        let MonitorConfig::Http {
            url: monitor_url, ..
        } = &mut monitor.config
        else {
            unreachable!();
        };
        *monitor_url = url;
        let id = monitor.id;
        state.runtime.create_monitor(monitor).await.unwrap();

        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/monitors/{id}/check"))
            .header(header::AUTHORIZATION, "Bearer admin-test-token")
            .body(Body::empty())
            .unwrap();
        let response = crate::build_router(state.clone())
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_text(response).await;
        assert!(!body.contains("super-secret"), "{body}");
        assert!(!body.contains("secret-user"), "{body}");
        let result: CheckResult = serde_json::from_str(&body).unwrap();
        assert!(result.success);
        assert_eq!(result.details.dns_ms, None);
        assert!(result.details.connect_ms.is_some());
        assert_eq!(result.details.tls_ms, None);
        assert!(result.details.ttfb_ms.is_some());
        let value: Value = serde_json::from_str(&body).unwrap();
        assert!(value.get("config").is_none());
        assert!(value.get("headers").is_none());
        assert_eq!(state.storage.get_checks(id, 10).await.unwrap().len(), 1);

        shutdown_tx.send(()).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn oauth_scopes_are_enforced() {
        let state = oauth_test_state().await;
        let read_token = access_token(identity(), "mcp:read");
        let response = post(
            state.clone(),
            tool_call_body(1, "list_monitors", json!({})),
            Some(&read_token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = post(
            state.clone(),
            tool_call_body(2, "delete_monitor", json!({})),
            Some(&read_token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let write_token = access_token(identity(), "mcp:read mcp:write");
        let response = post(
            state.clone(),
            tool_call_body(
                3,
                "create_monitor",
                monitor_definition("OAuth monitor", "https://example.com"),
            ),
            Some(&write_token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        assert!(body["result"]["structuredContent"]["id"].is_string());
    }

    #[tokio::test]
    async fn oauth_rejects_invalid_tokens() {
        let state = oauth_test_state().await;
        let wrong_issuer = jwt_with_claims(
            identity(),
            json!({
                "iss": "https://attacker.example.com",
                "aud": AUDIENCE,
                "exp": get_current_timestamp() + 3600,
                "scope": "mcp:read"
            }),
        );
        let wrong_audience = jwt_with_claims(
            identity(),
            json!({
                "iss": ISSUER,
                "aud": "https://another-service.example.com",
                "exp": get_current_timestamp() + 3600,
                "scope": "mcp:read"
            }),
        );
        let expired = jwt_with_claims(
            identity(),
            json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "exp": get_current_timestamp() - 3600,
                "scope": "mcp:read"
            }),
        );
        let mut bad_signature = access_token(identity(), "mcp:read");
        bad_signature.push('x');
        let hs256 = encode(
            &JwtHeader::new(Algorithm::HS256),
            &json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "exp": get_current_timestamp() + 3600,
                "scope": "mcp:read"
            }),
            &EncodingKey::from_secret(b"test-secret").unwrap(),
        )
        .unwrap();

        for (index, token) in [
            wrong_issuer,
            wrong_audience,
            expired,
            bad_signature,
            hs256,
            "not-a-jwt".to_string(),
        ]
        .into_iter()
        .enumerate()
        {
            let response = post(
                state.clone(),
                tool_call_body(index as u64 + 1, "list_monitors", json!({})),
                Some(&token),
                "localhost",
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "case {index}");
        }
    }

    #[tokio::test]
    async fn oauth_rejects_id_tokens_and_insufficient_scopes() {
        let state = oauth_test_state().await;
        let id_token = jwt_with_claims(
            identity(),
            json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "exp": get_current_timestamp() + 3600,
                "scope": "mcp:read",
                "token_use": "id"
            }),
        );
        let response = post(
            state.clone(),
            tool_call_body(1, "list_monitors", json!({})),
            Some(&id_token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let nonce_token = jwt_with_claims(
            identity(),
            json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "exp": get_current_timestamp() + 3600,
                "scope": "mcp:read",
                "nonce": "id-token-nonce"
            }),
        );
        let response = post(
            state.clone(),
            tool_call_body(2, "list_monitors", json!({})),
            Some(&nonce_token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let unrelated_scope = access_token(identity(), "openid profile");
        let response = post(
            state.clone(),
            tool_call_body(2, "list_monitors", json!({})),
            Some(&unrelated_scope),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("scope=\"mcp:read\""));

        let scp_token = jwt_with_claims(
            identity(),
            json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "exp": get_current_timestamp() + 3600,
                "scp": ["mcp:read"]
            }),
        );
        let response = post(
            state,
            tool_call_body(3, "list_monitors", json!({})),
            Some(&scp_token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn oauth_metadata_challenges_and_static_tokens() {
        let state = oauth_test_state().await;
        let response = get(
            state.clone(),
            "http://localhost/.well-known/oauth-protected-resource/mcp",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&body_text(response).await).unwrap();
        assert_eq!(body["resource"], json!(AUDIENCE));
        assert_eq!(body["authorization_servers"][0], json!(ISSUER));
        assert_eq!(body["scopes_supported"], json!(["mcp:read", "mcp:write"]));

        let response = get(
            state.clone(),
            "http://localhost/.well-known/oauth-protected-resource",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = post(state.clone(), initialize_body(), None, "localhost").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap();
        assert!(challenge.contains(
            "resource_metadata=\"https://illuin.example.com/.well-known/oauth-protected-resource/mcp\""
        ));
        assert!(challenge.contains("scope=\"mcp:read\""));

        let response = post(
            state.clone(),
            initialize_body(),
            Some("invalid-token"),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("error=\"invalid_token\""));

        let read_token = access_token(identity(), "mcp:read");
        let response = post(
            state.clone(),
            tool_call_body(2, "delete_monitor", json!({})),
            Some(&read_token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let challenge = response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap();
        assert!(challenge.contains("scope=\"mcp:write\""));
        assert!(challenge.contains("resource_metadata="));

        let response = post(
            state,
            tool_call_body(3, "list_monitors", json!({})),
            Some(TOKEN),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn oauth_fetches_and_caches_jwks() {
        let (jwks_uri, shutdown_tx, server) = jwks_server(identity().jwks.clone()).await;
        let mut state = test_state(Some(TOKEN)).await;
        state.mcp.oauth = Some(
            OAuthConfig::new(
                ISSUER.to_string(),
                AUDIENCE.to_string(),
                jwks_uri,
                AUDIENCE.to_string(),
            )
            .unwrap(),
        );
        let token = access_token(identity(), "mcp:read");

        let response = post(
            state.clone(),
            tool_call_body(1, "list_monitors", json!({})),
            Some(&token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        shutdown_tx.send(()).unwrap();
        server.await.unwrap();
        let response = post(
            state,
            tool_call_body(2, "list_monitors", json!({})),
            Some(&token),
            "localhost",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn oauth_rejects_non_https_configuration() {
        assert!(OAuthConfig::new(
            "http://issuer.example.com".to_string(),
            AUDIENCE.to_string(),
            "https://issuer.example.com/jwks".to_string(),
            AUDIENCE.to_string(),
        )
        .is_err());
        assert!(OAuthConfig::new(
            ISSUER.to_string(),
            AUDIENCE.to_string(),
            "http://169.254.169.254/latest/meta-data".to_string(),
            AUDIENCE.to_string(),
        )
        .is_err());
    }
}
