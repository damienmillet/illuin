use super::{McpAccess, McpAuthError};
use jsonwebtoken::{
    decode, decode_header,
    jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse},
    Algorithm, DecodingKey, Validation,
};
use serde::Deserialize;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::RwLock;
use url::Url;

const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct OAuthConfig {
    pub issuer: String,
    pub audience: String,
    pub resource_url: String,
    pub resource_metadata_url: String,
    jwks_uri: String,
    client: reqwest::Client,
    keys: Arc<RwLock<Option<CachedJwks>>>,
}

#[derive(Clone)]
struct CachedJwks {
    set: Arc<JwkSet>,
    fetched_at: Instant,
}

impl OAuthConfig {
    pub fn from_env() -> Option<Self> {
        let issuer = env_value("ILLUIN_MCP_OIDC_ISSUER");
        let audience = env_value("ILLUIN_MCP_OAUTH_AUDIENCE");
        let jwks_uri = env_value("ILLUIN_MCP_OIDC_JWKS_URI");
        match (issuer, audience, jwks_uri) {
            (None, None, None) => None,
            (Some(issuer), Some(audience), Some(jwks_uri)) => {
                let resource_url =
                    env_value("ILLUIN_MCP_OAUTH_RESOURCE_URL").unwrap_or_else(|| audience.clone());
                match Self::new(issuer, audience, jwks_uri, resource_url) {
                    Ok(config) => Some(config),
                    Err(error) => {
                        tracing::warn!(%error, "Invalid MCP OAuth configuration; OAuth is disabled");
                        None
                    }
                }
            }
            _ => {
                tracing::warn!("Incomplete MCP OAuth configuration; OAuth is disabled");
                None
            }
        }
    }

    pub fn new(
        issuer: String,
        audience: String,
        jwks_uri: String,
        resource_url: String,
    ) -> Result<Self, String> {
        validate_url("ILLUIN_MCP_OIDC_ISSUER", &issuer)?;
        validate_url("ILLUIN_MCP_OAUTH_AUDIENCE", &audience)?;
        validate_url("ILLUIN_MCP_OIDC_JWKS_URI", &jwks_uri)?;
        validate_url("ILLUIN_MCP_OAUTH_RESOURCE_URL", &resource_url)?;
        let resource_metadata_url = resource_metadata_url(&resource_url)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "Failed to build OAuth HTTP client".to_string())?;

        Ok(Self {
            issuer,
            audience,
            resource_url,
            resource_metadata_url,
            jwks_uri,
            client,
            keys: Arc::new(RwLock::new(None)),
        })
    }

    pub(super) async fn access(&self, token: &str) -> Result<McpAccess, McpAuthError> {
        let header = decode_header(token).map_err(|_| McpAuthError::Unauthorized)?;
        if header.alg != Algorithm::RS256 {
            return Err(McpAuthError::Unauthorized);
        }

        let keys = self.jwks().await?;
        let jwk = find_key(&keys, header.kid.as_deref())
            .filter(|jwk| valid_jwk(jwk))
            .ok_or(McpAuthError::Unauthorized)?;
        let key = DecodingKey::from_jwk(jwk).map_err(|_| McpAuthError::Unauthorized)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[self.audience.as_str()]);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = 30;

        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|_| McpAuthError::Unauthorized)?
            .claims;
        if claims
            .token_use
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("id"))
            || claims.nonce.is_some()
            || claims.at_hash.is_some()
            || claims.c_hash.is_some()
        {
            return Err(McpAuthError::Unauthorized);
        }
        if claims.has_scope("mcp:write") {
            Ok(McpAccess::ReadWrite)
        } else if claims.has_scope("mcp:read") {
            Ok(McpAccess::Read)
        } else {
            Err(McpAuthError::InsufficientScope("mcp:read"))
        }
    }

    async fn jwks(&self) -> Result<Arc<JwkSet>, McpAuthError> {
        let mut cache = self.keys.write().await;
        if let Some(cached) = cache.as_ref() {
            if cached.fetched_at.elapsed() < JWKS_CACHE_TTL {
                return Ok(cached.set.clone());
            }
        }

        let response = self
            .client
            .get(&self.jwks_uri)
            .send()
            .await
            .map_err(|_| McpAuthError::Unauthorized)?;
        if !response.status().is_success() {
            return Err(McpAuthError::Unauthorized);
        }
        let set = Arc::new(
            response
                .json::<JwkSet>()
                .await
                .map_err(|_| McpAuthError::Unauthorized)?,
        );
        *cache = Some(CachedJwks {
            set: set.clone(),
            fetched_at: Instant::now(),
        });
        Ok(set)
    }

    #[cfg(test)]
    pub(crate) async fn set_jwks(&self, set: JwkSet) {
        *self.keys.write().await = Some(CachedJwks {
            set: Arc::new(set),
            fetched_at: Instant::now(),
        });
    }
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn validate_url(name: &str, value: &str) -> Result<(), String> {
    let parsed = Url::parse(value).map_err(|_| format!("{name} must be a valid URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{name} must not contain credentials"));
    }
    if parsed.fragment().is_some() {
        return Err(format!("{name} must not contain a fragment"));
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if parsed.host_str().is_some_and(is_loopback_host) => Ok(()),
        _ => Err(format!("{name} must use HTTPS")),
    }
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .map(|address| address.is_loopback())
            .unwrap_or(false)
}

fn resource_metadata_url(resource_url: &str) -> Result<String, String> {
    let mut url = Url::parse(resource_url).map_err(|_| "Invalid MCP resource URL".to_string())?;
    let path = url.path().trim_end_matches('/');
    let metadata_path = if path.is_empty() {
        "/.well-known/oauth-protected-resource".to_string()
    } else {
        format!("/.well-known/oauth-protected-resource{path}")
    };
    url.set_path(&metadata_path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

fn find_key<'a>(set: &'a JwkSet, kid: Option<&str>) -> Option<&'a Jwk> {
    match kid {
        Some(kid) => set
            .keys
            .iter()
            .find(|jwk| jwk.common.key_id.as_deref() == Some(kid)),
        None if set.keys.len() == 1 => set.keys.first(),
        None => None,
    }
}

fn valid_jwk(jwk: &Jwk) -> bool {
    if !matches!(&jwk.algorithm, AlgorithmParameters::RSA(_)) {
        return false;
    }
    if jwk
        .common
        .key_algorithm
        .is_some_and(|algorithm| algorithm != KeyAlgorithm::RS256)
    {
        return false;
    }
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|usage| usage != &PublicKeyUse::Signature)
    {
        return false;
    }
    if jwk
        .common
        .key_operations
        .as_ref()
        .is_some_and(|operations| !operations.contains(&KeyOperations::Verify))
    {
        return false;
    }
    true
}

#[derive(Debug, Deserialize)]
struct Claims {
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    scp: Option<ScopeClaim>,
    #[serde(default)]
    token_use: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    at_hash: Option<String>,
    #[serde(default)]
    c_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ScopeClaim {
    SpaceDelimited(String),
    List(Vec<String>),
}

impl Claims {
    fn has_scope(&self, expected: &str) -> bool {
        self.scope
            .as_deref()
            .is_some_and(|scope| scope.split_whitespace().any(|scope| scope == expected))
            || match &self.scp {
                Some(ScopeClaim::SpaceDelimited(scope)) => {
                    scope.split_whitespace().any(|scope| scope == expected)
                }
                Some(ScopeClaim::List(scopes)) => scopes.iter().any(|scope| scope == expected),
                None => false,
            }
    }
}
