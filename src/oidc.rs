//! OpenID Connect sign-in: authorization code flow with PKCE (S256), a nonce,
//! and full ID-token validation (signature against the provider's JWKS,
//! issuer, audience, expiry, nonce, authorized party), then the allowed groups
//! and, when configured, the authentication methods (`amr`).

use std::{
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{DecodingKey, Validation, jwk::JwkSet};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::OidcConfig;

/// Provider metadata and keys are refreshed after this long, and at most this
/// often when a token names an unknown key id.
const PROVIDER_TTL: Duration = Duration::from_secs(3600);
const KEY_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// What the browser carries, encrypted, between `/login` and `/callback`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingLogin {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
}

/// A validated, allowed person.
#[derive(Clone, Debug)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub display: String,
    /// In an administrator group at this sign-in.
    pub admin: bool,
}

#[derive(Debug)]
pub enum LoginError {
    /// The provider could not be reached or answered something unusable.
    Provider(String),
    /// The ID token failed validation.
    Token(String),
    /// Valid token, but the person is in none of the allowed or
    /// administrator groups.
    NotAllowed,
    /// Valid token, but its `amr` names none of the required methods, for
    /// example a password-only sign-in where a second factor is required.
    /// Carries the methods the token named.
    WeakAuthentication(Vec<String>),
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Provider(reason) => write!(f, "identity provider: {reason}"),
            Self::Token(reason) => write!(f, "ID token rejected: {reason}"),
            Self::NotAllowed => write!(f, "not in an allowed group"),
            Self::WeakAuthentication(amr) => {
                write!(f, "authentication methods {amr:?} include none of the required ones")
            }
        }
    }
}

struct Provider {
    authorization_endpoint: Url,
    token_endpoint: Url,
    keys: JwkSet,
    fetched: Instant,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    aud: serde_json::Value,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, deserialize_with = "string_or_list")]
    groups: Vec<String>,
    #[serde(default, deserialize_with = "string_or_list")]
    amr: Vec<String>,
}

pub struct Oidc {
    config: OidcConfig,
    http: reqwest::Client,
    provider: RwLock<Option<Arc<Provider>>>,
}

impl Oidc {
    pub fn new(config: OidcConfig) -> reqwest::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("headscale-selfservice/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { config, http, provider: RwLock::new(None) })
    }

    /// Start a sign-in: the URL to send the browser to, and what to remember.
    pub async fn begin(&self, redirect_uri: &str) -> Result<(Url, PendingLogin), LoginError> {
        let provider = self.provider(false).await?;
        let pending = PendingLogin { state: random_token(), nonce: random_token(), verifier: random_token() };
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pending.verifier.as_bytes()));
        let mut url = provider.authorization_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "openid profile email groups")
            .append_pair("state", &pending.state)
            .append_pair("nonce", &pending.nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok((url, pending))
    }

    /// Finish a sign-in: exchange the code, validate the ID token, check the
    /// groups and the authentication methods.
    pub async fn complete(
        &self,
        code: &str,
        pending: &PendingLogin,
        redirect_uri: &str,
    ) -> Result<Identity, LoginError> {
        let provider = self.provider(false).await?;
        let response = self
            .http
            .post(provider.token_endpoint.clone())
            .header(reqwest::header::AUTHORIZATION, self.basic_auth())
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", &pending.verifier),
            ])
            .send()
            .await
            .map_err(|error| LoginError::Provider(format!("token request failed: {error}")))?;
        if !response.status().is_success() {
            return Err(LoginError::Provider(format!("token endpoint answered {}", response.status())));
        }
        let token: TokenResponse = response
            .json()
            .await
            .map_err(|error| LoginError::Provider(format!("token response: {error}")))?;
        let id_token =
            token.id_token.ok_or_else(|| LoginError::Token("no id_token in the response".into()))?;
        let claims = self.validate(&id_token, &provider).await?;

        if !claims.nonce.as_deref().is_some_and(|nonce| constant_time_eq(nonce, &pending.nonce)) {
            return Err(LoginError::Token("nonce does not match".into()));
        }
        let audiences = match &claims.aud {
            serde_json::Value::Array(values) => values.len(),
            _ => 1,
        };
        if audiences > 1 && claims.azp.as_deref() != Some(self.config.client_id.as_str()) {
            return Err(LoginError::Token("several audiences and azp is not this client".into()));
        }
        let in_any = |groups: &[String]| claims.groups.iter().any(|group| groups.contains(group));
        let admin = in_any(&self.config.admin_groups);
        if !admin && !in_any(&self.config.allowed_groups) {
            return Err(LoginError::NotAllowed);
        }
        if !satisfies_required_amr(&self.config.required_amr, &claims.amr) {
            return Err(LoginError::WeakAuthentication(claims.amr));
        }
        let display =
            claims.preferred_username.or(claims.email).or(claims.name).unwrap_or_else(|| claims.sub.clone());
        Ok(Identity { issuer: self.config.issuer.clone(), subject: claims.sub, display, admin })
    }

    async fn validate(&self, token: &str, provider: &Arc<Provider>) -> Result<Claims, LoginError> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|error| LoginError::Token(error.to_string()))?;
        if header.alg != self.config.signing_algorithm {
            return Err(LoginError::Token(format!(
                "signed with {:?}, expected {:?}",
                header.alg, self.config.signing_algorithm
            )));
        }
        let key = match find_key(&provider.keys, header.kid.as_deref()) {
            Some(key) => key,
            None => {
                // The provider may have rotated its keys since we fetched them.
                let refreshed = self.provider(true).await?;
                find_key(&refreshed.keys, header.kid.as_deref())
                    .ok_or_else(|| LoginError::Token("no matching signing key".into()))?
            }
        };
        let mut validation = Validation::new(self.config.signing_algorithm);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.client_id]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.leeway = 60;
        jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map(|data| data.claims)
            .map_err(|error| LoginError::Token(error.to_string()))
    }

    async fn provider(&self, refresh_keys: bool) -> Result<Arc<Provider>, LoginError> {
        if let Some(provider) = self.provider.read().expect("provider lock").clone() {
            let age = provider.fetched.elapsed();
            let fresh = age < PROVIDER_TTL;
            let may_refresh = age >= KEY_REFRESH_INTERVAL;
            if fresh && !(refresh_keys && may_refresh) {
                return Ok(provider);
            }
        }
        let provider = Arc::new(self.fetch_provider().await?);
        *self.provider.write().expect("provider lock") = Some(provider.clone());
        Ok(provider)
    }

    async fn fetch_provider(&self) -> Result<Provider, LoginError> {
        let issuer = &self.config.issuer;
        let issuer_url = Url::parse(issuer).map_err(|error| LoginError::Provider(error.to_string()))?;
        let discovery_url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        let discovery: Discovery = self.get_json(&discovery_url).await?;
        if discovery.issuer != *issuer {
            return Err(LoginError::Provider(format!(
                "discovery names issuer {}, expected {issuer}",
                discovery.issuer
            )));
        }
        if let Some(methods) = &discovery.code_challenge_methods_supported
            && !methods.iter().any(|method| method == "S256")
        {
            return Err(LoginError::Provider("provider does not offer PKCE S256".into()));
        }
        let endpoint = |value: &str| -> Result<Url, LoginError> {
            let url = Url::parse(value).map_err(|error| LoginError::Provider(error.to_string()))?;
            if url.scheme() != issuer_url.scheme() {
                return Err(LoginError::Provider(format!(
                    "endpoint {url} does not use {}",
                    issuer_url.scheme()
                )));
            }
            Ok(url)
        };
        let authorization_endpoint = endpoint(&discovery.authorization_endpoint)?;
        let token_endpoint = endpoint(&discovery.token_endpoint)?;
        let keys: JwkSet = self.get_json(endpoint(&discovery.jwks_uri)?.as_str()).await?;
        Ok(Provider { authorization_endpoint, token_endpoint, keys, fetched: Instant::now() })
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, LoginError> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|error| LoginError::Provider(format!("{url}: {error}")))?;
        if !response.status().is_success() {
            return Err(LoginError::Provider(format!("{url} answered {}", response.status())));
        }
        response.json().await.map_err(|error| LoginError::Provider(format!("{url}: {error}")))
    }

    /// RFC 6749 section 2.3.1: both parts form-encoded before base64.
    fn basic_auth(&self) -> String {
        let encode = |value: &str| url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
        let pair = format!("{}:{}", encode(&self.config.client_id), encode(&self.config.client_secret));
        format!("Basic {}", STANDARD.encode(pair))
    }
}

fn find_key(keys: &JwkSet, kid: Option<&str>) -> Option<DecodingKey> {
    let jwk = match kid {
        Some(kid) => keys.find(kid)?,
        None if keys.keys.len() == 1 => &keys.keys[0],
        None => return None,
    };
    DecodingKey::from_jwk(jwk).ok()
}

/// 256 bits from the operating system, URL-safe.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("operating system random source");
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    left.len() == right.len() && left.iter().zip(right).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// With no required methods, any sign-in passes; otherwise the token must name
/// at least one of them. A token without `amr` names none.
fn satisfies_required_amr(required: &[String], amr: &[String]) -> bool {
    required.is_empty() || amr.iter().any(|method| required.contains(method))
}

/// Providers send `groups` and `amr` as lists, and some send a single string.
fn string_or_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Groups {
        One(String),
        Many(Vec<String>),
        Null(()),
    }
    Ok(match Groups::deserialize(deserializer)? {
        Groups::One(group) => vec![group],
        Groups::Many(groups) => groups,
        Groups::Null(()) => Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_amr_needs_one_listed_method() {
        let strings = |values: &[&str]| values.iter().map(|value| value.to_string()).collect::<Vec<_>>();
        let required = strings(&["mfa", "otp"]);
        assert!(satisfies_required_amr(&[], &[]));
        assert!(satisfies_required_amr(&[], &strings(&["pwd"])));
        assert!(satisfies_required_amr(&required, &strings(&["mfa"])));
        assert!(satisfies_required_amr(&required, &strings(&["pwd", "otp"])));
        assert!(!satisfies_required_amr(&required, &strings(&["pwd"])));
        assert!(!satisfies_required_amr(&required, &[]));
        assert!(!satisfies_required_amr(&required, &strings(&["MFA"])), "methods compare exactly");
    }

    #[test]
    fn tokens_are_long_and_distinct() {
        let (a, b) = (random_token(), random_token());
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
    }

    #[test]
    fn constant_time_eq_compares_whole_strings() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }

    #[test]
    fn groups_accept_a_string_or_a_list() {
        #[derive(Deserialize)]
        struct Probe {
            #[serde(default, deserialize_with = "string_or_list")]
            groups: Vec<String>,
        }
        let one: Probe = serde_json::from_str(r#"{"groups":"tailnet"}"#).unwrap();
        let many: Probe = serde_json::from_str(r#"{"groups":["a","tailnet"]}"#).unwrap();
        let none: Probe = serde_json::from_str("{}").unwrap();
        assert_eq!(one.groups, ["tailnet"]);
        assert_eq!(many.groups, ["a", "tailnet"]);
        assert!(none.groups.is_empty());
    }
}
