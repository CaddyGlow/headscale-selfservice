//! A narrow client for the Headscale REST API (v1, Headscale 0.29).
//!
//! The API key is full-admin: Headscale has no per-user scopes. Every
//! ownership decision therefore happens in this panel, in `web.rs`, and this
//! module exposes only the calls the panel needs.

use std::{fmt, sync::Arc, time::Duration};

use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub provider: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    pub id: String,
    /// The hostname the device reported.
    #[serde(default)]
    pub name: String,
    /// The MagicDNS name, which a rename changes.
    #[serde(default)]
    pub given_name: String,
    #[serde(default)]
    pub user: Option<User>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub expiry: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// A pre-auth key as Headscale lists it. The key value is deliberately not
/// read: the list never needs it, and older keys come back in plain text.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreAuthKey {
    pub id: String,
    #[serde(default)]
    pub user: Option<User>,
    #[serde(default)]
    pub reusable: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub used: bool,
    #[serde(default)]
    pub expiration: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub acl_tags: Vec<String>,
}

/// A key value. `Debug` never prints it, so it cannot reach a log by accident.
pub struct KeySecret(String);

impl KeySecret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeySecret(<redacted>)")
    }
}

/// A key Headscale just created: the only time its value is available.
#[derive(Debug)]
pub struct CreatedKey {
    pub details: PreAuthKey,
    pub secret: KeySecret,
}

#[derive(Deserialize)]
struct UsersResponse {
    #[serde(default)]
    users: Vec<User>,
}

#[derive(Deserialize)]
struct NodesResponse {
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct NodeResponse {
    node: Option<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreAuthKeysResponse {
    #[serde(default)]
    pre_auth_keys: Vec<PreAuthKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatedKeyResponse {
    pre_auth_key: Value,
}

#[derive(Debug)]
pub enum Error {
    Transport(reqwest::Error),
    Status { status: u16, body: String },
    Decode(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "cannot reach Headscale: {error}"),
            Self::Status { status, body } => write!(f, "Headscale answered {status}: {body}"),
            Self::Decode(error) => write!(f, "unexpected Headscale response: {error}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: Url,
    api_key: Arc<str>,
}

impl Client {
    pub fn new(base: Url, api_key: &str) -> reqwest::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("headscale-selfservice/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { http, base, api_key: Arc::from(api_key) })
    }

    pub async fn users(&self) -> Result<Vec<User>, Error> {
        let response: UsersResponse = self.json(reqwest::Method::GET, &["user"]).await?;
        Ok(response.users)
    }

    pub async fn nodes(&self) -> Result<Vec<Node>, Error> {
        let response: NodesResponse = self.json(reqwest::Method::GET, &["node"]).await?;
        Ok(response.nodes)
    }

    /// `None` when Headscale has no node with this id.
    pub async fn node(&self, id: u64) -> Result<Option<Node>, Error> {
        match self.json::<NodeResponse>(reqwest::Method::GET, &["node", &id.to_string()]).await {
            Ok(response) => Ok(response.node),
            Err(Error::Status { status: 404, .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn rename(&self, id: u64, new_name: &str) -> Result<(), Error> {
        self.send(reqwest::Method::POST, &["node", &id.to_string(), "rename", new_name]).await
    }

    /// Expire the node now: the device must sign in again.
    pub async fn expire(&self, id: u64) -> Result<(), Error> {
        self.send(reqwest::Method::POST, &["node", &id.to_string(), "expire"]).await
    }

    pub async fn delete(&self, id: u64) -> Result<(), Error> {
        self.send(reqwest::Method::DELETE, &["node", &id.to_string()]).await
    }

    /// Every user's pre-auth keys: Headscale 0.29 cannot filter by user.
    pub async fn pre_auth_keys(&self) -> Result<Vec<PreAuthKey>, Error> {
        let response: PreAuthKeysResponse = self.json(reqwest::Method::GET, &["preauthkey"]).await?;
        Ok(response.pre_auth_keys)
    }

    /// A single-use, untagged key for `user_id` that expires at `expiration`
    /// (RFC 3339). The panel never asks for anything else.
    pub async fn create_pre_auth_key(
        &self,
        user_id: &str,
        ephemeral: bool,
        expiration: &str,
    ) -> Result<CreatedKey, Error> {
        let body = json!({
            "user": user_id,
            "reusable": false,
            "ephemeral": ephemeral,
            "expiration": expiration,
            "aclTags": [],
        });
        let response: CreatedKeyResponse =
            self.json_with(reqwest::Method::POST, &["preauthkey"], Some(&body)).await?;
        let mut raw = response.pre_auth_key;
        let secret = match raw.get_mut("key").map(Value::take) {
            Some(Value::String(key)) if !key.is_empty() => KeySecret(key),
            _ => return Err(Error::Decode("the created key has no value".into())),
        };
        let details = serde_json::from_value(raw).map_err(|error| Error::Decode(error.to_string()))?;
        Ok(CreatedKey { details, secret })
    }

    /// Expire a pre-auth key now, so it can no longer register a device.
    pub async fn expire_pre_auth_key(&self, id: &str) -> Result<(), Error> {
        let body = json!({ "id": id });
        self.request(reqwest::Method::POST, &["preauthkey", "expire"], Some(&body)).await.map(|_| ())
    }

    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base.clone();
        {
            let mut path = url.path_segments_mut().expect("Headscale URL is a base URL");
            path.pop_if_empty().extend(["api", "v1"]).extend(segments);
        }
        url
    }

    async fn request(
        &self,
        method: reqwest::Method,
        segments: &[&str],
        body: Option<&Value>,
    ) -> Result<reqwest::Response, Error> {
        let mut request = self.http.request(method, self.url(segments)).bearer_auth(&*self.api_key);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(Error::Transport)?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let body = response.text().await.unwrap_or_default();
        Err(Error::Status { status: status.as_u16(), body: body.chars().take(300).collect() })
    }

    async fn json<T: serde::de::DeserializeOwned>(
        &self,
        method: reqwest::Method,
        segments: &[&str],
    ) -> Result<T, Error> {
        self.json_with(method, segments, None).await
    }

    async fn json_with<T: serde::de::DeserializeOwned>(
        &self,
        method: reqwest::Method,
        segments: &[&str],
        body: Option<&Value>,
    ) -> Result<T, Error> {
        let response = self.request(method, segments, body).await?;
        let bytes = response.bytes().await.map_err(Error::Transport)?;
        serde_json::from_slice(&bytes).map_err(|error| Error::Decode(error.to_string()))
    }

    async fn send(&self, method: reqwest::Method, segments: &[&str]) -> Result<(), Error> {
        self.request(method, segments, None).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segments_are_encoded() {
        let client = Client::new(Url::parse("http://127.0.0.1:8080").unwrap(), "key").unwrap();
        assert_eq!(
            client.url(&["node", "7", "rename", "a b/c"]).as_str(),
            "http://127.0.0.1:8080/api/v1/node/7/rename/a%20b%2Fc"
        );
    }

    #[test]
    fn decodes_the_gateway_shape() {
        let json = r#"{"node":{"id":"7","name":"laptop","givenName":"alice-laptop",
            "user":{"id":"3","name":"alice","providerId":"https://idp/x","provider":"oidc"},
            "ipAddresses":["100.64.0.7"],"online":true,"lastSeen":null,"expiry":null,"tags":[]}}"#;
        let node = serde_json::from_str::<NodeResponse>(json).unwrap().node.unwrap();
        assert_eq!(node.given_name, "alice-laptop");
        assert_eq!(node.user.unwrap().provider_id, "https://idp/x");
        assert!(node.tags.is_empty());
    }

    #[test]
    fn listed_keys_drop_the_key_value() {
        let json = r#"{"preAuthKeys":[{"id":"4","key":"plain-legacy-value","user":{"id":"3"},
            "reusable":false,"ephemeral":true,"used":false,"expiration":"2026-12-24T10:00:00Z",
            "createdAt":"2026-12-24T09:00:00Z","aclTags":[]}]}"#;
        let keys = serde_json::from_str::<PreAuthKeysResponse>(json).unwrap().pre_auth_keys;
        assert_eq!(keys[0].id, "4");
        assert!(keys[0].ephemeral);
        assert!(!format!("{keys:?}").contains("plain-legacy-value"));
    }

    #[test]
    fn a_secret_never_prints() {
        let secret = KeySecret("hskey-auth-abc-very-secret".into());
        assert_eq!(format!("{secret:?}"), "KeySecret(<redacted>)");
        assert_eq!(secret.expose(), "hskey-auth-abc-very-secret");
    }
}
