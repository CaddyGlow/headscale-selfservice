//! A narrow client for the Headscale REST API (v1, Headscale 0.29).
//!
//! The API key is full-admin: Headscale has no per-user scopes. Every
//! ownership decision therefore happens in this panel, in `web.rs`, and this
//! module exposes only the six calls the panel needs.

use std::{fmt, sync::Arc, time::Duration};

use serde::Deserialize;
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

    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base.clone();
        {
            let mut path = url.path_segments_mut().expect("Headscale URL is a base URL");
            path.pop_if_empty().extend(["api", "v1"]).extend(segments);
        }
        url
    }

    async fn request(&self, method: reqwest::Method, segments: &[&str]) -> Result<reqwest::Response, Error> {
        let response = self
            .http
            .request(method, self.url(segments))
            .bearer_auth(&*self.api_key)
            .send()
            .await
            .map_err(Error::Transport)?;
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
        let response = self.request(method, segments).await?;
        let bytes = response.bytes().await.map_err(Error::Transport)?;
        serde_json::from_slice(&bytes).map_err(|error| Error::Decode(error.to_string()))
    }

    async fn send(&self, method: reqwest::Method, segments: &[&str]) -> Result<(), Error> {
        self.request(method, segments).await.map(|_| ())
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
}
