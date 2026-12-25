//! End-to-end tests: the real router against a fake OpenID provider (real RSA
//! signatures, PKCE and nonce checks) and a fake Headscale REST API.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Form, Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use headscale_selfservice::{AppState, Config, config::OidcConfig, router};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::{PrivateKey, pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;

const CLIENT_ID: &str = "headscale";
const CLIENT_SECRET: &str = "client-secret";
const API_KEY: &str = "test-api-key";
const PUBLIC: &str = "https://hs.example.test/devices";
const ORIGIN: &str = "https://hs.example.test";

// ------------------------------------------------------------ fake provider

struct Signer {
    encoding: EncodingKey,
    jwk: Value,
}

/// One 2048-bit key for the whole test binary: generation is slow in debug.
fn signer() -> &'static Signer {
    static SIGNER: OnceLock<Signer> = OnceLock::new();
    SIGNER.get_or_init(|| {
        let key = PrivateKey::new(&mut getrandom::SysRng, 2048).expect("generate RSA key");
        let der = key.to_pkcs1_der().expect("encode RSA key");
        Signer {
            encoding: EncodingKey::from_rsa_der(der.as_bytes()),
            jwk: json!({
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": "test-key",
                "n": URL_SAFE_NO_PAD.encode(key.n_bytes()),
                "e": URL_SAFE_NO_PAD.encode(key.e_bytes()),
            }),
        }
    })
}

struct Grant {
    nonce: String,
    challenge: String,
    redirect_uri: String,
    subject: String,
    groups: Vec<String>,
    /// Lets a test make the provider misbehave.
    claims_override: Value,
}

struct Idp {
    issuer: String,
    grants: Mutex<HashMap<String, Grant>>,
}

async fn discovery(State(idp): State<Arc<Idp>>) -> Json<Value> {
    Json(json!({
        "issuer": idp.issuer,
        "authorization_endpoint": format!("{}/authorize", idp.issuer),
        "token_endpoint": format!("{}/token", idp.issuer),
        "jwks_uri": format!("{}/jwks", idp.issuer),
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

async fn jwks() -> Json<Value> {
    Json(json!({ "keys": [signer().jwk.clone()] }))
}

async fn token(
    State(idp): State<Arc<Idp>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let expected = format!("Basic {}", STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}")));
    if headers.get(header::AUTHORIZATION).and_then(|value| value.to_str().ok()) != Some(expected.as_str()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response();
    }
    let Some(grant) = form.get("code").and_then(|code| idp.grants.lock().unwrap().remove(code)) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != grant.challenge
        || form.get("redirect_uri") != Some(&grant.redirect_uri)
        || form.get("grant_type").map(String::as_str) != Some("authorization_code")
    {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut claims = json!({
        "iss": idp.issuer,
        "sub": grant.subject,
        "aud": CLIENT_ID,
        "exp": now + 300,
        "iat": now,
        "nonce": grant.nonce,
        "preferred_username": grant.subject.trim_end_matches("-sub"),
        "groups": grant.groups,
        // What Rauthy sends after a sign-in with a passkey.
        "amr": ["mfa"],
    });
    if let Value::Object(overrides) = grant.claims_override {
        for (key, value) in overrides {
            claims[key] = value;
        }
    }
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key".into());
    let id_token = jsonwebtoken::encode(&header, &claims, &signer().encoding).unwrap();
    Json(json!({ "access_token": "opaque", "token_type": "Bearer", "id_token": id_token })).into_response()
}

// ----------------------------------------------------------- fake Headscale

#[derive(Default)]
struct Hs {
    users: Mutex<Vec<Value>>,
    nodes: Mutex<Vec<Value>>,
    /// Pre-auth keys with their values, as Headscale stores them.
    keys: Mutex<Vec<Value>>,
    /// Every mutation Headscale received, e.g. `rename 10 work-laptop`.
    calls: Mutex<Vec<String>>,
    user_reads: AtomicUsize,
}

fn authorized(headers: &HeaderMap) -> bool {
    headers.get(header::AUTHORIZATION).and_then(|value| value.to_str().ok())
        == Some(&format!("Bearer {API_KEY}"))
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({"code": 5, "message": "node not found"}))).into_response()
}

async fn hs_users(State(hs): State<Arc<Hs>>, headers: HeaderMap) -> Response {
    hs.user_reads.fetch_add(1, Ordering::SeqCst);
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({ "users": *hs.users.lock().unwrap() })).into_response()
}

async fn hs_nodes(State(hs): State<Arc<Hs>>, headers: HeaderMap) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({ "nodes": *hs.nodes.lock().unwrap() })).into_response()
}

async fn hs_node(State(hs): State<Arc<Hs>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match hs.nodes.lock().unwrap().iter().find(|node| node["id"] == id.as_str()) {
        Some(node) => Json(json!({ "node": node })).into_response(),
        None => not_found(),
    }
}

async fn hs_delete(State(hs): State<Arc<Hs>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut nodes = hs.nodes.lock().unwrap();
    let before = nodes.len();
    nodes.retain(|node| node["id"] != id.as_str());
    if nodes.len() == before {
        return not_found();
    }
    hs.calls.lock().unwrap().push(format!("delete {id}"));
    Json(json!({})).into_response()
}

async fn hs_rename(
    State(hs): State<Arc<Hs>>,
    headers: HeaderMap,
    Path((id, name)): Path<(String, String)>,
) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut nodes = hs.nodes.lock().unwrap();
    if nodes.iter().any(|node| node["givenName"] == name.as_str() && node["id"] != id.as_str()) {
        // What Headscale 0.29 sends for a taken name: a plain error, so code 2 and HTTP 500.
        let message = format!("node name is not unique: {name}");
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"code": 2, "message": message})))
            .into_response();
    }
    let Some(node) = nodes.iter_mut().find(|node| node["id"] == id.as_str()) else {
        return not_found();
    };
    node["givenName"] = json!(name);
    hs.calls.lock().unwrap().push(format!("rename {id} {name}"));
    Json(json!({ "node": node })).into_response()
}

async fn hs_expire(State(hs): State<Arc<Hs>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !hs.nodes.lock().unwrap().iter().any(|node| node["id"] == id.as_str()) {
        return not_found();
    }
    hs.calls.lock().unwrap().push(format!("expire {id}"));
    Json(json!({})).into_response()
}

async fn hs_keys(State(hs): State<Arc<Hs>>, headers: HeaderMap) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    // Like 0.29: every user's keys. Values are listed too, as for legacy keys,
    // so the tests prove the panel never shows them.
    Json(json!({ "preAuthKeys": *hs.keys.lock().unwrap() })).into_response()
}

async fn hs_create_key(State(hs): State<Arc<Hs>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let user_id = body["user"].as_str().unwrap_or_default().to_owned();
    let Some(user) = hs.users.lock().unwrap().iter().find(|user| user["id"] == user_id.as_str()).cloned()
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"code": 2, "message": "user not found"})))
            .into_response();
    };
    let mut keys = hs.keys.lock().unwrap();
    let id = (100 + keys.len()).to_string();
    let key = json!({
        "id": id,
        "key": format!("hskey-auth-new{id}-created-secret-{id}"),
        "user": user,
        "reusable": body["reusable"],
        "ephemeral": body["ephemeral"],
        "used": false,
        "expiration": body["expiration"],
        "createdAt": "2026-12-24T09:00:00Z",
        "aclTags": body["aclTags"],
    });
    keys.push(key.clone());
    hs.calls.lock().unwrap().push(format!(
        "create-key user={user_id} reusable={} ephemeral={} tags={}",
        body["reusable"], body["ephemeral"], body["aclTags"]
    ));
    Json(json!({ "preAuthKey": key })).into_response()
}

async fn hs_expire_key(State(hs): State<Arc<Hs>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let id = body["id"].as_str().unwrap_or_default().to_owned();
    let mut keys = hs.keys.lock().unwrap();
    let Some(key) = keys.iter_mut().find(|key| key["id"] == id.as_str()) else {
        return not_found();
    };
    key["expiration"] = json!("2000-01-01T00:00:00Z");
    hs.calls.lock().unwrap().push(format!("expire-key {id}"));
    Json(json!({})).into_response()
}

fn key(id: &str, owner: &Value, value: &str) -> Value {
    json!({
        "id": id,
        "key": value,
        "user": owner,
        "reusable": false,
        "ephemeral": false,
        "used": false,
        "expiration": "2999-01-01T00:00:00Z",
        "createdAt": format!("2026-12-24T08:{id:0>2}:00Z"),
        "aclTags": [],
    })
}

// ------------------------------------------------------------------ harness

struct World {
    app: Router,
    idp: Arc<Idp>,
    hs: Arc<Hs>,
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

fn user(id: &str, name: &str, provider: &str, provider_id: &str) -> Value {
    json!({ "id": id, "name": name, "provider": provider, "providerId": provider_id, "email": "", "displayName": "" })
}

fn node(id: &str, given_name: &str, owner: &Value, tags: &[&str]) -> Value {
    json!({
        "id": id,
        "name": format!("{given_name}-host"),
        "givenName": given_name,
        "user": owner,
        "ipAddresses": [format!("100.64.0.{id}")],
        "online": true,
        "lastSeen": "2026-12-23T10:15:30.123Z",
        "expiry": "0001-01-01T00:00:00Z",
        "tags": tags,
    })
}

async fn world() -> World {
    world_configured(API_KEY, Duration::from_secs(900)).await
}

/// The panel configured with `api_key`, which the fake Headscale may reject.
async fn world_with_key(api_key: &str) -> World {
    world_configured(api_key, Duration::from_secs(900)).await
}

async fn world_configured(api_key: &str, recent_sign_in: Duration) -> World {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let idp = Arc::new(Idp { issuer: issuer.clone(), grants: Mutex::new(HashMap::new()) });
    let idp_app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, idp_app).await.unwrap() });

    let alice = user("1", "alice", "oidc", &format!("{issuer}/alice-sub"));
    let bob = user("2", "bob", "oidc", &format!("{issuer}/bob-sub"));
    // A pre-OIDC CLI user with the same name: must never be matched by name.
    let legacy = user("3", "alice", "", "");
    let hs = Arc::new(Hs::default());
    *hs.nodes.lock().unwrap() = vec![
        node("10", "alice-laptop", &alice, &[]),
        // Headscale's get-node shows a tagged node's creator as its user.
        node("11", "build-server", &alice, &["tag:server"]),
        node("12", "bob-phone", &bob, &[]),
        node("13", "old-desktop", &legacy, &[]),
    ];
    *hs.keys.lock().unwrap() = vec![
        key("1", &alice, "hskey-auth-alice1-listed-secret"),
        key("2", &bob, "bobs-plain-legacy-secret"),
        key("3", &legacy, "legacy-users-secret"),
        // Used and expired keys are not offered for revocation.
        json!({"id": "4", "key": "used-secret", "user": alice, "used": true, "expiration": "2999-01-01T00:00:00Z", "aclTags": []}),
        json!({"id": "5", "key": "expired-secret", "user": alice, "used": false, "expiration": "2001-01-01T00:00:00Z", "aclTags": []}),
        // A tagged key made by an administrator for this user.
        json!({"id": "6", "key": "tagged-secret", "user": alice, "used": false, "expiration": "2999-01-01T00:00:00Z", "aclTags": ["tag:server"]}),
    ];
    *hs.users.lock().unwrap() = vec![alice, bob, legacy];
    let hs_app = Router::new()
        .route("/api/v1/user", get(hs_users))
        .route("/api/v1/node", get(hs_nodes))
        .route("/api/v1/node/{id}", get(hs_node).delete(hs_delete))
        .route("/api/v1/node/{id}/rename/{name}", post(hs_rename))
        .route("/api/v1/node/{id}/expire", post(hs_expire))
        .route("/api/v1/preauthkey", get(hs_keys).post(hs_create_key))
        .route("/api/v1/preauthkey/expire", post(hs_expire_key))
        .with_state(hs.clone());
    let hs_url = serve(hs_app).await;

    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: Url::parse(PUBLIC).unwrap(),
        oidc: OidcConfig {
            issuer,
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            allowed_groups: vec!["tailnet".into()],
            admin_groups: vec!["tailnet-admin".into()],
            required_amr: vec!["mfa".into(), "otp".into()],
            signing_algorithm: Algorithm::RS256,
        },
        headscale_url: Url::parse(&hs_url).unwrap(),
        headscale_api_key: api_key.into(),
        login_server: ORIGIN.into(),
        session_key: vec![7; 64],
        session_ttl: Duration::from_secs(3600),
        recent_sign_in,
    };
    World { app: router(AppState::new(config).unwrap()), idp, hs }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn location(&self) -> &str {
        self.headers.get(header::LOCATION).and_then(|value| value.to_str().ok()).unwrap_or("")
    }

    fn csrf(&self) -> String {
        let marker = r#"name="csrf" value=""#;
        let start = self.body.find(marker).expect("page has a CSRF field") + marker.len();
        self.body[start..].split('"').next().unwrap().to_owned()
    }
}

/// Keeps cookies between requests, like a browser would.
struct Browser {
    app: Router,
    cookies: HashMap<String, String>,
}

impl Browser {
    fn new(world: &World) -> Self {
        Self { app: world.app.clone(), cookies: HashMap::new() }
    }

    async fn send(&mut self, mut request: Request<Body>) -> Reply {
        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            request.headers_mut().insert(header::COOKIE, cookie.parse().unwrap());
        }
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        for set_cookie in headers.get_all(header::SET_COOKIE) {
            let text = set_cookie.to_str().unwrap();
            let (name, value) = text.split(';').next().unwrap().split_once('=').unwrap();
            if value.is_empty() || text.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply { status, headers, body: String::from_utf8_lossy(&body).into_owned() }
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.send(Request::get(path).body(Body::empty()).unwrap()).await
    }

    async fn post_from(&mut self, path: &str, form: &[(&str, &str)], origin: Option<&str>) -> Reply {
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
        let mut request =
            Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        self.send(request.body(Body::from(body)).unwrap()).await
    }

    async fn post(&mut self, path: &str, form: &[(&str, &str)]) -> Reply {
        self.post_from(path, form, Some(ORIGIN)).await
    }

    /// Run the sign-in flow up to the callback, with the provider issuing a
    /// token for `subject` in `groups`, plus any claim overrides.
    async fn sign_in_with(
        &mut self,
        world: &World,
        subject: &str,
        groups: &[&str],
        claims_override: Value,
    ) -> Reply {
        self.sign_in_from(world, "/devices/login", subject, groups, claims_override).await
    }

    /// The same flow, started from `login`, e.g. `/devices/login?next=admin`.
    async fn sign_in_from(
        &mut self,
        world: &World,
        login: &str,
        subject: &str,
        groups: &[&str],
        claims_override: Value,
    ) -> Reply {
        let start = self.get(login).await;
        assert_eq!(start.status, StatusCode::SEE_OTHER);
        let authorize = Url::parse(start.location()).unwrap();
        assert!(authorize.as_str().starts_with(&format!("{}/authorize?", world.idp.issuer)));
        let params: HashMap<_, _> = authorize.query_pairs().into_owned().collect();
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["client_id"], CLIENT_ID);
        assert_eq!(params["redirect_uri"], format!("{PUBLIC}/callback"));
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["scope"], "openid profile email groups");

        let code = format!("code-{subject}-{}", params["state"].len());
        world.idp.grants.lock().unwrap().insert(
            code.clone(),
            Grant {
                nonce: params["nonce"].clone(),
                challenge: params["code_challenge"].clone(),
                redirect_uri: params["redirect_uri"].clone(),
                subject: subject.into(),
                groups: groups.iter().map(|group| group.to_string()).collect(),
                claims_override,
            },
        );
        let state = url::form_urlencoded::byte_serialize(params["state"].as_bytes()).collect::<String>();
        self.get(&format!("/devices/callback?code={code}&state={state}")).await
    }

    /// Sign in as a member of the administrator group and open its page.
    async fn sign_in_admin(&mut self, world: &World, subject: &str) -> Reply {
        let reply = self.sign_in_with(world, subject, &["tailnet", "tailnet-admin"], json!({})).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.body);
        assert_eq!(reply.location(), "/devices");
        self.get("/devices/admin").await
    }

    async fn sign_in(&mut self, world: &World, subject: &str) -> Reply {
        let reply = self.sign_in_with(world, subject, &["tailnet"], json!({})).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.body);
        assert_eq!(reply.location(), "/devices");
        self.get("/devices").await
    }
}

fn mutations(world: &World) -> Vec<String> {
    world.hs.calls.lock().unwrap().clone()
}

// -------------------------------------------------------------------- tests

#[tokio::test]
async fn anonymous_visitors_are_sent_to_sign_in() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let reply = browser.get("/devices").await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(reply.location(), "/devices/login");

    let reply = browser.post("/devices/nodes/10/delete", &[("csrf", "x")]).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(reply.location(), "/devices/login");
    assert!(mutations(&world).is_empty());
}

#[tokio::test]
async fn sign_in_lists_only_own_untagged_devices() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let page = browser.sign_in(&world, "alice-sub").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("alice-laptop"));
    assert!(page.body.contains("100.64.0.10"));
    for hidden in ["build-server", "bob-phone", "old-desktop"] {
        assert!(!page.body.contains(hidden), "{hidden} must not be listed");
    }
    assert!(page.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("default-src 'none'"));
    assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
    assert!(!browser.cookies.contains_key("hss_login"), "the login cookie is single-use");
}

#[tokio::test]
async fn session_cookie_is_scoped_and_hardened() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let reply = browser.sign_in_with(&world, "alice-sub", &["tailnet"], json!({})).await;
    let session = reply
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .find(|value| value.starts_with("hss_session="))
        .expect("session cookie");
    for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/devices"] {
        assert!(session.contains(attribute), "{attribute} missing from {session}");
    }
    assert!(!session.contains("alice"), "the session cookie is encrypted");
}

#[tokio::test]
async fn person_without_devices_sees_how_to_enrol() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let page = browser.sign_in(&world, "carol-sub").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("tailscale up --login-server https://hs.example.test"));
    assert!(!page.body.contains("alice-laptop"));
}

#[tokio::test]
async fn rename_log_out_and_delete_own_device() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let page = browser.sign_in(&world, "alice-sub").await;
    let csrf = page.csrf();

    let reply = browser.post("/devices/nodes/10/rename", &[("csrf", &csrf), ("name", "Work-Laptop")]).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(reply.location(), "/devices?done=renamed");
    let page = browser.get("/devices?done=renamed").await;
    assert!(page.body.contains("Device renamed."));
    assert!(page.body.contains("work-laptop"));

    let reply = browser.post("/devices/nodes/10/expire", &[("csrf", &csrf)]).await;
    assert_eq!(reply.location(), "/devices?done=expired");

    let confirm = browser.get("/devices/nodes/10/delete").await;
    assert_eq!(confirm.status, StatusCode::OK);
    assert!(confirm.body.contains("Delete work-laptop?"));
    let reply = browser.post("/devices/nodes/10/delete", &[("csrf", &confirm.csrf())]).await;
    assert_eq!(reply.location(), "/devices?done=deleted");

    assert_eq!(mutations(&world), ["rename 10 work-laptop", "expire 10", "delete 10"]);
    assert!(!browser.get("/devices").await.body.contains("work-laptop"));
}

#[tokio::test]
async fn other_peoples_tagged_and_legacy_devices_answer_not_found() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let csrf = browser.sign_in(&world, "alice-sub").await.csrf();
    for id in ["11", "12", "13", "99"] {
        let rename =
            browser.post(&format!("/devices/nodes/{id}/rename"), &[("csrf", &csrf), ("name", "mine")]).await;
        assert_eq!(rename.status, StatusCode::NOT_FOUND, "rename {id}");
        let expire = browser.post(&format!("/devices/nodes/{id}/expire"), &[("csrf", &csrf)]).await;
        assert_eq!(expire.status, StatusCode::NOT_FOUND, "expire {id}");
        let confirm = browser.get(&format!("/devices/nodes/{id}/delete")).await;
        assert_eq!(confirm.status, StatusCode::NOT_FOUND, "confirm {id}");
        let delete = browser.post(&format!("/devices/nodes/{id}/delete"), &[("csrf", &csrf)]).await;
        assert_eq!(delete.status, StatusCode::NOT_FOUND, "delete {id}");
    }
    assert!(mutations(&world).is_empty());
}

#[tokio::test]
async fn forged_posts_are_refused() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let csrf = browser.sign_in(&world, "alice-sub").await.csrf();

    let wrong_token = browser.post("/devices/nodes/10/expire", &[("csrf", "not-the-token")]).await;
    assert_eq!(wrong_token.status, StatusCode::FORBIDDEN);
    let no_token = browser.post("/devices/nodes/10/expire", &[]).await;
    assert_eq!(no_token.status, StatusCode::FORBIDDEN);
    let other_site =
        browser.post_from("/devices/nodes/10/expire", &[("csrf", &csrf)], Some("https://evil.test")).await;
    assert_eq!(other_site.status, StatusCode::FORBIDDEN);
    let no_origin = browser.post_from("/devices/nodes/10/expire", &[("csrf", &csrf)], None).await;
    assert_eq!(no_origin.status, StatusCode::FORBIDDEN);
    assert!(mutations(&world).is_empty());

    // An older browser that sends only a same-site Referer is accepted.
    let request = Request::post("/devices/nodes/10/expire")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::REFERER, "https://hs.example.test/devices")
        .body(Body::from(format!("csrf={csrf}")))
        .unwrap();
    assert_eq!(browser.send(request).await.status, StatusCode::SEE_OTHER);
    assert_eq!(mutations(&world), ["expire 10"]);
}

#[tokio::test]
async fn invalid_and_taken_names_are_refused() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let csrf = browser.sign_in(&world, "bob-sub").await.csrf();
    for bad in ["", "-x", "x-", "a_b", "a.b", "a b", &"a".repeat(64)] {
        let reply = browser.post("/devices/nodes/12/rename", &[("csrf", &csrf), ("name", bad)]).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    let taken = browser.post("/devices/nodes/12/rename", &[("csrf", &csrf), ("name", "alice-laptop")]).await;
    assert_eq!(taken.status, StatusCode::BAD_REQUEST);
    assert!(taken.body.contains("Another device already has that name"));
    assert!(mutations(&world).is_empty());
}

#[tokio::test]
async fn sign_out_ends_the_session() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let csrf = browser.sign_in(&world, "alice-sub").await.csrf();
    let reply = browser.post("/devices/logout", &[("csrf", &csrf)]).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.contains("Signed out"));
    assert!(!browser.cookies.contains_key("hss_session"));
    assert_eq!(browser.get("/devices").await.location(), "/devices/login");
}

#[tokio::test]
async fn people_outside_the_allowed_groups_are_refused() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let reply = browser.sign_in_with(&world, "alice-sub", &["staff"], json!({})).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(reply.body.contains("not allowed"));
    assert!(!browser.cookies.contains_key("hss_session"));
}

#[tokio::test]
async fn sign_ins_without_a_second_factor_are_refused() {
    let world = world().await;
    let cases = [
        ("password only", json!({"amr": ["pwd"]})),
        ("no amr", json!({"amr": null})),
        ("empty", json!({"amr": []})),
    ];
    for (case, claims) in cases {
        let mut browser = Browser::new(&world);
        let reply = browser.sign_in_with(&world, "alice-sub", &["tailnet"], claims).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{case}: {}", reply.body);
        assert!(reply.body.contains("Second factor required"), "{case}");
        assert!(!browser.cookies.contains_key("hss_session"), "{case}");
    }
    // Rauthy names an authenticator app `otp`, and a single string is accepted.
    for claims in [json!({"amr": ["otp"]}), json!({"amr": "mfa"})] {
        let mut browser = Browser::new(&world);
        let reply = browser.sign_in_with(&world, "alice-sub", &["tailnet"], claims.clone()).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{claims}: {}", reply.body);
        assert!(browser.cookies.contains_key("hss_session"), "{claims}");
    }
}

#[tokio::test]
async fn tokens_that_fail_validation_are_refused() {
    let world = world().await;
    let cases = [
        ("nonce", json!({"nonce": "replayed"})),
        ("audience", json!({"aud": "another-client"})),
        ("issuer", json!({"iss": "https://elsewhere.test"})),
        ("expiry", json!({"exp": 1_000_000})),
        ("several audiences without azp", json!({"aud": [CLIENT_ID, "another-client"]})),
        ("unsupported subject", json!({"sub": "alice/../bob"})),
    ];
    for (case, claims) in cases {
        let mut browser = Browser::new(&world);
        let reply = browser.sign_in_with(&world, "alice-sub", &["tailnet"], claims).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{case}: {}", reply.body);
        assert!(!browser.cookies.contains_key("hss_session"), "{case}");
    }
}

#[tokio::test]
async fn callback_without_a_matching_login_is_refused() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let reply = browser.get("/devices/callback?code=x&state=y").await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    browser.get("/devices/login").await;
    let reply = browser.get("/devices/callback?code=x&state=forged").await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(!browser.cookies.contains_key("hss_login"), "a failed callback burns the login");

    let reply = browser.get("/devices/callback?error=access_denied").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_cookie_from_another_key_is_ignored() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    browser.cookies.insert("hss_session".into(), "forged-value".into());
    assert_eq!(browser.get("/devices").await.location(), "/devices/login");
}

#[tokio::test]
async fn health_and_stylesheet_need_no_session() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let health = browser.get("/devices/healthz").await;
    assert_eq!((health.status, health.body.as_str()), (StatusCode::OK, "ok"));
    let css = browser.get("/devices/style.css").await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(css.headers[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/css"));
    assert_eq!(browser.get("/devices/").await.location(), "/devices");
}

#[tokio::test]
async fn readiness_needs_headscale_to_accept_the_key() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let ready = browser.get("/devices/readyz").await;
    assert_eq!((ready.status, ready.body.as_str()), (StatusCode::OK, "ready"));
    // Public route: repeated probes within the cache window reach Headscale once.
    browser.get("/devices/readyz").await;
    browser.get("/devices/readyz").await;
    assert_eq!(world.hs.user_reads.load(Ordering::SeqCst), 1);

    let rejected = world_with_key("revoked-key").await;
    let reply = Browser::new(&rejected).get("/devices/readyz").await;
    assert_eq!((reply.status, reply.body.as_str()), (StatusCode::SERVICE_UNAVAILABLE, "not ready"));
}

// --------------------------------------------------------- enrollment keys

const SECRETS: [&str; 6] = [
    "hskey-auth-alice1-listed-secret",
    "bobs-plain-legacy-secret",
    "legacy-users-secret",
    "used-secret",
    "expired-secret",
    "tagged-secret",
];

#[tokio::test]
async fn keys_list_only_own_open_untagged_keys_without_values() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let page = browser.sign_in(&world, "alice-sub").await;
    assert!(page.body.contains("Key 1"));
    for other in ["Key 2", "Key 3", "Key 4", "Key 5", "Key 6"] {
        assert!(!page.body.contains(other), "{other} must not be listed");
    }
    for secret in SECRETS {
        assert!(!page.body.contains(secret), "a key value leaked into the page");
    }
    assert!(page.body.contains("Create key"));
}

#[tokio::test]
async fn a_new_key_is_single_use_untagged_and_shown_once() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let csrf = browser.sign_in(&world, "alice-sub").await.csrf();

    let reply = browser.post("/devices/keys", &[("csrf", &csrf), ("lifetime", "1h")]).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(mutations(&world), ["create-key user=1 reusable=false ephemeral=false tags=[]"]);
    assert!(reply.body.contains("hskey-auth-new106-created-secret-106"));
    assert!(reply.body.contains(
        "tailscale up --login-server https://hs.example.test --auth-key hskey-auth-new106-created-secret-106"
    ));
    assert!(reply.body.contains("only time the key is shown"));
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");

    // The list shows the new key by number, never its value again.
    let page = browser.get("/devices").await;
    assert!(page.body.contains("Key 106"));
    assert!(!page.body.contains("created-secret"));

    let reply =
        browser.post("/devices/keys", &[("csrf", &csrf), ("lifetime", "24h"), ("ephemeral", "on")]).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(mutations(&world)[1], "create-key user=1 reusable=false ephemeral=true tags=[]");
}

#[tokio::test]
async fn key_requests_outside_the_rules_are_refused() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let csrf = browser.sign_in(&world, "alice-sub").await.csrf();

    for lifetime in ["", "720h", "never"] {
        let reply = browser.post("/devices/keys", &[("csrf", &csrf), ("lifetime", lifetime)]).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{lifetime}");
    }
    let reply = browser.post("/devices/keys", &[("csrf", "forged"), ("lifetime", "1h")]).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    let reply = browser
        .post_from("/devices/keys", &[("csrf", &csrf), ("lifetime", "1h")], Some("https://evil.test"))
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(mutations(&world).is_empty());
}

#[tokio::test]
async fn keys_need_an_account_from_a_first_browser_sign_in() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let page = browser.sign_in(&world, "carol-sub").await;
    assert!(page.body.contains("created the first time you sign in on a device"));
    assert!(!page.body.contains("Create key"));
    let reply = browser.post("/devices/keys", &[("csrf", &page.csrf()), ("lifetime", "1h")]).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(mutations(&world).is_empty());
}

#[tokio::test]
async fn keys_need_a_recent_sign_in() {
    let world = world_configured(API_KEY, Duration::ZERO).await;
    let mut browser = Browser::new(&world);
    // A sign-in that is already older than the allowed age.
    let page = browser.sign_in(&world, "alice-sub").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let page_after = browser.get("/devices").await;
    assert!(page_after.body.contains("Sign in again"), "{}", page.body);
    assert!(!page_after.body.contains("Create key"));

    let csrf = page_after.csrf();
    let reply = browser.post("/devices/keys", &[("csrf", &csrf), ("lifetime", "1h")]).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(mutations(&world).is_empty());

    let reply = browser.post("/devices/reauth", &[("csrf", &csrf)]).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(reply.location(), "/devices/login");
    assert!(!browser.cookies.contains_key("hss_session"), "the old session ends");
}

#[tokio::test]
async fn revoking_is_limited_to_own_open_keys() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let csrf = browser.sign_in(&world, "alice-sub").await.csrf();

    for other in ["2", "3", "4", "5", "6", "999"] {
        let reply = browser.post(&format!("/devices/keys/{other}/expire"), &[("csrf", &csrf)]).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "key {other}");
    }
    assert!(mutations(&world).is_empty());

    let reply = browser.post("/devices/keys/1/expire", &[("csrf", &csrf)]).await;
    assert_eq!(reply.location(), "/devices?done=key-revoked");
    assert_eq!(mutations(&world), ["expire-key 1"]);
    let page = browser.get("/devices?done=key-revoked").await;
    assert!(page.body.contains("Key revoked."));
    assert!(!page.body.contains("Key 1<"));
}

#[tokio::test]
async fn open_keys_are_capped() {
    let world = world().await;
    let alice = world.hs.users.lock().unwrap()[0].clone();
    world.hs.keys.lock().unwrap().extend((7..11).map(|id| key(&id.to_string(), &alice, "x")));
    let mut browser = Browser::new(&world);
    let page = browser.sign_in(&world, "alice-sub").await;
    assert!(page.body.contains("most unused keys allowed"));
    let reply = browser.post("/devices/keys", &[("csrf", &page.csrf()), ("lifetime", "1h")]).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(mutations(&world).is_empty());
}

// ----------------------------------------------------------- administrators

#[tokio::test]
async fn administrators_see_every_user_device_and_open_key() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let page = browser.sign_in_admin(&world, "bob-sub").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(browser.get("/devices").await.body.contains(r#"href="/devices/admin""#));
    for shown in ["alice-laptop", "build-server", "bob-phone", "old-desktop", "tag:server", "sign-in", "CLI"]
    {
        assert!(page.body.contains(shown), "{shown} must be listed");
    }
    for open in ["1", "2", "3", "6"] {
        assert!(page.body.contains(&format!("/devices/admin/keys/{open}/expire")), "key {open}");
    }
    for closed in ["4", "5"] {
        assert!(!page.body.contains(&format!("/devices/admin/keys/{closed}/expire")), "key {closed}");
    }
    for value in ["secret", "hskey-auth"] {
        assert!(!page.body.contains(value), "key values must never be shown");
    }
    assert!(mutations(&world).is_empty());
}

#[tokio::test]
async fn administrator_pages_refuse_everyone_else() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    assert_eq!(browser.get("/devices/admin").await.location(), "/devices/login");

    let page = browser.sign_in(&world, "alice-sub").await;
    assert!(!page.body.contains("/devices/admin"));
    let csrf = page.csrf();
    for path in ["/devices/admin", "/devices/admin/nodes/12", "/devices/admin/nodes/12/delete"] {
        assert_eq!(browser.get(path).await.status, StatusCode::FORBIDDEN, "{path}");
    }
    for path in [
        "/devices/admin/nodes/12/rename",
        "/devices/admin/nodes/12/expire",
        "/devices/admin/nodes/12/delete",
        "/devices/admin/keys/2/expire",
    ] {
        let reply = browser.post(path, &[("csrf", &csrf), ("name", "taken-over")]).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
    }
    assert!(mutations(&world).is_empty());
}

#[tokio::test]
async fn administrators_change_any_device_and_revoke_any_open_key() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let csrf = browser.sign_in_admin(&world, "alice-sub").await.csrf();

    let forged = browser.post("/devices/admin/nodes/12/expire", &[("csrf", "not-the-token")]).await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    let other_site = browser
        .post_from("/devices/admin/nodes/12/expire", &[("csrf", &csrf)], Some("https://evil.test"))
        .await;
    assert_eq!(other_site.status, StatusCode::FORBIDDEN);
    assert!(mutations(&world).is_empty());

    let detail = browser.get("/devices/admin/nodes/12").await;
    assert_eq!(detail.status, StatusCode::OK);
    assert!(detail.body.contains("bob-phone") && detail.body.contains("<dd>bob</dd>"));
    let reply =
        browser.post("/devices/admin/nodes/12/rename", &[("csrf", &csrf), ("name", "Bobs-Phone")]).await;
    assert_eq!(reply.location(), "/devices/admin?done=renamed");
    assert!(browser.get("/devices/admin?done=renamed").await.body.contains("Device renamed."));

    let reply = browser.post("/devices/admin/nodes/11/expire", &[("csrf", &csrf)]).await;
    assert_eq!(reply.location(), "/devices/admin?done=expired");

    let tagged = browser.get("/devices/admin/nodes/11/delete").await;
    assert!(tagged.body.contains("tagged tag:server"));
    assert!(tagged.body.contains(r#"action="/devices/admin/nodes/11/delete""#));
    let legacy = browser.get("/devices/admin/nodes/13/delete").await;
    assert!(!legacy.body.contains("tagged"));
    let reply = browser.post("/devices/admin/nodes/13/delete", &[("csrf", &legacy.csrf())]).await;
    assert_eq!(reply.location(), "/devices/admin?done=deleted");

    assert_eq!(browser.get("/devices/admin/nodes/99").await.status, StatusCode::NOT_FOUND);
    let missing = browser.post("/devices/admin/nodes/99/expire", &[("csrf", &csrf)]).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    for closed in ["4", "5", "999"] {
        let reply = browser.post(&format!("/devices/admin/keys/{closed}/expire"), &[("csrf", &csrf)]).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "key {closed}");
    }
    let reply = browser.post("/devices/admin/keys/2/expire", &[("csrf", &csrf)]).await;
    assert_eq!(reply.location(), "/devices/admin?done=key-revoked");
    let reply = browser.post("/devices/admin/keys/6/expire", &[("csrf", &csrf)]).await;
    assert_eq!(reply.location(), "/devices/admin?done=key-revoked");

    assert_eq!(
        mutations(&world),
        ["rename 12 bobs-phone", "expire 11", "delete 13", "expire-key 2", "expire-key 6"]
    );
}

#[tokio::test]
async fn administrator_changes_need_a_recent_sign_in() {
    let world = world_configured(API_KEY, Duration::ZERO).await;
    let mut browser = Browser::new(&world);
    browser.sign_in_admin(&world, "alice-sub").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let page = browser.get("/devices/admin").await;
    assert_eq!(page.status, StatusCode::OK, "reading needs no recent sign-in");
    assert!(page.body.contains("Sign in again"));
    assert!(!page.body.contains("/devices/admin/keys/1/expire"));
    let detail = browser.get("/devices/admin/nodes/12").await;
    assert!(detail.body.contains("Sign in again"));
    assert!(!detail.body.contains("/devices/admin/nodes/12/rename"));

    let csrf = page.csrf();
    let rename = browser.post("/devices/admin/nodes/12/rename", &[("csrf", &csrf), ("name", "x")]).await;
    assert_eq!(rename.status, StatusCode::FORBIDDEN);
    let revoke = browser.post("/devices/admin/keys/2/expire", &[("csrf", &csrf)]).await;
    assert_eq!(revoke.status, StatusCode::FORBIDDEN);
    assert!(mutations(&world).is_empty());
}

#[tokio::test]
async fn the_administrator_group_alone_admits() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let reply = browser.sign_in_with(&world, "carol-sub", &["tailnet-admin"], json!({})).await;
    assert_eq!(reply.location(), "/devices", "{}", reply.body);
    assert_eq!(browser.get("/devices/admin").await.status, StatusCode::OK);
    assert_eq!(browser.get("/devices").await.status, StatusCode::OK);
}

#[tokio::test]
async fn administrators_switch_views_with_tabs() {
    let world = world().await;
    let mut browser = Browser::new(&world);
    let admin = browser.sign_in_admin(&world, "alice-sub").await;
    assert!(
        admin.body.contains(r#"href="/devices/admin" aria-current="page">Administration"#),
        "{}",
        admin.body
    );
    assert!(admin.body.contains(r#"href="/devices">My devices"#));
    let devices = browser.get("/devices").await;
    assert!(devices.body.contains(r#"href="/devices" aria-current="page">My devices"#));
    assert!(devices.body.contains(r#"href="/devices/admin">Administration"#));
    let node = browser.get("/devices/admin/nodes/12").await;
    assert!(node.body.contains(r#"aria-current="page">Administration"#));

    let mut member = Browser::new(&world);
    let page = member.sign_in(&world, "bob-sub").await;
    assert!(!page.body.contains(r#"class="tabs""#));
    assert!(!page.body.contains("Administration"));
}

#[tokio::test]
async fn signing_in_again_returns_to_the_page_it_started_from() {
    let world = world_configured(API_KEY, Duration::ZERO).await;
    let admin_groups = ["tailnet", "tailnet-admin"];
    let mut browser = Browser::new(&world);
    browser.sign_in_admin(&world, "alice-sub").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let page = browser.get("/devices/admin").await;
    assert!(page.body.contains(r#"name="next" value="admin""#));
    let reply = browser.post("/devices/reauth", &[("csrf", &page.csrf()), ("next", "admin")]).await;
    assert_eq!(reply.location(), "/devices/login?next=admin");
    let back = browser.sign_in_from(&world, reply.location(), "alice-sub", &admin_groups, json!({})).await;
    assert_eq!(back.location(), "/devices/admin");

    // The new sign-in counts as recent within its own second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let node = browser.get("/devices/admin/nodes/12").await;
    assert!(node.body.contains(r#"name="next" value="admin/nodes/12""#));
    let reply = browser.post("/devices/reauth", &[("csrf", &node.csrf()), ("next", "admin/nodes/12")]).await;
    assert_eq!(reply.location(), "/devices/login?next=admin/nodes/12");
    let back = browser.sign_in_from(&world, reply.location(), "alice-sub", &admin_groups, json!({})).await;
    assert_eq!(back.location(), "/devices/admin/nodes/12");

    // Anything else, or a target the person may not see, lands on the device list.
    let csrf = browser.get("/devices").await.csrf();
    let reply = browser.post("/devices/reauth", &[("csrf", &csrf), ("next", "https://evil.test")]).await;
    assert_eq!(reply.location(), "/devices/login");
    let mut member = Browser::new(&world);
    let landed =
        member.sign_in_from(&world, "/devices/login?next=admin", "bob-sub", &["tailnet"], json!({})).await;
    assert_eq!(landed.location(), "/devices");
}
