//! Routes, sessions and the ownership rule.
//!
//! The rule: a signed-in person may act on a node only when its Headscale
//! user has `provider == "oidc"` and a `providerId` equal to the person's own
//! provider identifier, and the node carries no tags. Everything else answers
//! 404, so the panel never confirms that someone else's node exists.
//!
//! Enrollment keys follow the same rule: a person creates single-use,
//! untagged keys for their own Headscale user only, and revokes only those.
//! Creating one needs a recent sign-in, because a key carries its owner's
//! network access to whoever holds it.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::anyhow;
use askama::Template;
use axum::{
    Form, Router,
    extract::{FromRef, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_extra::extract::cookie::{Cookie, Key, PrivateCookieJar, SameSite};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::{
    config::Config,
    headscale::{self, Node, PreAuthKey, User},
    identity::{acceptable_subject, provider_identifier},
    oidc::{LoginError, Oidc, PendingLogin, constant_time_eq, random_token},
};

const SESSION_COOKIE: &str = "hss_session";
const LOGIN_COOKIE: &str = "hss_login";
const LOGIN_TTL: Duration = Duration::from_secs(600);
/// `/readyz` is public, so it asks Headscale at most this often.
const READINESS_CACHE: Duration = Duration::from_secs(10);
const STYLESHEET: &str = include_str!("../assets/style.css");
/// Unused keys a person may hold at once.
const MAX_OPEN_KEYS: usize = 5;

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

struct Inner {
    config: Config,
    oidc: Oidc,
    headscale: headscale::Client,
    key: Key,
    readiness: Mutex<Option<(Instant, bool)>>,
}

impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Key {
        state.0.key.clone()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Session {
    /// Headscale provider identifier of the signed-in person.
    identifier: String,
    display: String,
    csrf: String,
    expires: u64,
    /// When the identity provider signed the person in. Sessions from before
    /// this field existed read as 0, which is never recent.
    #[serde(default)]
    signed_in: u64,
}

impl Session {
    fn recent(&self, max_age: Duration) -> bool {
        now().saturating_sub(self.signed_in) <= max_age.as_secs()
    }
}

#[derive(Serialize, Deserialize)]
struct LoginCookie {
    pending: PendingLogin,
    expires: u64,
}

impl AppState {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let key = Key::try_from(config.session_key.as_slice())
            .map_err(|_| anyhow!("the session key must hold at least 64 bytes"))?;
        let oidc = Oidc::new(config.oidc.clone())?;
        let headscale = headscale::Client::new(config.headscale_url.clone(), &config.headscale_api_key)?;
        Ok(Self(Arc::new(Inner { config, oidc, headscale, key, readiness: Mutex::new(None) })))
    }

    fn config(&self) -> &Config {
        &self.0.config
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.config().prefix(), path)
    }

    fn cookie(&self, name: &'static str, value: String, max_age: Duration) -> Cookie<'static> {
        Cookie::build((name, value))
            .path(self.config().home())
            .http_only(true)
            .secure(self.config().secure_cookies())
            .same_site(SameSite::Lax)
            .max_age(time::Duration::try_from(max_age).unwrap_or(time::Duration::ZERO))
            .build()
    }

    fn removal(&self, name: &'static str) -> Cookie<'static> {
        Cookie::build(name).path(self.config().home()).build()
    }

    /// The Headscale user behind a session, or `None` before their first device.
    async fn owner(&self, session: &Session) -> Result<Option<User>, AppError> {
        let mut matches = self
            .0
            .headscale
            .users()
            .await?
            .into_iter()
            .filter(|user| user.provider == "oidc" && user.provider_id == session.identifier);
        let owner = matches.next();
        if matches.next().is_some() {
            return Err(AppError::Internal("several Headscale users share one provider identifier".into()));
        }
        Ok(owner)
    }

    async fn owned_node(&self, session: &Session, id: u64) -> Result<Node, AppError> {
        let owner = self.owner(session).await?.ok_or(AppError::NotFound)?;
        let node = self.0.headscale.node(id).await?.ok_or(AppError::NotFound)?;
        if owns(&owner, &node) {
            Ok(node)
        } else {
            warn!(target: "audit", identity = %session.identifier, node = id, "refused: not the caller's untagged node");
            Err(AppError::NotFound)
        }
    }

    /// Session, same-origin request and the session's CSRF token, or refuse.
    fn authorize_post(
        &self,
        jar: &PrivateCookieJar,
        headers: &HeaderMap,
        csrf: &str,
    ) -> Result<Session, AppError> {
        let session = read_session(jar).ok_or(AppError::SignIn)?;
        if !self.same_origin(headers) || !constant_time_eq(csrf, &session.csrf) {
            warn!(target: "audit", identity = %session.identifier, "refused: cross-site or tokenless form post");
            return Err(AppError::Forbidden(
                "This request did not come from this page. Reload it and try again.",
            ));
        }
        Ok(session)
    }

    /// The person's unused, unexpired, untagged keys, oldest first.
    async fn open_keys(&self, owner: &User) -> Result<Vec<PreAuthKey>, AppError> {
        let now = time::OffsetDateTime::now_utc();
        let mut keys: Vec<PreAuthKey> = self
            .0
            .headscale
            .pre_auth_keys()
            .await?
            .into_iter()
            .filter(|key| key_owned_by(owner, key) && !key.used && !expired(key, now))
            .collect();
        keys.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(keys)
    }

    fn same_origin(&self, headers: &HeaderMap) -> bool {
        let origin = self.config().origin();
        let header_text = |name| headers.get(name).and_then(|value: &HeaderValue| value.to_str().ok());
        match header_text(header::ORIGIN) {
            Some(value) => value == origin,
            None => header_text(header::REFERER)
                .is_some_and(|referer| referer == origin || referer.starts_with(&format!("{origin}/"))),
        }
    }
}

fn owns(owner: &User, node: &Node) -> bool {
    node.tags.is_empty() && node.user.as_ref().is_some_and(|user| user.id == owner.id)
}

fn key_owned_by(owner: &User, key: &PreAuthKey) -> bool {
    key.acl_tags.is_empty() && key.user.as_ref().is_some_and(|user| user.id == owner.id)
}

/// A key without a readable expiration counts as expired, so it is neither
/// listed nor counted against the limit.
fn expired(key: &PreAuthKey, now: time::OffsetDateTime) -> bool {
    key.expiration
        .as_deref()
        .and_then(|text| {
            time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok()
        })
        .is_none_or(|expiration| expiration <= now)
}

/// Lifetimes a person may choose for a new key.
fn key_lifetime(choice: &str) -> Option<Duration> {
    match choice {
        "1h" => Some(Duration::from_secs(3600)),
        "24h" => Some(Duration::from_secs(86400)),
        _ => None,
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}

fn read_session(jar: &PrivateCookieJar) -> Option<Session> {
    let session: Session = serde_json::from_str(jar.get(SESSION_COOKIE)?.value()).ok()?;
    (session.expires > now()).then_some(session)
}

/// A MagicDNS label: 1 to 63 lowercase letters, digits and inner hyphens.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

pub fn router(state: AppState) -> Router {
    let prefix = state.config().prefix().to_owned();
    let routes = Router::new()
        .route("/", get(index))
        .route("/login", get(login))
        .route("/callback", get(callback))
        .route("/logout", post(logout))
        .route("/nodes/{id}/rename", post(rename))
        .route("/nodes/{id}/expire", post(expire))
        .route("/nodes/{id}/delete", get(confirm_delete).post(delete))
        .route("/keys", post(create_key))
        .route("/keys/{id}/expire", post(expire_key))
        .route("/reauth", post(reauth))
        .route("/style.css", get(stylesheet))
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readiness));
    let app = if prefix.is_empty() {
        routes
    } else {
        let home = prefix.clone();
        Router::new()
            .nest(&prefix, routes)
            .route(&format!("{prefix}/"), get(move || async move { Redirect::permanent(&home) }))
    };
    app.layer(middleware::from_fn_with_state(state.clone(), render_errors))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

#[derive(Deserialize)]
struct IndexQuery {
    done: Option<String>,
}

async fn index(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    Query(query): Query<IndexQuery>,
) -> Result<Response, AppError> {
    let Some(session) = read_session(&jar) else {
        return Ok(Redirect::to(&state.url("/login")).into_response());
    };
    let owner = state.owner(&session).await?;
    let (devices, keys) = match &owner {
        Some(owner) => (
            state
                .0
                .headscale
                .nodes()
                .await?
                .into_iter()
                .filter(|node| owns(owner, node))
                .map(DeviceView::from)
                .collect(),
            state.open_keys(owner).await?.into_iter().map(KeyView::from).collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    let home = state.config().home();
    let max_age = state.config().key_sign_in_max_age;
    render(&DevicesPage {
        prefix: state.config().prefix(),
        home: &home,
        display: &session.display,
        csrf: &session.csrf,
        notice: query.done.as_deref().and_then(notice),
        devices,
        login_server: &state.config().login_server,
        has_account: owner.is_some(),
        key_limit_reached: keys.len() >= MAX_OPEN_KEYS,
        keys,
        recent_sign_in: session.recent(max_age),
        sign_in_minutes: max_age.as_secs() / 60,
    })
}

async fn login(State(state): State<AppState>, jar: PrivateCookieJar) -> Result<Response, AppError> {
    if read_session(&jar).is_some() {
        return Ok(Redirect::to(&state.config().home()).into_response());
    }
    let (url, pending) = state.0.oidc.begin(&state.config().redirect_uri()).await.map_err(AppError::Login)?;
    let value = serde_json::to_string(&LoginCookie { pending, expires: now() + LOGIN_TTL.as_secs() })
        .map_err(|error| AppError::Internal(error.to_string()))?;
    let jar = jar.add(state.cookie(LOGIN_COOKIE, value, LOGIN_TTL));
    Ok((jar, Redirect::to(url.as_str())).into_response())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let login: Option<LoginCookie> =
        jar.get(LOGIN_COOKIE).and_then(|cookie| serde_json::from_str(cookie.value()).ok());
    // The login cookie is single-use whatever happens next.
    let jar = jar.remove(state.removal(LOGIN_COOKIE));
    match finish_login(&state, login, query).await {
        Ok(session) => {
            info!(target: "audit", identity = %session.identifier, "signed in");
            let value = match serde_json::to_string(&session) {
                Ok(value) => value,
                Err(error) => return (jar, AppError::Internal(error.to_string())).into_response(),
            };
            let jar = jar.add(state.cookie(SESSION_COOKIE, value, state.config().session_ttl));
            (jar, Redirect::to(&state.config().home())).into_response()
        }
        Err(error) => (jar, error).into_response(),
    }
}

async fn finish_login(
    state: &AppState,
    login: Option<LoginCookie>,
    query: CallbackQuery,
) -> Result<Session, AppError> {
    const RESTART: &str = "This sign-in expired or started in another window. Start again.";
    if let Some(error) = query.error {
        warn!(?error, "identity provider returned an error");
        return Err(AppError::Forbidden("The identity provider did not sign you in."));
    }
    let login = login.filter(|login| login.expires > now()).ok_or(AppError::BadRequest(RESTART))?;
    let (Some(code), Some(returned_state)) = (query.code, query.state) else {
        return Err(AppError::BadRequest(RESTART));
    };
    if !constant_time_eq(&returned_state, &login.pending.state) {
        return Err(AppError::BadRequest(RESTART));
    }
    let identity = state
        .0
        .oidc
        .complete(&code, &login.pending, &state.config().redirect_uri())
        .await
        .map_err(AppError::Login)?;
    if !acceptable_subject(&identity.subject) {
        return Err(AppError::Forbidden("Your account's identifier is not supported by this panel."));
    }
    Ok(Session {
        identifier: provider_identifier(&identity.issuer, &identity.subject),
        display: identity.display,
        csrf: random_token(),
        expires: now() + state.config().session_ttl.as_secs(),
        signed_in: now(),
    })
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(default)]
    csrf: String,
}

#[derive(Deserialize)]
struct KeyForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    lifetime: String,
    /// A checkbox: present only when ticked.
    ephemeral: Option<String>,
}

#[derive(Deserialize)]
struct RenameForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    name: String,
}

async fn logout(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    let session = state.authorize_post(&jar, &headers, &form.csrf)?;
    info!(target: "audit", identity = %session.identifier, "signed out");
    let jar = jar.remove(state.removal(SESSION_COOKIE));
    let home = state.config().home();
    let login_url = state.url("/login");
    let page = render(&MessagePage {
        prefix: state.config().prefix(),
        home: &home,
        title: "Signed out",
        message: "You are signed out of this panel. Your devices stay connected.",
        link_href: &login_url,
        link_label: "Sign in again",
    })?;
    Ok((jar, page).into_response())
}

async fn rename(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Form(form): Form<RenameForm>,
) -> Result<Response, AppError> {
    let session = state.authorize_post(&jar, &headers, &form.csrf)?;
    let name = form.name.trim().to_ascii_lowercase();
    if !valid_name(&name) {
        return Err(AppError::BadRequest(
            "Use 1 to 63 lowercase letters, digits and hyphens, not starting or ending with a hyphen.",
        ));
    }
    state.owned_node(&session, id).await?;
    match state.0.headscale.rename(id, &name).await {
        Ok(()) => {}
        // Headscale 0.29 reports these as plain errors, so the gateway answers 500.
        Err(headscale::Error::Status { body, .. }) if body.contains("not unique") => {
            return Err(AppError::BadRequest(
                "Another device already has that name. Choose a different one.",
            ));
        }
        Err(headscale::Error::Status { body, .. }) if body.contains("renaming node") => {
            return Err(AppError::BadRequest(
                "Headscale refused that name. Choose a shorter or simpler one.",
            ));
        }
        Err(error) => return Err(error.into()),
    }
    info!(target: "audit", identity = %session.identifier, node = id, new_name = %name, "renamed node");
    Ok(Redirect::to(&format!("{}?done=renamed", state.config().home())).into_response())
}

async fn expire(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    let session = state.authorize_post(&jar, &headers, &form.csrf)?;
    state.owned_node(&session, id).await?;
    state.0.headscale.expire(id).await?;
    info!(target: "audit", identity = %session.identifier, node = id, "expired node");
    Ok(Redirect::to(&format!("{}?done=expired", state.config().home())).into_response())
}

async fn confirm_delete(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    Path(id): Path<u64>,
) -> Result<Response, AppError> {
    let session = read_session(&jar).ok_or(AppError::SignIn)?;
    let node = state.owned_node(&session, id).await?;
    let home = state.config().home();
    render(&ConfirmDelete {
        prefix: state.config().prefix(),
        home: &home,
        csrf: &session.csrf,
        device: DeviceView::from(node),
    })
}

async fn delete(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    let session = state.authorize_post(&jar, &headers, &form.csrf)?;
    state.owned_node(&session, id).await?;
    state.0.headscale.delete(id).await?;
    info!(target: "audit", identity = %session.identifier, node = id, "deleted node");
    Ok(Redirect::to(&format!("{}?done=deleted", state.config().home())).into_response())
}

/// End the session and start a fresh sign-in, for actions that need one.
async fn reauth(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    let session = state.authorize_post(&jar, &headers, &form.csrf)?;
    info!(target: "audit", identity = %session.identifier, "signing in again");
    let jar = jar.remove(state.removal(SESSION_COOKIE));
    Ok((jar, Redirect::to(&state.url("/login"))).into_response())
}

async fn create_key(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Form(form): Form<KeyForm>,
) -> Result<Response, AppError> {
    let session = state.authorize_post(&jar, &headers, &form.csrf)?;
    if !session.recent(state.config().key_sign_in_max_age) {
        warn!(target: "audit", identity = %session.identifier, "refused key: sign-in not recent");
        return Err(AppError::Forbidden(
            "Creating a key needs a recent sign-in. Go back, choose Sign in again, then create the key.",
        ));
    }
    let lifetime = key_lifetime(&form.lifetime).ok_or(AppError::BadRequest("Choose 1 hour or 1 day."))?;
    let ephemeral = form.ephemeral.is_some();
    let owner = state.owner(&session).await?.ok_or(AppError::BadRequest(
        "Your tailnet account is created when you first sign in on a device with tailscale up. \
         Enroll one device that way, then create keys here.",
    ))?;
    if state.open_keys(&owner).await?.len() >= MAX_OPEN_KEYS {
        return Err(AppError::BadRequest(
            "You already have 5 unused keys. Revoke one before creating another.",
        ));
    }
    let expiration = (time::OffsetDateTime::now_utc() + lifetime)
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|error| AppError::Internal(error.to_string()))?;
    let created = state.0.headscale.create_pre_auth_key(&owner.id, ephemeral, &expiration).await?;
    let details = &created.details;
    // Trust nothing: a key that is not exactly what was asked for is expired at once.
    if !key_owned_by(&owner, details) || details.reusable || details.ephemeral != ephemeral {
        let _ = state.0.headscale.expire_pre_auth_key(&details.id).await;
        return Err(AppError::Internal(format!(
            "Headscale returned key {} with unexpected settings",
            details.id
        )));
    }
    info!(target: "audit", identity = %session.identifier, key = %details.id, ephemeral, expires = %expiration, "created key");
    let home = state.config().home();
    render(&KeyCreatedPage {
        prefix: state.config().prefix(),
        home: &home,
        key: created.secret.expose(),
        expires: &short_time(details.expiration.as_deref().unwrap_or(&expiration)),
        ephemeral,
        login_server: &state.config().login_server,
    })
}

async fn expire_key(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    let session = state.authorize_post(&jar, &headers, &form.csrf)?;
    let owner = state.owner(&session).await?.ok_or(AppError::NotFound)?;
    let id = id.to_string();
    if !state.open_keys(&owner).await?.iter().any(|key| key.id == id) {
        warn!(target: "audit", identity = %session.identifier, key = %id, "refused: not the caller's open key");
        return Err(AppError::NotFound);
    }
    state.0.headscale.expire_pre_auth_key(&id).await?;
    info!(target: "audit", identity = %session.identifier, key = %id, "revoked key");
    Ok(Redirect::to(&format!("{}?done=key-revoked", state.config().home())).into_response())
}

/// Ready when Headscale answers an authenticated request with the panel's API
/// key, which is the path every page takes. The body stays generic because the
/// route is public; the log carries the reason.
async fn readiness(State(state): State<AppState>) -> Response {
    let cached = *state.0.readiness.lock().expect("readiness lock");
    let ready = match cached {
        Some((checked, ready)) if checked.elapsed() < READINESS_CACHE => ready,
        _ => {
            let ready = match state.0.headscale.users().await {
                Ok(_) => true,
                Err(error) => {
                    warn!(%error, "not ready");
                    false
                }
            };
            *state.0.readiness.lock().expect("readiness lock") = Some((Instant::now(), ready));
            ready
        }
    };
    if ready {
        "ready".into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response()
    }
}

async fn stylesheet() -> Response {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8"), (header::CACHE_CONTROL, "max-age=3600")], STYLESHEET)
        .into_response()
}

fn notice(code: &str) -> Option<&'static str> {
    match code {
        "renamed" => Some("Device renamed."),
        "expired" => Some("Device logged out. It has to sign in again before it reconnects."),
        "deleted" => Some("Device deleted."),
        "key-revoked" => Some("Key revoked. It can no longer add a device."),
        _ => None,
    }
}

// ---------------------------------------------------------------- templates

struct DeviceView {
    id: String,
    name: String,
    hostname: String,
    addresses: String,
    online: bool,
    last_seen: String,
    expiry: String,
}

impl From<Node> for DeviceView {
    fn from(node: Node) -> Self {
        Self {
            name: if node.given_name.is_empty() { node.name.clone() } else { node.given_name },
            hostname: node.name,
            addresses: node.ip_addresses.join(", "),
            online: node.online,
            last_seen: node.last_seen.as_deref().map_or_else(|| "never".to_owned(), short_time),
            expiry: match node.expiry.as_deref() {
                None => "never".to_owned(),
                Some(text) if text.starts_with("0001-01-01") => "never".to_owned(),
                Some(text) => short_time(text),
            },
            id: node.id,
        }
    }
}

struct KeyView {
    id: String,
    created: String,
    expires: String,
    ephemeral: bool,
}

impl From<PreAuthKey> for KeyView {
    fn from(key: PreAuthKey) -> Self {
        Self {
            created: key.created_at.as_deref().map_or_else(|| "unknown".to_owned(), short_time),
            expires: key.expiration.as_deref().map_or_else(|| "unknown".to_owned(), short_time),
            ephemeral: key.ephemeral,
            id: key.id,
        }
    }
}

/// `2026-12-23T10:15:30.123Z` becomes `2026-12-23 10:15 UTC`.
fn short_time(text: &str) -> String {
    if text.len() >= 16 && text.as_bytes()[10] == b'T' {
        format!("{} {} UTC", &text[..10], &text[11..16])
    } else {
        text.to_owned()
    }
}

#[derive(Template)]
#[template(path = "devices.html")]
struct DevicesPage<'a> {
    prefix: &'a str,
    home: &'a str,
    display: &'a str,
    csrf: &'a str,
    notice: Option<&'static str>,
    devices: Vec<DeviceView>,
    login_server: &'a str,
    has_account: bool,
    keys: Vec<KeyView>,
    key_limit_reached: bool,
    recent_sign_in: bool,
    sign_in_minutes: u64,
}

#[derive(Template)]
#[template(path = "key_created.html")]
struct KeyCreatedPage<'a> {
    prefix: &'a str,
    home: &'a str,
    key: &'a str,
    expires: &'a str,
    ephemeral: bool,
    login_server: &'a str,
}

#[derive(Template)]
#[template(path = "confirm_delete.html")]
struct ConfirmDelete<'a> {
    prefix: &'a str,
    home: &'a str,
    csrf: &'a str,
    device: DeviceView,
}

#[derive(Template)]
#[template(path = "message.html")]
struct MessagePage<'a> {
    prefix: &'a str,
    home: &'a str,
    title: &'a str,
    message: &'a str,
    link_href: &'a str,
    link_label: &'a str,
}

fn render(template: &impl Template) -> Result<Response, AppError> {
    template
        .render()
        .map(|html| Html(html).into_response())
        .map_err(|error| AppError::Internal(format!("template: {error}")))
}

// ------------------------------------------------------------------- errors

#[derive(Debug)]
enum AppError {
    SignIn,
    NotFound,
    BadRequest(&'static str),
    Forbidden(&'static str),
    Login(LoginError),
    Headscale(headscale::Error),
    Internal(String),
}

impl From<headscale::Error> for AppError {
    fn from(error: headscale::Error) -> Self {
        Self::Headscale(error)
    }
}

/// Carried in response extensions so that `render_errors`, which knows the
/// path prefix, can draw the page.
#[derive(Clone)]
struct ErrorPage {
    status: StatusCode,
    title: &'static str,
    message: &'static str,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let page = match self {
            Self::SignIn => ErrorPage { status: StatusCode::SEE_OTHER, title: "", message: "" },
            Self::NotFound => ErrorPage {
                status: StatusCode::NOT_FOUND,
                title: "Not found",
                message: "There is no such device among yours.",
            },
            Self::BadRequest(message) => {
                ErrorPage { status: StatusCode::BAD_REQUEST, title: "Cannot do that", message }
            }
            Self::Forbidden(message) => {
                ErrorPage { status: StatusCode::FORBIDDEN, title: "Not allowed", message }
            }
            Self::Login(LoginError::NotAllowed) => {
                warn!(target: "audit", "refused sign-in: not in an allowed group");
                ErrorPage {
                    status: StatusCode::FORBIDDEN,
                    title: "Not allowed",
                    message: "Your account is not allowed to manage tailnet devices. Ask an administrator.",
                }
            }
            Self::Login(error @ LoginError::WeakAuthentication(_)) => {
                warn!(target: "audit", %error, "refused sign-in: no required authentication method");
                ErrorPage {
                    status: StatusCode::FORBIDDEN,
                    title: "Second factor required",
                    message: "Managing tailnet devices needs a sign-in with a second factor. Add a passkey or \
                              an authenticator app to your account, then sign in again.",
                }
            }
            Self::Login(error @ LoginError::Token(_)) => {
                warn!(target: "audit", %error, "refused sign-in");
                ErrorPage {
                    status: StatusCode::FORBIDDEN,
                    title: "Sign-in failed",
                    message: "The sign-in could not be verified. Start again.",
                }
            }
            Self::Login(error) => {
                warn!(%error, "sign-in failed");
                ErrorPage {
                    status: StatusCode::BAD_GATEWAY,
                    title: "Sign-in failed",
                    message: "Signing in did not work. Try again later.",
                }
            }
            Self::Headscale(error) => {
                warn!(%error, "Headscale request failed");
                ErrorPage {
                    status: StatusCode::BAD_GATEWAY,
                    title: "Headscale is unavailable",
                    message: "The coordination server did not answer as expected. Try again later.",
                }
            }
            Self::Internal(error) => {
                warn!(%error, "internal error");
                ErrorPage {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    title: "Something went wrong",
                    message: "Try again later.",
                }
            }
        };
        let mut response = page.status.into_response();
        response.extensions_mut().insert(page);
        response
    }
}

async fn render_errors(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let Some(page) = response.extensions_mut().remove::<ErrorPage>() else {
        return response;
    };
    if page.status == StatusCode::SEE_OTHER {
        return Redirect::to(&state.url("/login")).into_response();
    }
    let home = state.config().home();
    let body = MessagePage {
        prefix: state.config().prefix(),
        home: &home,
        title: page.title,
        message: page.message,
        link_href: &home,
        link_label: "Back to my devices",
    }
    .render()
    .unwrap_or_else(|_| page.message.to_owned());
    let mut rendered = (page.status, Html(body)).into_response();
    // Keep cookie changes made by the handler, such as the cleared login cookie.
    for value in response.headers().get_all(header::SET_COOKIE) {
        rendered.headers_mut().append(header::SET_COOKIE, value.clone());
    }
    rendered
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_dns_label_rules() {
        for good in ["a", "laptop", "alice-laptop-2", &"a".repeat(63)] {
            assert!(valid_name(good), "{good}");
        }
        for bad in ["", "-a", "a-", "Laptop", "a_b", "a.b", "a b", &"a".repeat(64)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn only_two_key_lifetimes() {
        assert_eq!(key_lifetime("1h"), Some(Duration::from_secs(3600)));
        assert_eq!(key_lifetime("24h"), Some(Duration::from_secs(86400)));
        for bad in ["", "1", "48h", "720h", "never"] {
            assert_eq!(key_lifetime(bad), None, "{bad}");
        }
    }

    #[test]
    fn unreadable_expirations_count_as_expired() {
        let now = time::OffsetDateTime::now_utc();
        let key = |expiration: Option<&str>| PreAuthKey {
            id: "1".into(),
            user: None,
            reusable: false,
            ephemeral: false,
            used: false,
            expiration: expiration.map(str::to_owned),
            created_at: None,
            acl_tags: vec![],
        };
        assert!(expired(&key(None), now));
        assert!(expired(&key(Some("soon")), now));
        assert!(expired(&key(Some("2000-01-01T00:00:00Z")), now));
        assert!(!expired(&key(Some("2999-01-01T00:00:00.123456789Z")), now));
    }

    #[test]
    fn times_are_shortened() {
        assert_eq!(short_time("2026-12-23T10:15:30.123Z"), "2026-12-23 10:15 UTC");
        assert_eq!(short_time("soon"), "soon");
    }
}
