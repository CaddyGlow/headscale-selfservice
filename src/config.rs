//! Configuration from environment variables. Secrets are only ever read from
//! files named by `*_FILE` variables, never from the environment itself.

use std::{fs, net::SocketAddr, path::Path, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use jsonwebtoken::Algorithm;
use url::Url;

/// Everything the panel needs to run. Deliberately not `Debug`: it holds secrets.
#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// Public URL of the panel without a trailing slash, e.g.
    /// `https://headscale.example.org/devices`.
    pub public_url: Url,
    pub oidc: OidcConfig,
    pub headscale_url: Url,
    pub headscale_api_key: String,
    /// Shown in the `tailscale up --login-server` hint; defaults to the
    /// origin of the public URL.
    pub login_server: String,
    /// At least 64 bytes; encrypts and authenticates the session cookies.
    pub session_key: Vec<u8>,
    pub session_ttl: Duration,
    /// Creating an enrollment key, and every administrator change, needs a
    /// sign-in at most this old.
    pub recent_sign_in: Duration,
}

#[derive(Clone)]
pub struct OidcConfig {
    /// Compared byte for byte with the discovery document and the `iss` claim.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// A person must be in at least one of these groups (the `groups` claim),
    /// or in an administrator group.
    pub allowed_groups: Vec<String>,
    /// Members of these groups also see and manage every user's devices and
    /// keys. Empty means the panel has no administrators.
    pub admin_groups: Vec<String>,
    /// When not empty, the `amr` claim must name at least one of these
    /// methods, such as `mfa` for a sign-in with a second factor.
    pub required_amr: Vec<String>,
    pub signing_algorithm: Algorithm,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let listen = var_or("HSS_LISTEN", "127.0.0.1:8090")
            .parse()
            .context("HSS_LISTEN must be an address such as 127.0.0.1:8090")?;

        let public_url = parse_url("HSS_PUBLIC_URL", &var("HSS_PUBLIC_URL")?)?;
        require_secure(&public_url, "HSS_PUBLIC_URL")?;
        let public_url = normalize_public_url(public_url)?;

        let issuer = var("HSS_OIDC_ISSUER")?;
        require_secure(&parse_url("HSS_OIDC_ISSUER", &issuer)?, "HSS_OIDC_ISSUER")?;

        let allowed_groups = split_list(&var("HSS_OIDC_ALLOWED_GROUPS")?);
        ensure!(
            !allowed_groups.is_empty(),
            "HSS_OIDC_ALLOWED_GROUPS must name at least one group; an empty list would admit every account"
        );

        let admin_groups = split_list(&var_or("HSS_OIDC_ADMIN_GROUPS", ""));
        ensure_separate(&allowed_groups, &admin_groups)?;

        let required_amr = split_list(&var_or("HSS_OIDC_REQUIRED_AMR", ""));

        let signing_algorithm = parse_algorithm(&var_or("HSS_OIDC_SIGNING_ALG", "RS256"))?;

        let login_server =
            match std::env::var("HSS_LOGIN_SERVER").ok().filter(|value| !value.trim().is_empty()) {
                Some(value) => {
                    let url = parse_url("HSS_LOGIN_SERVER", value.trim())?;
                    require_secure(&url, "HSS_LOGIN_SERVER")?;
                    url.as_str().trim_end_matches('/').to_owned()
                }
                None => public_url.origin().ascii_serialization(),
            };

        let headscale_url =
            parse_url("HSS_HEADSCALE_URL", &var_or("HSS_HEADSCALE_URL", "http://127.0.0.1:8080"))?;

        let session_key = read_secret_bytes(&var("HSS_SESSION_KEY_FILE")?)?;
        ensure!(
            session_key.len() >= 64,
            "the session key file must hold at least 64 bytes, for example from `head -c 64 /dev/urandom`"
        );

        let ttl_minutes: u64 = var_or("HSS_SESSION_TTL_MINUTES", "480")
            .parse()
            .context("HSS_SESSION_TTL_MINUTES must be a whole number of minutes")?;
        ensure!((5..=1440).contains(&ttl_minutes), "HSS_SESSION_TTL_MINUTES must be between 5 and 1440");

        // HSS_KEY_SIGN_IN_MINUTES is the 0.2 name, still read when the new one is unset.
        let recent_name = if std::env::var("HSS_RECENT_SIGN_IN_MINUTES").is_ok() {
            "HSS_RECENT_SIGN_IN_MINUTES"
        } else {
            "HSS_KEY_SIGN_IN_MINUTES"
        };
        let recent_minutes: u64 = var_or(recent_name, "15")
            .parse()
            .with_context(|| format!("{recent_name} must be a whole number of minutes"))?;
        ensure!((1..=120).contains(&recent_minutes), "{recent_name} must be between 1 and 120");

        Ok(Self {
            listen,
            public_url,
            oidc: OidcConfig {
                issuer,
                client_id: var("HSS_OIDC_CLIENT_ID")?,
                client_secret: read_secret_text(&var("HSS_OIDC_CLIENT_SECRET_FILE")?)?,
                allowed_groups,
                admin_groups,
                required_amr,
                signing_algorithm,
            },
            headscale_url,
            headscale_api_key: read_secret_text(&var("HSS_HEADSCALE_API_KEY_FILE")?)?,
            login_server,
            session_key,
            session_ttl: Duration::from_secs(ttl_minutes * 60),
            recent_sign_in: Duration::from_secs(recent_minutes * 60),
        })
    }

    /// Path prefix of the panel without a trailing slash; empty at the root.
    pub fn prefix(&self) -> &str {
        self.public_url.path().trim_end_matches('/')
    }

    /// Link to the device list.
    pub fn home(&self) -> String {
        let prefix = self.prefix();
        if prefix.is_empty() { "/".to_owned() } else { prefix.to_owned() }
    }

    /// Where the identity provider sends the browser back.
    pub fn redirect_uri(&self) -> String {
        format!("{}/callback", self.public_url.as_str().trim_end_matches('/'))
    }

    /// `scheme://host[:port]`, compared with the `Origin` of every form post.
    pub fn origin(&self) -> String {
        self.public_url.origin().ascii_serialization()
    }

    pub fn secure_cookies(&self) -> bool {
        self.public_url.scheme() == "https"
    }
}

/// Strip any trailing slash, and refuse queries and fragments, so that the
/// prefix, the callback and the cookie path are all derived the same way.
pub fn normalize_public_url(mut url: Url) -> Result<Url> {
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "HSS_PUBLIC_URL must not have a query or fragment"
    );
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(if path.is_empty() { "/" } else { &path });
    Ok(url)
}

fn var(name: &str) -> Result<String> {
    let value = std::env::var(name).with_context(|| format!("{name} is required"))?;
    let value = value.trim().to_owned();
    ensure!(!value.is_empty(), "{name} must not be empty");
    Ok(value)
}

fn var_or(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn parse_url(name: &str, value: &str) -> Result<Url> {
    Url::parse(value).with_context(|| format!("{name} is not a valid URL"))
}

/// HTTPS is required except for a loopback host, which only a developer uses.
fn require_secure(url: &Url, name: &str) -> Result<()> {
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != "https" && !loopback {
        bail!("{name} must use https");
    }
    Ok(())
}

fn parse_algorithm(name: &str) -> Result<Algorithm> {
    Ok(match name {
        "RS256" => Algorithm::RS256,
        "RS384" => Algorithm::RS384,
        "RS512" => Algorithm::RS512,
        "PS256" => Algorithm::PS256,
        "ES256" => Algorithm::ES256,
        "EdDSA" => Algorithm::EdDSA,
        other => bail!("HSS_OIDC_SIGNING_ALG {other} is not supported"),
    })
}

fn read_secret_bytes(path: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(Path::new(path)).with_context(|| format!("cannot read {path}"))?;
    ensure!(!bytes.is_empty(), "{path} is empty");
    Ok(bytes)
}

fn read_secret_text(path: &str) -> Result<String> {
    let text = String::from_utf8(read_secret_bytes(path)?).with_context(|| format!("{path} is not UTF-8"))?;
    let text = text.trim().to_owned();
    ensure!(!text.is_empty(), "{path} holds only whitespace");
    Ok(text)
}

/// An administrator group that is also an allowed group would make every
/// member an administrator, which is never what the configuration meant.
fn ensure_separate(allowed: &[String], admin: &[String]) -> Result<()> {
    if let Some(shared) = admin.iter().find(|group| allowed.contains(group)) {
        bail!(
            "HSS_OIDC_ADMIN_GROUPS repeats {shared} from HSS_OIDC_ALLOWED_GROUPS; that would make every member an administrator"
        );
    }
    Ok(())
}

/// A comma-separated list, without blanks.
fn split_list(value: &str) -> Vec<String> {
    value.split(',').map(str::trim).filter(|item| !item.is_empty()).map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_drop_blanks() {
        assert_eq!(split_list(" mfa, otp ,,"), ["mfa", "otp"]);
        assert!(split_list("").is_empty());
    }

    #[test]
    fn admin_groups_must_differ_from_allowed_groups() {
        let list = |items: &[&str]| items.iter().map(|item| item.to_string()).collect::<Vec<_>>();
        assert!(ensure_separate(&list(&["tailnet"]), &list(&["tailnet-admin"])).is_ok());
        assert!(ensure_separate(&list(&["tailnet"]), &[]).is_ok());
        assert!(ensure_separate(&list(&["tailnet", "staff"]), &list(&["ops", "staff"])).is_err());
    }

    #[test]
    fn public_url_loses_its_trailing_slash() {
        let url = normalize_public_url(Url::parse("https://hs.example.org/devices/").unwrap()).unwrap();
        assert_eq!(url.as_str(), "https://hs.example.org/devices");
        let root = normalize_public_url(Url::parse("https://hs.example.org/").unwrap()).unwrap();
        assert_eq!(root.path(), "/");
    }

    #[test]
    fn public_url_refuses_a_query() {
        assert!(normalize_public_url(Url::parse("https://hs.example.org/?x=1").unwrap()).is_err());
    }

    #[test]
    fn plain_http_is_only_for_loopback() {
        assert!(require_secure(&Url::parse("http://hs.example.org").unwrap(), "X").is_err());
        assert!(require_secure(&Url::parse("http://127.0.0.1:8090").unwrap(), "X").is_ok());
    }
}
