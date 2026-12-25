# headscale-selfservice

A small web panel for [Headscale](https://github.com/juanfont/headscale). People sign in with
the same OpenID Connect account they use for `tailscale up`, see their own devices, and can:

- rename a device (its MagicDNS name)
- log a device out (expire its key, so it must sign in again)
- delete a device, after a confirmation page
- create an enrollment key (a single-use pre-auth key) for an app or a device that cannot open
  a browser, and revoke their own unused keys

Members of an administrator group also get an administration page: every user, device and
unused key, and the same rename, log-out and delete actions on any device, plus revoking any
unused key. See [Administrators](#administrators).

That is all it does. It cannot tag or untag devices, approve routes, create tagged or reusable
keys, create or delete users or edit the policy. Those stay with the Headscale CLI.

It is one static binary (about 9 MB as a `scratch` container image), server-rendered HTML with
no JavaScript, and it keeps no database.

## How it decides what you may touch

Headscale's API keys are full-admin, so the panel enforces ownership itself. On every action it
re-reads the node from Headscale and acts only when all of these hold:

1. The node's Headscale user was created by OIDC login (`provider` is `oidc`).
2. That user's `providerId` equals the signed-in person's issuer and subject, combined with
   Headscale's own rule (`hscontrol/types/users.go`, ported in `src/identity.rs` and tested
   against Headscale's test vectors). Names and email addresses are never used for matching,
   because people can often change them at the identity provider.
3. The node has no tags. Tagged nodes belong to the tags, not to a person. Headscale's
   get-node call still shows a tagged node's creator as its user, so this check matters.

Anything else answers 404, so the panel never confirms that someone else's device exists.

Users who were created with `headscale users create` (before OIDC was enabled) are not
linked to an OIDC login, and their devices do not appear. Move such devices by signing them
in again with OIDC.

### Enrollment keys

A key registers one device as its owner, with the owner's access in the Headscale policy, and
no browser is involved. The panel therefore keeps keys narrow:

- A person creates keys only for their own OIDC-created Headscale user, found by the same
  provider-identifier rule. Someone who has never signed in on a device has no Headscale user
  yet, so they enroll their first device with `tailscale up` in a browser. The panel never
  creates users: Headscale would then refuse that person's OIDC login, because the name is
  taken.
- Keys are always single-use and untagged. A person chooses 1 hour or 1 day, and whether the
  device is ephemeral. If Headscale ever returns a key with other settings, the panel expires
  it at once and shows an error.
- Creating a key needs a sign-in no older than `HSS_RECENT_SIGN_IN_MINUTES` (15 by default).
  Otherwise the page offers "Sign in again", which ends the session and goes back to the
  identity provider. A copied session cookie alone cannot mint keys, because getting a fresh
  sign-in takes the provider's session or the person's second factor.
- The new key is shown once, on a `no-store` page, and is never logged. The list shows only a
  person's unused, unexpired, untagged keys, by number and date, never their values. Revoking
  is limited to those keys, including ones an administrator made for that person.
- A person may hold at most five unused keys.

### Administrators

Set `HSS_OIDC_ADMIN_GROUPS` to one or more groups, separate from the allowed groups (the panel
refuses to start if they overlap, since that would make every member an administrator).
Membership is read from the ID token at sign-in, and members may sign in even when they are in
no allowed group. Administrators get two tabs in the header, My devices and Administration.
The administration page, `/admin`, lists:

- every device, tagged ones included, with its owner, tags, addresses and last contact
- every Headscale user, whether a sign-in or the CLI created it, with device and key counts
- every unused, unexpired key, with owner, tags and whether it is reusable, never its value

Opening a device offers rename, log out and delete. Deleting a tagged device shows a warning,
because servers and shared devices carry tags. Unused keys can be revoked from the list.

Reading needs only a session. Every change needs a sign-in no older than
`HSS_RECENT_SIGN_IN_MINUTES`, and that sign-in re-reads the groups. "Sign in again" comes back
to the page it was started from; the only possible targets are the device list, the
administration page and a device there, so it cannot redirect anywhere else. Removing someone from the
administrator group therefore stops their changes within that window, and their reading when
their session expires. Everyone else gets 403 from every administrator route. Each change is
logged with `admin=true`, the device or key, and its owner.

Other protections:

- Sign-in is the authorization code flow with PKCE (S256), `state` and a nonce. The ID token's
  signature is checked against the provider's JWKS, along with issuer, audience and expiry,
  and `azp` when the token names several audiences. Only one configured algorithm is accepted.
- Sign-in requires membership of at least one allowed or administrator group (the `groups`
  claim).
- Every form post needs the session's CSRF token and a same-origin `Origin` (or `Referer`)
  header. Cookies are `HttpOnly`, `Secure`, `SameSite=Lax`, scoped to the panel's path, and
  encrypted and authenticated (AES-GCM, through `axum-extra`'s private cookie jar).
- Responses carry a strict Content-Security-Policy, `X-Frame-Options: DENY` and
  `Cache-Control: no-store`.
- Every change, and every refusal, is logged under the `audit` target with the person's
  identifier and the node or key id.

Sessions are stateless. Signing out deletes the cookie in that browser, but a copied cookie
stays valid until it expires (`HSS_SESSION_TTL_MINUTES`, 8 hours by default). To end every
session at once, replace the session key file and restart.

## Requirements

- Headscale 0.29 with [OIDC login](https://headscale.net/stable/ref/oidc/) enabled, so that
  people's Headscale users carry a `providerId`.
- An OpenID provider that puts a `groups` claim in the ID token.
- A redirect URI for the panel, `<HSS_PUBLIC_URL>/callback`, registered on an OIDC client. That
  can be the client Headscale uses (add the panel's URI next to Headscale's `/oidc/callback`), or
  a separate client for the same provider. The panel must see the same issuer and subjects as
  Headscale.
- A Headscale API key, for example `headscale apikeys create --expiration 90d`. It is
  full-admin: store it like a root password and rotate it.

## Configuration

All configuration is environment variables. Secrets are read only from files.

| Variable | Default | Meaning |
| --- | --- | --- |
| `HSS_PUBLIC_URL` | required | Public URL of the panel, e.g. `https://headscale.example.org/devices`. Its path is the prefix every route is served under. Must be `https` except on loopback. |
| `HSS_OIDC_ISSUER` | required | Issuer URL, compared exactly with discovery and the `iss` claim. |
| `HSS_OIDC_CLIENT_ID` | required | OIDC client id. |
| `HSS_OIDC_CLIENT_SECRET_FILE` | required | File holding the client secret. Sent with HTTP Basic authentication. |
| `HSS_OIDC_ALLOWED_GROUPS` | required | Comma-separated groups; a person must be in at least one, or in an administrator group. |
| `HSS_OIDC_ADMIN_GROUPS` | empty | Comma-separated administrator groups, none of them an allowed group. Empty means no administration page. |
| `HSS_OIDC_REQUIRED_AMR` | empty | Comma-separated authentication methods; when set, the ID token's `amr` must name at least one, or the sign-in is refused. See [Requiring a second factor](#requiring-a-second-factor). |
| `HSS_OIDC_SIGNING_ALG` | `RS256` | The one ID-token algorithm accepted: `RS256`, `RS384`, `RS512`, `PS256`, `ES256` or `EdDSA`. |
| `HSS_HEADSCALE_URL` | `http://127.0.0.1:8080` | Headscale's HTTP listener (the REST API is under `/api/v1`). |
| `HSS_HEADSCALE_API_KEY_FILE` | required | File holding the Headscale API key. |
| `HSS_SESSION_KEY_FILE` | required | File holding at least 64 random bytes, e.g. `head -c 64 /dev/urandom`. |
| `HSS_SESSION_TTL_MINUTES` | `480` | Session lifetime, 5 to 1440. |
| `HSS_RECENT_SIGN_IN_MINUTES` | `15` | How recent a sign-in must be to create an enrollment key or make an administrator change, 1 to 120. The 0.2 name `HSS_KEY_SIGN_IN_MINUTES` is still read when this one is unset. |
| `HSS_LOGIN_SERVER` | origin of `HSS_PUBLIC_URL` | Shown in the `tailscale up --login-server` hint. |
| `HSS_LISTEN` | `127.0.0.1:8090` | Listen address. Use `0.0.0.0:8090` inside a bridged container. |
| `HSS_LOG` | `info` | Log filter, in `tracing` `EnvFilter` syntax. |

The panel serves plain HTTP and expects a reverse proxy in front for TLS. It also serves
`<prefix>/healthz`, which answers `ok` while the process runs, and `<prefix>/readyz`, which
answers `ready` only while Headscale accepts the panel's API key (503 `not ready` otherwise,
with the reason in the log). Readiness asks Headscale at most once every 10 seconds, because
the route is public.

## Running

```sh
podman run -d --name headscale-selfservice \
  --network host \
  -e HSS_PUBLIC_URL=https://headscale.example.org/devices \
  -e HSS_OIDC_ISSUER=https://auth.example.org \
  -e HSS_OIDC_CLIENT_ID=headscale \
  -e HSS_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret \
  -e HSS_OIDC_ALLOWED_GROUPS=tailnet \
  -e HSS_HEADSCALE_API_KEY_FILE=/run/secrets/headscale_api_key \
  -e HSS_SESSION_KEY_FILE=/run/secrets/session_key \
  -v /etc/headscale-selfservice:/run/secrets:ro \
  ghcr.io/caddyglow/headscale-selfservice:latest
```

The image runs as UID 65532, so the secret files must be readable by that user and nobody
else. With Caddy in front of Headscale on the same host:

```caddyfile
headscale.example.org {
	handle /devices* {
		reverse_proxy 127.0.0.1:8090
	}
	reverse_proxy 127.0.0.1:8080
}
```

### Requiring a second factor

The panel can rename, log out and delete devices, so a password alone should not be enough to
use it. Enforce this at the provider first, then make the panel check it too:

1. **At the provider.** Require multi-factor sign-in on the OIDC client the panel uses. In
   Rauthy, set *Force MFA* on the client; a person without a passkey or an authenticator app is
   then refused before the panel is reached, and a person with one is always asked for it. When
   the panel shares Headscale's client, this covers `tailscale up` sign-ins as well.
2. **In the panel.** Set `HSS_OIDC_REQUIRED_AMR` to the `amr` values your provider writes for a
   multi-factor sign-in, so that a client whose setting is later turned off does not quietly
   let password-only sign-ins in. Rauthy writes `mfa` for a passkey and `otp` for an
   authenticator app, and only `pwd` without either:

   ```sh
   HSS_OIDC_REQUIRED_AMR=mfa,otp
   ```

   Values are compared exactly. Other providers use other values, or send no `amr` at all
   unless configured to; read a token from yours before setting this, because a token without
   `amr` never passes.

## Development

```sh
cargo test                      # unit tests and end-to-end tests
cargo clippy --all-targets -- -D warnings
docker build -t headscale-selfservice .
```

The end-to-end tests in `tests/flow.rs` run the real router against a fake OpenID provider,
which issues RS256-signed tokens and checks PKCE and the client secret, and a fake Headscale
API. They cover the ownership rule, CSRF and origin checks, token validation failures and
the full rename, log-out and delete flow.

## License

MIT
