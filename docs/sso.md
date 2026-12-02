# Single sign-on

Two ways, one at a time: the hub's own [OpenID Connect](#at-the-provider) sign-in, or [sign-in through a reverse proxy](#sign-in-through-a-reverse-proxy) that already knows who the person is.

The hub can sign people in through any OpenID Connect provider (Zitadel, Authentik, Keycloak, Auth0, Google, …). It uses the authorization code flow with PKCE and checks the ID token's signature, issuer, audience, expiry and nonce. PVE logins and API tokens stay per hub user, as before: single sign-on only replaces the hub password.

## At the provider

Create an OIDC application ("web", confidential, with a client secret):

- **Redirect URI:** `<public URL>/hub/oidc/callback`, for example `https://pvemc.example.com/hub/oidc/callback`. The hub logs the exact URL at start.
- **Grant:** authorization code. PKCE (S256) is always sent, so "PKCE required" may be switched on.
- **Scopes:** `openid profile email`, plus the scope that adds groups if the provider needs one (Authentik and Keycloak: a `groups` mapper or scope).
- No post-logout redirect is needed: signing out of the hub ends only the hub session.

## At the hub

| Variable (flag) | Meaning |
|---|---|
| `PVEMC_PUBLIC_URL` (`--public-url`) | The hub's URL as browsers reach it, scheme and host only. Required with OIDC. |
| `PVEMC_OIDC_ISSUER` (`--oidc-issuer`) | Issuer URL; its `/.well-known/openid-configuration` must answer. Turns single sign-on on. |
| `PVEMC_OIDC_CLIENT_ID` (`--oidc-client-id`) | Client ID. |
| `PVEMC_OIDC_CLIENT_SECRET` or `PVEMC_OIDC_CLIENT_SECRET_FILE` | Client secret, from the environment or a file (Docker secret). No flag, so it does not show in process lists. |
| `PVEMC_OIDC_NAME` | Name on the button, "Continue with *name*". Default "single sign-on". |
| `PVEMC_OIDC_SCOPES` | Default `openid profile email`. |
| `PVEMC_OIDC_AUTOCREATE` | `true`: the first sign-in of an unknown person creates a hub user (named from the username claim; `-2`, `-3` … when taken). Default `false`: only linked users can sign in. |
| `PVEMC_OIDC_USERNAME_CLAIM` | Claim that names new users. Default `preferred_username`, then `email`, then the subject. |
| `PVEMC_OIDC_GROUPS_CLAIM` | Claim with the groups: a list, a string, or an object whose keys are the groups (Zitadel's project roles: `urn:zitadel:iam:org:project:roles`). Default `groups`. When the ID token lacks it, the hub asks the userinfo endpoint. |
| `PVEMC_OIDC_ADMIN_GROUPS` | Comma-separated. When set, the hub admin flag follows membership at every sign-in (except that the break-glass admin is never demoted). |
| `PVEMC_OIDC_ALLOWED_GROUPS` | Comma-separated. When set, only members may sign in. Required with `PVEMC_OIDC_AUTOCREATE=true`, unless `PVEMC_OIDC_ALLOW_EVERYONE=true` says that every account at the provider may get a hub user. |
| `PVEMC_OIDC_ALLOW_EVERYONE` (`--oidc-allow-everyone`) | `true`: auto-create without allowed groups. The hub refuses to start with auto-create and neither set. |
| `PVEMC_OIDC_CA_FILE` | Extra PEM CA certificates, for a provider with a private CA. |
| `PVEMC_PASSWORD_LOGIN` | `false` hides the password form; only the break-glass admin can still sign in with a password ("Sign in with a local admin account"). Needs OIDC. |
| `PVEMC_BREAKGLASS_USER` | That admin's username. Default: the admin created at setup. |

The provider must use `https` (plain `http` only with `--insecure-dev`). It is contacted at the first sign-in, not at hub start, so the hub starts while the provider is down.

## Accounts

- **Existing hub users** link their provider account in the hub account window (user menu → Hub account; Phase 4). After that, "Continue with …" signs them in to the same hub user, with their PVE logins and tokens. A user with a password can unlink again.
- **New people** need `PVEMC_OIDC_AUTOCREATE=true` (and usually `PVEMC_OIDC_ALLOWED_GROUPS`). Their hub user has no password, so single sign-on is their only way in.
- **Break-glass:** keep the setup admin's password somewhere safe. With `PVEMC_PASSWORD_LOGIN=false` it is the one password that still works, for when the provider is down or misconfigured.

The hub logs every single sign-on (subject and hub user, never tokens) and every refusal with its reason.

## Sign-in through a reverse proxy

When the hub sits behind a reverse proxy that signs people in itself (an authenticating proxy with
its own single sign-on, forward-auth in front of the hub, …), the hub can take the person from a
header the proxy sets, so nobody signs in twice. This replaces OIDC: set one or the other.

The hub believes that header **only together with a shared secret** the proxy adds to every request
it forwards. Without the right secret, the identity headers count for nothing, whoever sends them
and from wherever: the source address plays no part (behind NAT or a shared gateway it says little).

What the proxy must do:

1. Sign the person in and put their name or email address into a header (`--proxy-auth-user-header`),
   optionally their groups, comma-separated, into another (`--proxy-auth-groups-header`).
2. **Remove client-sent copies of those headers** before setting its own. Otherwise anyone who
   gets through the proxy could claim to be someone else. Check your proxy's documentation.
3. Send the shared secret in `X-PVEMC-Proxy-Secret` (or the header named by
   `--proxy-auth-secret-header`) on every request to the hub. Most proxies call this a custom or
   upstream request header.
4. Keep the secret on the hop to the hub private: `PVEMC_TLS=auto` (HTTPS to the hub's
   certificate) when that hop crosses a network, or a tunnel, or the same host.

| Variable (flag) | Meaning |
|---|---|
| `PVEMC_PROXY_AUTH_USER_HEADER` (`--proxy-auth-user-header`) | Header with the person's name or email address. Turns proxy sign-in on. |
| `PVEMC_PROXY_AUTH_SECRET` or `PVEMC_PROXY_AUTH_SECRET_FILE` | The shared secret, at least 32 characters (`openssl rand -base64 32`). No flag, so it does not show in process lists. |
| `PVEMC_PROXY_AUTH_SECRET_HEADER` (`--proxy-auth-secret-header`) | Header that carries the secret. Default `X-PVEMC-Proxy-Secret`. |
| `PVEMC_PROXY_AUTH_GROUPS_HEADER` (`--proxy-auth-groups-header`) | Header with the groups, comma-separated. Needed for the two group options. |
| `PVEMC_PROXY_AUTH_NAME` (`--proxy-auth-name`) | Name shown on the hub login window and in the hub account window. Default "single sign-on". |
| `PVEMC_PROXY_AUTH_ALLOWED_GROUPS`, `PVEMC_PROXY_AUTH_ADMIN_GROUPS` | As for OIDC: who may sign in, and whose admin flag follows the groups. |
| `PVEMC_PROXY_AUTH_AUTOCREATE`, `PVEMC_PROXY_AUTH_ALLOW_EVERYONE` | As for OIDC: create hub users at first sign-in (with allowed groups, or explicitly for everyone). |

`PVEMC_PASSWORD_LOGIN=false` works with proxy sign-in as with OIDC (the break-glass admin keeps
its password).

How it behaves:

- **Linking:** an existing hub user signs in with their password once (through the proxy) and
  links the account in the hub account window (user menu → Hub account; Phase 4). From then on, opening the hub through the
  proxy signs them in without a click.
- **Signing out** ends the hub session; in that tab the hub login window then waits for a click on
  "Continue as …" instead of signing in again by itself. Signing out of the proxy is the proxy's
  matter.
- **Another person:** when the proxy names someone else than the user a linked session belongs to
  (a shared browser, a switch of accounts at the proxy), that session ends at the next request.
- Requests that reach the hub around the proxy (no secret) see the normal hub login window.
- The hub logs every proxy sign-in, every refusal, and identity headers that arrive without a valid
  secret (at most once a minute).
