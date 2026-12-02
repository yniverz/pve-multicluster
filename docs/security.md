# Security

How the hub protects the clusters behind it, and the findings of security reviews with their status.
The rules themselves are in `CLAUDE.md` (hard rules 3–7). Status: **fixed** (with a test),
**documented**, **accepted** (reason given), **open**.

## Carried over with the hub code (reviewed 2026-12-01)

The hub code was reviewed before it came into this project; these findings and their fixes apply
unchanged. Phase 5 reviews the hub again with the stock UI in front of it (CSP with Ext JS, console
pages, the login paths the hub answers itself).

| # | Finding | Severity | Status |
|---|---|---|---|
| A1 | Unbounded parallel argon2id runs (64 MiB each) and a check-then-record race in the login limiter | medium | fixed: at most 4 hashes at once (503 `busy` otherwise); `Limiter.Take` counts an attempt before the check, `Forgive` on success |
| A2 | Behind a reverse proxy every rate limit and audit IP is the proxy's address | medium | fixed: `--trusted-proxies` (`PVEMC_TRUSTED_PROXIES`); the client is the rightmost X-Forwarded-For hop that is not a trusted proxy, and only when the peer is one |
| A3 | Ten wrong passwords lock any user (the break-glass admin) out, from anywhere | low–medium | fixed: the per-user limit is per user and client address |
| A4 | Session and flow cookies without the `__Host-` prefix | low | fixed: `__Host-pvemc_session`, `__Secure-pvemc_oidc` (plain names only with `--insecure-dev`) |
| A5 | `--oidc-autocreate` without allowed groups creates a hub user for every account at the provider | low | fixed: refused unless `--oidc-allow-everyone` |
| A6 | Signing in does not end the session of a presented cookie; unlinking SSO keeps sessions | low | fixed |
| A7 | The Origin check compares with the request's Host, not `--public-url` (DNS rebinding) | low | fixed: with `--public-url` the origin must be that URL |
| A8 | No HSTS; `--public-url` only validated with OIDC; typed (unknown) usernames in the audit log; `--insecure-dev` on any address | low | fixed: public URL always validated; unknown names not logged; `--insecure-dev` only on loopback; HSTS when the hub serves TLS or its public URL is https |
| P1 | A hub admin can point a cluster at another host and receive every user's PVE tickets and token secrets | medium | fixed: an update that adds a node address drops every user's login for that cluster (same transaction) and is audited; a new pin for a known address keeps them |
| P2 | Cluster logins through the hub are not rate limited | medium | fixed: 20 refused attempts per hub user and cluster per 15 min |
| P3 | Any request error marks a PVE node down for everyone | low | fixed: only connection errors mark a node down; token IDs printable ASCII only |
| P4 | Writes can be sent to a second node after an error that happened after sending | low | fixed: a request trace tells whether anything was written; after that only GET/HEAD fail over |
| P7 | Proxied responses are served on the hub's origin with their own content type | low | fixed: `Content-Security-Policy: sandbox` on proxied responses |
| S3 | Proxied API answers carry no `Cache-Control: no-store` | low | fixed |
| S4 | Data directory and SQLite WAL files may be readable by other local users | low | fixed: umask 077 at start, data directory 0700 |
| S6 | `secret.key` lives next to the database | info | documented: pass `PVEMC_SECRET_KEY` from a secret store in production |
| S8 | `POST /access/ticket` through the proxy would hand a ticket to the browser | low | fixed: the proxy never forwards PVE's login paths; the hub answers them itself without ticket or CSRF token (`docs/upstream-notes.md`, design consequence 2) |
| S9 | The setup token is printed to the log | info | accepted: by design, until the first admin exists |

## Sign-in through a reverse proxy

Design notes for `--proxy-auth-user-header` (`docs/sso.md`). The hub believes identity headers only
from a request that also carries the shared secret.

| # | Threat | Answer |
|---|---|---|
| X1 | A client sends the identity header itself | Without the secret the headers are ignored (and logged, at most once a minute per kind). A proxy that forwards client-sent identity headers is a misconfiguration the hub cannot detect: the docs require stripping them |
| X2 | Someone reaches the hub directly, around the proxy | Same as X1 |
| X3 | The secret leaks on the hop between proxy and hub | `--tls auto` on that hop, or a tunnel / same host; the hub logs a hint at start over plain HTTP |
| X4 | The secret is guessed or timed | At least 32 characters; compared as SHA-256 hashes in constant time; failed proxy sign-ins count towards the per-IP limit |
| X5 | A browser keeps the session of person A while the proxy now signs in person B | Every request with a valid secret is checked: if the session's user is linked to the proxy and the proxy names someone else, the session ends |
| X6 | Login CSRF | `POST /hub/api/proxy/login` keeps the Origin check and can only sign in the person the proxy names for that browser |
| X7 | Several or malformed identity values | No identity |
| X8 | Auto-create for everyone the proxy lets through | Refused unless `--proxy-auth-allow-everyone` |

## Browser side (this project)

| # | Topic | Status |
|---|---|---|
| B1 | Index and console pages: CSP `script-src 'self' 'unsafe-eval'` plus hashes of the console pages' inline scripts. Ext JS compiles templates with `new Function`, hence `unsafe-eval`; no inline scripts in our index. The index also allows `'unsafe-hashes'` with the hash of the empty string: Ext JS's event feature detection sets `on<event>=""` attributes (no code can match that hash) | reviewed (Phase 5, R7) |
| B2 | Console pages are frameable by the hub itself (`X-Frame-Options: SAMEORIGIN`, `frame-ancestors 'self'`); everything else `DENY` | reviewed (Phase 5, R7) |
| B3 | Upstream files are verified against `upstream/manifest.sha256` at every hub start; the hub refuses to start on any difference | fixed (test `TestUIRejectsChangedUpstream`) |

## Hub administration (Phase 4)

| # | Topic | Status |
|---|---|---|
| H1 | User administration is admin-only (`/hub/api/users`); the last admin cannot lose the flag or be deleted (checked in the same transaction) | fixed (`TestUserAdministration`) |
| H2 | A password set by an admin ends all sessions of that user; a user's own change ends the user's other sessions and needs the current password (counted towards the per-IP sign-in limit) | fixed (`TestUserAdministration`, `TestOwnPassword`) |
| H3 | Sign-in providers, trusted proxies and the public URL stay startup configuration; the administration shows them read-only and never reports secrets (OIDC client secret, proxy secret) | by design (decision log) |
| H4 | A changed node address drops every user's login to that cluster (unchanged from the hub); the edit window says so | fixed |

## Phase 5 review (2026-12-02, independent review of hub and browser layer)

| # | Finding | Status |
|---|---|---|
| R1 | medium: PVE ignores a trailing slash when it routes, the hub's checks did not: `POST /c/<id>/api2/json/access/ticket/` reached PVE with the user's ticket and could return a fresh ticket to the browser (also an unlimited password-guessing channel) | fixed: comparisons use the normalised API path (`Target.API()`), the proxy refuses PVE's sign-in paths for every method (`TestTicketCallsRefused`, `TestStockLoginPathsWithTrailingSlash`) |
| R2 | medium: a user without a password (single sign-on, proxy) could set one through `PUT /hub/api/session/password` and keep a way in that bypasses the provider | fixed: refused (`no_password`); only an admin sets a first password (`TestOwnPasswordNotForSSOOnlyUsers`) |
| R3 | low: datacenter names unencoded in the audit log's datacenter list (HTML injection by an admin; CSP blocks scripts) | fixed |
| R4 | low (as stock PVE): a console page with a command could be opened from a link on another site | fixed: console pages require `Sec-Fetch-Site` same-origin or none (`TestUIConsolePage`) |
| R5 | low: user IDs are reused after a deletion; in-memory state (pending second factor, OpenID flows, login info) of a deleted user stayed | fixed: `Manager.ForgetUser` on deletion |
| R6 | design: a request without any attribution went to the active datacenter even while a window of another datacenter was open (plan rule 5 allows the fallback only without such a window) | fixed: refused then; e2e still require no fallback at all |
| R7 | checked fine: CSRF on all writes, admin checks, no secrets in answers or pages, cookie flags and session ends, rate limits, header allowlist, path validation, WebSocket origin check, CSP of index and console pages (B1, B2) | reviewed |

## Dependencies

- **Go:** `go.mod` pins `toolchain go1.27.4` (fixes standard-library vulnerabilities on code paths
  the hub uses). Rescan with `govulncheck ./...` before every release.
