# pve-multicluster

The stock Proxmox VE web UI (forked, unchanged) with one addition: one "Datacenter (<name>)" root per
connected cluster in the resource tree. A Go hub serves the UI and proxies each cluster's API.
Read `docs/PLAN.md` (decisions D1–D9, phases, decision log), `docs/STATUS.md` (where work stands) and
`docs/upstream-notes.md` (how the stock UI works and the override list) before changing anything.

## Hard rules

1. **Licences:** everything shipped is AGPL-3.0-compatible. Check every new dependency;
   `THIRD_PARTY_NOTICES.md` lists every bundled upstream package. After changing `go.mod`, run
   `sh scripts/go-notices.sh`.
2. **AGPL network clause:** the running hub links to its source; releases ship a source bundle.
3. **PVE decides.** The hub never re-implements PVE permissions or validation.
4. **Transparent proxy.** No rewriting of PVE request or response bodies.
5. **Never weaken TLS** to PVE nodes: pinned fingerprint or system roots.
6. **Secrets** (PVE tickets, CSRF tokens, token secrets) never reach the browser; encrypted at rest.
7. **Never send a request to the wrong cluster.** When the code cannot tell the cluster, it refuses.
8. **No personal data** in the repository (names, local paths, LAN addresses, hostnames, network
   details). Tests use 192.0.2.x / 10.0.0.x. Machine-specific notes go to `CLAUDE.local.md`.
9. **Upstream files stay byte-identical** (D8). All changes are override files loaded after them
   (`web/mc/`); a patch only where an override is impossible, as a named file. `upstream/manifest.sha256`
   pins every file; `python3 -I scripts/upstream-fetch.py --check` verifies.
10. **Branding (D2):** header, title, favicon and login window say "PVE Multicluster"; no Proxmox logo.
    Functional mentions of Proxmox VE stay.
11. Supported PVE versions: 9.x only.

## Layout

- `upstream/lock.json`: pinned Debian packages (+ source commits); `upstream/manifest.sha256`: hash of
  every extracted file. `upstream/.cache/` (git-ignored): `debs/`, `dist/` (served files), `src/`
  (git sources at the pinned commits, for reading and the AGPL source bundle).
- `scripts/upstream-fetch.py`: download, verify, extract (`--check`, `--sources`, `--write-manifest`).

- `internal/hub/...`: the hub (Go). `ui/` serves upstream files (verified against the manifest at
  start), renders the index and the stock console pages; `server/handlers_pvelogin.go` answers PVE's
  login paths under `/c/<id>/api2/…` itself (the stock login window runs unchanged).
- `internal/mock/`, `cmd/pve-mock`: fake PVE API (stdlib only). `cmd/pve-multicluster`: hub binary.
- `web/mc/`: our browser files, loaded after the stock ones (`index.html.tmpl` lists them):
  `lib.js` (pure helpers, unit-tested), `core.js` (cluster registry, context, per-cluster globals
  and stores), `context.js` (cluster of components/stores/proxies, dispatch context), `request.js`
  (URL rewriting, request attribution), `auth.js`, `branding.js`, `tree.js` (one Datacenter root
  per cluster), `workspace.js` (per-cluster login/logout/expiry, header), `global.js` (merged task list,
  cluster log, search across datacenters), `admin.js` (hub administration window, hub password),
  `hub.js` (hub API, hub login/setup windows), `boot.js`; `console.js` for the console pages.
- `e2e/`: Playwright against the hub and two fresh mocks of the same scenario ("lab" :18106,
  "remote" :18107; `data/e2e/`, hub :18180). The mocks log every request (`GET /mock/requests`).
  `MC.fallbacks` (requests/components attributed only by the active-datacenter fallback) must stay
  empty in every test.

## Commands

- `python3 -I scripts/upstream-fetch.py [--sources]`, `python3 -I scripts/upstream-fetch.py --check`
- Go: `go test -race ./...`, `go vet ./...`
- Unit tests of `web/mc/lib.js`: `node --test 'web/test/*.test.js'`
- E2E (in `e2e/`): `npm install` once, then `npx playwright test`
- Dev: `sh scripts/dev-restart.sh all` (mocks "lab" :18006 and "branch" :18007 with kept
  certificates, hub :18080 serving `web/mc` from disk), then `sh scripts/dev-setup.sh` (hub admin
  admin / "dev password 1", registers both clusters); after Go changes `sh scripts/dev-restart.sh hub`. Mock users root@pam/mockpass,
  alice@pve/alicepass (TOTP 123456).

- Release: `sh scripts/release.sh <v>` at the tag (archives for four platforms, source archive,
  SHA256SUMS in `dist/`), then `gh release create`. Single pieces:
  `CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-X main.version=<v>" ./cmd/pve-multicluster`,
  `docker build --build-arg VERSION=<v> .`, `sh scripts/source-bundle.sh <v>` (AGPL source archive);
  new PVE release: `python3 -I scripts/upstream-update.py [--dry-run]`, then `docs/upstream-update.md`.
- Walk a real (or any) hub's datacenter read-only: in `e2e/`, `REAL_HUB=… REAL_CLUSTER=<id>
  REAL_HUB_USER=… REAL_HUB_PASS=… [REAL_COLLECT=1] npx playwright test -c real.config.ts`.

## Lessons (keep them true)

- Proxmox's git repositories have no release tags; the release commit is "bump version to X".
- Reading the upstream sources is allowed (fork). Read them in `upstream/.cache/src/` at the pinned
  commit, not on the internet (other versions differ).
- **No `'use strict'` in files that define Ext classes or overrides:** Ext JS's `callParent` reads
  `caller`, which strict mode forbids. Only `lib.js`, `setup.js` and `console.js` are strict.
- The stock UI uses page-relative API URLs too (`api2/json/…`, no slash); the request layer
  handles `/api2/…`, `api2/…` and absolute same-origin URLs.
- Ext JS detects event support with empty `on<event>=""` attributes (CSP hash of the empty string
  with `'unsafe-hashes'`) and registers an unload handler (`Permissions-Policy: unload=(self)` on
  the index page); without both Chrome logs console errors.
- The browser logs every failed request as a console error: e2e tests collect `response` events
  with status ≥ 400 so the message names the URL.
- Ext JS keeps an override's parent method on the function object: never reuse one function
  object in several `Ext.define(null, {override})` calls (callParent then jumps into another class).
- Tree records must be created after their `Ext.data.TreeStore` (the store decorates the model
  with the node interface); create the store with a root config, then `getRootNode()`.
- Relayed Ext events pass an `arguments` object, not an array (`Array.from(args)`).
- A model's proxy is created on first use and shared by every store of that model: never stamp a
  cluster on proxies at construction (the first datacenter would get every later request); a
  request takes the cluster of the store that loads it (`operation.getInternalScope()`).
- Ext creates panel headers, titles, tools and combo pickers lazily at render time, outside any
  handler: they take the cluster of the container they are added to or of their owner field.
- The mock was written against another client: the stock UI finds gaps (missing fields such as
  `swap`, node name `localhost`). Compare with the real cluster and fix the mock as found.

## Working style

- Phase by phase (`docs/PLAN.md`); small verified steps with local commits. Never push.
- Tests with the code; verify in the browser; keep the browser console clean.
- Keep `docs/STATUS.md` and the plan current so a compacted session can continue.
