# Status

## Phase 0: bootstrap and upstream study — done

- [x] Repository skeleton (LICENSE, README, CLAUDE.md, .gitignore, CLAUDE.local.md)
- [x] Upstream fetch with lock and manifest (`scripts/upstream-fetch.py`, `upstream/lock.json`,
      `upstream/manifest.sha256`); cross-checked against a real 9.3.1 node
- [x] Licences checked, `THIRD_PARTY_NOTICES.md`
- [x] `docs/upstream-notes.md` with the override list (O1–O28)

## Phase 1: one cluster through the hub, identical to stock — done

Done (tested):
- [x] Hub and mock copied in and renamed; live events, prefs, remote migration dropped
      (`docs/security.md` carries the hub's earlier review)
- [x] Hub serves upstream files (manifest-verified at start, logos not served), the index page
      (`web/mc/index.html.tmpl`), the stock console pages at `/c/<id>/?console=…` (+ `/mc/console.js`)
- [x] Hub answers PVE's login paths under `/c/<id>/api2/…` (password, TFA with placeholder ticket,
      OpenID auth-url bound to the hub session); realm list without credentials; login info
      (user, cap, cluster name, node name) at `GET /hub/api/clusters/{id}/login-info`
- [x] Hub errors under `/c/<id>/api2/<fmt>/` in PVE's format (+ `X-PVEMC-Error` header)
- [x] Override layer O1–O11 (`web/mc/*.js`), hub login + first-run setup windows, branding
- [x] E2E (`e2e/`): hub login, stock login, TFA, logout, sign-out, walk of 140 tabs with clean
      console and every request through `/c/lab/`

- [x] E2E (14 tests): consoles (xterm.js embedded/popup, noVNC VM, node shell), ISO upload, task
      log download, docs, language and theme, OpenID realm login, edit window, snapshot actions,
      pool create/remove
- [x] Hub setup window checked in the browser (mismatch, create, no-datacenter message)
- [x] Real demo cluster (token login through the hub, `e2e/real.config.ts`): read-only walk of
      115 tabs clean; CT console works. Found and fixed: caps of token logins, cluster name,
      console user for tokens

Open in Phase 1:
- [x] Ticket-login checks on the real cluster (2026-12-02, PVE test user with Administrator on `/`,
      password login through the hub's stock login path): node shell, VM start/stop, noVNC VM console,
      CT console in the popup page, TFA (TOTP) two-step login through the hub; browser console clean
      (except Chrome's blocked `beforeunload` prompt when reloading with a terminal open, stock)
- [x] Per-cluster consent text: a hub setting per datacenter (Phase 4)
- [x] Phase 1 wrap-up: README quick start, STATUS, decision log

## Phase 2: multi-cluster core — done

Done (tested in the browser with two mocks; e2e `07-multi.spec.ts`):
- [x] Per-cluster context (`web/mc/context.js`): components, stores, proxies record their cluster;
      events, `Ext.callback` handlers, `Ext.defer`/`DelayedTask` run in it; modal windows hold
      their cluster; windows opened from global components get the active cluster at that moment;
      attribution fallbacks are recorded in `MC.fallbacks` (tests require none)
- [x] Per-cluster `PVE.data.ResourceStore`, `PVE.UIOptions` (tag style per datacenter, as a cell
      class per tree row), `PVE.curSelectedNode` (`web/mc/core.js`)
- [x] Multi-root tree (`web/mc/tree.js`): "Datacenter (<hub name>)" per cluster, stock update logic
      per cluster, record IDs `<cluster>|<id>`, login state on the root, saved selection with
      the cluster (reload returns to the same object)
- [x] Workspace (`web/mc/workspace.js`): login/logout per cluster, lost login per cluster (quiet for
      background datacenters), renewal and version polling per cluster, header follows the active
      datacenter, login window closable with several datacenters
- [x] Hub: every hub error carries `X-PVEMC-Error`; PVE 401 of token logins → `pve_auth_failed`
- [x] Mock: request log (`/mock/requests`), `--cluster-name`; dev and e2e run two mocks

- [x] E2E `07-multi.spec.ts`: walk of all 140 tabs in the second datacenter with every request
      checked in the browser and in the mocks' request logs; Create VM wizard and an edit window in
      each datacenter; logout and lost login per datacenter; reload; unreachable datacenter
      (mock outage switch `POST /mock/outage?on=1`). Every test requires `MC.fallbacks` empty.
- [x] Found by the tests and fixed: a model's shared proxy was stamped with the first datacenter
      that used it (Create VM in "remote" loaded pools from "lab"); proxies are no longer stamped;
      lazily created headers/titles/tools/pickers take their container's or owner's cluster

- [x] E2E: add dialogs of the second datacenter (hard disk, network device, mount point, user,
      backup job, HA resource, datacenter and node firewall rule) are stamped with it and load
      from it

Phase 2 is functionally complete: the full suite (20 tests, two datacenters) is green with no
attribution fallbacks.
- [x] Views other than Server View (Folder, Pool, Tag) with two roots (browser check)
- [x] Non-modal window audit (O27): only the permission view window is non-modal; it keeps its
      cluster by the stamp
- [x] Unreachable cluster: root shows "not reachable", its polling pauses, the hub is probed every
      15 s (`GET /hub/api/clusters/{id}/reachable`, always 200); background datacenters never pop
      error dialogs

## Phase 3: the global parts — done

Done (`web/mc/global.js`, e2e `08-global.spec.ts`):
- [x] Merged task list and cluster log with a Datacenter column; a task opens in its cluster;
      a logged-out datacenter's entries leave the list; the shutdown window finds running tasks
      of its own cluster
- [x] Header search across all logged-in datacenters with a Datacenter column; click and Enter
      select the object in its datacenter; context menus act in the result's datacenter
- [x] User menu (user name, Password/TFA items), version, Create VM/CT follow the active datacenter
- [x] Consoles: popup and embedded URLs carry the cluster (`/c/<id>/?console=…`; checked for a
      second datacenter's node shell in the browser)

- [x] Subscription check per datacenter after its login (e2e: the check goes to that datacenter)
- [x] Real demo cluster (ticket + TOTP login of the PVE test user) next to a mock as second
      datacenter: read-only walk of 114 tabs clean, every request to the demo cluster except the
      mock's background polling, no fallbacks (`e2e/real/walk.spec.ts` with `REAL_CLUSTER=demo`)
- [x] Full suite green: 23 tests, two datacenters (run it alone: the real walk and the suite share
      `e2e/test-results/`)

## Phase 4: hub administration in stock style — done

Done (`web/mc/admin.js`, `internal/hub/server/handlers_admin.go`, e2e `09-admin.spec.ts`, Go
`admin_test.go`):
- [x] "Hub Administration" window (user menu, admins): Datacenters (add with "Get fingerprints",
      edit, remove, up/down order, consent text per datacenter), Users (add, edit admin flag and
      password, remove; last admin protected), Settings (hub consent text; startup configuration
      read-only), Audit log (search, datacenter, failed only, older pages)
- [x] "Hub Password" in the user menu for users with a password
- [x] Store migration 4 (cluster position, consent text); API `PUT /hub/api/cluster-order`,
      `/hub/api/users[/{id}]`, `PUT /hub/api/session/password`; settings report the startup
      configuration (no secrets)
- [x] Per-datacenter consent text shown by the stock login window (closes the Phase 1 item)
- [x] Full suite green: 26 e2e tests (two datacenters), Go tests with -race

## Phase 5: hardening — done

Done:
- [x] Independent security review of hub and browser layer: six findings, all fixed with tests
      (`docs/security.md` R1–R6: trailing-slash login path, password for SSO-only users, unencoded
      names, cross-site console pages, reused user IDs, refusal of unattributed requests while a
      window of another datacenter is open)
- [x] Large trees: three datacenters, 1648 tree nodes (mock `big`, 1500 guests, 200 ms latency):
      one tree update ~10 ms, full rebuild ~330 ms, search over all ~60 ms
- [x] Node failover: a datacenter whose first node is down works through the second (reads and
      writes); the real demo cluster was not reachable for a failover test on real nodes
- [x] Version spread: 9.1 cluster, 2 of 137 views (added after 9.1) show PVE's "not implemented"
      (`docs/upstream-notes.md`, "Version spread")
- [x] Lost login while a dialog is open (e2e): login window over the dialog, the dialog keeps
      working after the new login
- [x] Console clean is asserted in every e2e test (`watchErrors`)
- [x] Flake check: 27 e2e tests, five full runs in a row green (an earlier single stall of the walk
      by its full 10-minute timeout did not reproduce in 4 repeated walks and 5 suite runs; runs now
      keep traces per run with `--output test-results/run<N>`)

## Phase 6: packaging and release — done (latest release v0.1.2: new logo and wordmark)

- [x] Single binary with the UI embedded (`go build -tags embedui`, static with `CGO_ENABLED=0`;
      checked: index, stock files and ours served without any file directory)
- [x] `Dockerfile` (fetch and verify, static build, distroless runtime), `.dockerignore`,
      `deploy/compose.yaml` + `deploy/Caddyfile`, `docs/deploy.md` (TLS, public URL, reverse proxy,
      backups, upgrades). The image itself was not built here (no Docker on this machine): the
      first CI run builds it
- [x] AGPL link: `--source-url`, source link on the hub login window, About window, public
      `GET /hub/api/about` (Go and e2e tests)
- [x] `scripts/source-bundle.sh <version>`: repository at a ref, vendored Go modules, all upstream
      sources at the pinned versions (tried: 256 MB, no git metadata, no local files)
- [x] `scripts/upstream-update.py` + `docs/upstream-update.md`: bump (in-place lock edit, SHA-256
      from the index, release commit), review of watched upstream files; tried with pve-manager
      9.3.1 → 9.2.41 and back (no newer release exists)
- [x] CI (`.github/workflows/ci.yml`): gofmt, vet, `go test -race`, Go notices current, unit
      tests, upstream fetch + manifest, e2e (Playwright), embedded build, image build. Green on
      GitHub (2026-12-02; the first run found platform-dependent Go notices, fixed)
- [x] GitHub repository `yniverz/pve-multicluster` created **private** with the owner's go-ahead
      (2026-12-02), history checked for private data first
- [x] Repository made public with the owner's go-ahead (2026-12-02); the hub's source link works
- [x] v0.1.0 released (2026-12-02): binaries for linux/darwin amd64/arm64, source archive,
      SHA256SUMS (`scripts/release.sh`, `CHANGELOG.md`)
- [x] Container image `ghcr.io/yniverz/pve-multicluster:0.1.0` / `:latest` (linux/amd64, arm64),
      public, built by `.github/workflows/release-image.yml` (on every version tag; v0.1.0 by a
      manual run from its tag)
- [x] v0.1.1 (2026-12-02): image `/data` owned by the image user (fresh named volumes work)

Dev environment: `sh scripts/dev-restart.sh all` + `sh scripts/dev-setup.sh` (see CLAUDE.md).
A second dev hub with the real demo cluster runs from `data/dev-real/` on port 18081 when needed
(currently a ticket login of the PVE test user; see `CLAUDE.local.md`).

## README refresh (2026-12-03)

- [x] README: pitch and benefits at the top, four screenshots (first a close-up of the tree) (`docs/images/`, taken from the dev
      hub with the two mocks), existing sections kept and reordered
- [x] Mock fix found by the screenshots: `/cluster/tasks` sent `pid` (and `pstart`) for ended tasks,
      so the stock task list showed every task as running; PVE drops both
      (`RESTEnvironment::active_workers` in libpve-common-perl 9.2.9). Test `clustertasks_test.go`
