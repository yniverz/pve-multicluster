# Status

## Phase 0: bootstrap and upstream study — done

- [x] Repository skeleton (LICENSE, README, CLAUDE.md, .gitignore, CLAUDE.local.md)
- [x] Upstream fetch with lock and manifest (`scripts/upstream-fetch.py`, `upstream/lock.json`,
      `upstream/manifest.sha256`); cross-checked against a real 9.3.1 node
- [x] Licences checked, `THIRD_PARTY_NOTICES.md`
- [x] `docs/upstream-notes.md` with the override list (O1–O28)

## Phase 1: one cluster through the hub, identical to stock — done except owner items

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
- [ ] Ticket-login checks on the real cluster (node shell, TFA, a few writes): the owner allowed
      any change on the demo cluster (2026-12-02). Plan: create a PVE test user (
      Administrator on `/`, generated password in a git-ignored file under `data/`,
      noted in `CLAUDE.local.md`) with the API token, log in to it through the dev-real hub
      (port 18081) in the browser, check node shell, CT/VM consoles, TFA (add a TOTP to the test
      user), then continue. Do this first after the compact, then Phase 2.
- [ ] Per-cluster consent text (stock shows datacenter.cfg `consent-text` before login): not
      readable without a login; proposal: a per-cluster consent text in the hub's cluster settings
      (Phase 4)
- [x] Phase 1 wrap-up: README quick start, STATUS, decision log

## Next: Phase 2 (multi-cluster core)

Where to start (see `docs/upstream-notes.md`, override list O20–O28):
1. Registry is in `web/mc/core.js` (`MC.clusters`, `MC.withCluster`, context getters for
   `Proxmox.UserName`, `NodeName`, `PVE.ClusterName`, `VersionInfo`, GuiCap). Still missing:
   per-cluster `PVE.data.ResourceStore` and `PVE.UIOptions` instances (getters returning the
   context cluster's instance, created from the singletons' classes via `instance.self`).
2. Component stamping (`mcCluster` from `pveSelNode` / owner chain / context) and the dispatch
   context for handlers, listeners and controller methods; store proxies stamped at construction.
3. Multi-root `PVE.tree.ResourceTree` (tree-internal ID prefix `<cluster>|<id>`), per-cluster login
   state in the tree, unreachable clusters; `rid` state with the cluster.
4. Per-cluster 401 handling (stock counts 401s globally, `PVE.Workspace` 401 listener), per-cluster
   logout; non-modal window rules.
5. A second mock in e2e (`--scenario cluster` on another port, overlapping VMIDs/node names) and a
   mock request log so tests can assert where every call went.

Dev environment: `sh scripts/dev-restart.sh all` + `sh scripts/dev-setup.sh` (see CLAUDE.md).
A second dev hub with the real demo cluster (token login) runs from `data/dev-real/` on port
18081 when needed (commands in this session's history: probe each node, `POST /hub/api/clusters`,
`POST /hub/api/clusters/demo/token` with the token file named in `CLAUDE.local.md`).
