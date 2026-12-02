# Status

## Phase 0: bootstrap and upstream study — done

- [x] Repository skeleton (LICENSE, README, CLAUDE.md, .gitignore, CLAUDE.local.md)
- [x] Upstream fetch with lock and manifest (`scripts/upstream-fetch.py`, `upstream/lock.json`,
      `upstream/manifest.sha256`); cross-checked against a real 9.3.1 node
- [x] Licences checked, `THIRD_PARTY_NOTICES.md`
- [x] `docs/upstream-notes.md` with the override list (O1–O28)

## Phase 1: one cluster through the hub, identical to stock — in progress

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
- [ ] Ticket-login checks on the real cluster (node shell, TFA) need the root password, which the
      assistant does not type: the owner checks them by hand, or a dedicated test user is created
- [ ] Per-cluster consent text (stock shows datacenter.cfg `consent-text` before login): not
      readable without a login; proposal: a per-cluster consent text in the hub's cluster settings
      (Phase 4)
- [ ] Phase 1 wrap-up: docs (README quick start), STATUS, commit

## Next

Phase 2: the multi-cluster core (registry swapping is already context-based, see
`docs/upstream-notes.md` design consequences).
