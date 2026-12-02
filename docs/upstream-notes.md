# Upstream notes (stock UI 9.3.1)

How the stock web UI works, as far as this project needs it, and the concrete override list. Read the
sources at the pinned commits in `upstream/.cache/src/` (`python3 -I scripts/upstream-fetch.py
--sources`): `pve-manager/www/manager6/`, `proxmox-widget-toolkit/src/`. File references below are
relative to those directories (`pm:` = pve-manager/www/manager6, `pwt:` = proxmox-widget-toolkit/src).
The served files are the concatenated builds `manager/js/pvemanagerlib.js` and
`widgettoolkit/proxmoxlib.js` in `upstream/.cache/dist/`.

## What pveproxy serves (and the hub must)

From `PVE/Service/pveproxy.pm` on a 9.3.1 node (directory = dist folder of our lock):

| URL prefix | dist folder |
|---|---|
| `/novnc/` | `novnc/` |
| `/pve-docs/` (and `/pve-docs/api-viewer/extjs/` → `extjs/`) | `docs/` |
| `/pve2/css/`, `/pve2/images/`, `/pve2/js/` | `manager/css/`, `manager/images/`, `manager/js/` |
| `/pve2/ext6/` | `extjs/` |
| `/pve2/fa/css/`, `/pve2/fa/fonts/` | `fontawesome/css/`, `fontawesome/fonts/` |
| `/pve2/font-logos/` | `fontlogos/` |
| `/pve2/locale/` | `i18n/` |
| `/pwt/css/`, `/pwt/images/`, `/pwt/themes/` | `widgettoolkit/css/` … |
| `/xtermjs/` | `xtermjs/` |
| `/proxmoxlib.js`, `/qrcode.min.js`, `/favicon.ico` | single files (favicon is replaced by ours, D2) |
| `/` | index page (template), or a console page with `?console=…&novnc=1` / `&xtermjs=1` |

Not served by us: `/yew-mobile/` (D7). Templates (`*.tpl`, `*.hbs`) are rendered, never served raw.
Logo files (`manager/images/proxmox_logo.png`, `logo-128.png`, `favicon.ico`,
`widgettoolkit/images/proxmox_logo.svg`, `proxmox-symbol-x.svg`) stay in dist (byte-identical) but are
not served (D2).

## Index page (`manager/index.html.tpl`)

Loads, in order: ExtJS crisp theme CSS + charts CSS, font-awesome, font-logos, `ext6-pve.css`,
`ext6-pmx.css`, optional theme CSS (`PVEThemeCookie`: `auto` → dark theme with
`media="(prefers-color-scheme: dark)"`, `crisp` → none, else `theme-<name>.css`), the language file
`pve-lang-<lang>.js` (or inline `gettext` stubs when none), `ext-all.js` + `charts.js` (debug variants
with `?debug=1`), `u2f-api.js`, `qrcode.min.js`, then an inline script setting

```js
Proxmox = { Setup: { auth_cookie_name: 'PVEAuthCookie' }, defaultLang, NodeName, NodeArch,
            UserName, CSRFPreventionToken, ConsentText, UIVersion };
```

then `proxmoxlib.js`, `pvemanagerlib.js`, `ext6/locale/locale-<lang>.js`, and
`Ext.onReady(() => Ext.create('PVE.StdWorkspace'))`. Language: `PVELangCookie` (`^[a-z]{2,3}(_[A-Z]{2,3})?$`),
else datacenter.cfg `language`, else `en`. Theme name rule: `^[a-z]{1,10}(-[a-z]{1,10}){0,5}$`.
`UIVersion` (`PVE::API2Tools::ui_version`) is compared with `/nodes/{node}/version`'s `ui-version` to
show "New version, reload".

Our index (hub-rendered, written by us) does the same with `UserName: ''`, `CSRFPreventionToken: null`,
`NodeName: ''`, `ConsentText` = the hub's consent text (base64) or '', `UIVersion` = the bundled
pve-manager version string, then loads `/mc/multicluster.js` after `pvemanagerlib.js` and the ExtJS
locale, and starts the workspace from there (our code decides hub login first).

## Request paths

1. **`Ext.Ajax` / `Ext.data.Connection.request`** — almost everything:
   - `Proxmox.Utils.API2Request` (pwt:Utils.js) prefixes `/api2/extjs` unless the URL starts with
     `/api2`; `/api2/extjs` answers HTTP 200 with `{success, data, message, errors, status}`.
   - store proxies `type: 'proxmox'` (pwt:data/ProxmoxProxy.js, an `Ext.data.RestProxy`) with absolute
     `/api2/json/...` URLs (192 literal `'/api2/` and 125 template-literal occurrences in both libs);
     `setUrl` is also called later (e.g. pm:form/VMCPUFlagSelector.js).
   - form submits (`Proxmox.window.Edit`, `Ext.form.action.Submit`) — also `Ext.Ajax`. No form uses
     iframe file uploads (`fileUpload`/`isUpload`: none).
   - Global hooks in pwt:Utils.js: `Ext.Ajax.on('beforerequest')` adds `CSRFPreventionToken` header and
     `Authorization` from `localStorage.ProxmoxUser` (API-token login, unused by PVE).
2. **Raw `XMLHttpRequest`**: pm:window/UploadToStorage.js (ISO/template upload with progress,
   `POST /api2/json/nodes/{node}/storage/{storage}/upload`).
3. **Navigation / downloads** (browser requests without JS headers):
   - `Proxmox.Utils.downloadAsFile(url)` (anchor click): task log download (pwt:window/TaskViewer.js,
     pwt:node/Tasks.js), file restore (pwt:window/FileBrowser.js builds an absolute URL from
     `location.origin`).
   - SPICE: `PVE.Utils.openSpiceViewer` POSTs `…/spiceproxy` (Ajax) and downloads a generated `.vv`.
   - Console popups: `PVE.Utils.openVNCViewer` and `Proxmox.Utils.openXtermJsViewer` open
     `'?' + query` (relative to `/`); the embedded console (`PVE.noVncConsole`, pm:VNCConsole.js) loads
     `'/?' + query` into an `Ext.ux.IFrame`.
   - Help: `Proxmox.Utils.get_help_link` → `location.origin + /pve-docs/…` (works as is).
4. **Console pages** (no ExtJS): noVNC `app.js` (`PVEUI`) and xterm.js `util.js`/`main.js` use raw
   XHR to `"/api2/json" + url`, send `CSRFPreventionToken` from `PVE.CSRFPreventionToken`, and build
   the WebSocket URL from `location.hostname`/`port` + `/api2/json/…/vncwebsocket?port&vncticket`.
   xterm.js authenticates the terminal with `${PVE.UserName}:${ticket}\n`. On a migrated guest both
   navigate to `'?' + params` built from scratch (only console/vmid/node/…; a query-string cluster would
   be lost). noVNC already supports PDM-style `remote`/`remote-type` parameters (not ours to use).
5. **No `fetch`, no `WebSocket` in the main UI.**

## Per-cluster state the stock code reads (globals and singletons)

| Global | Set by | Readers |
|---|---|---|
| `PVE.data.ResourceStore` (singleton `UpdateStore`, `/api2/json/cluster/resources`, 3 s) | pm:data/ResourceStore.js | 40 places: tree, search, selectors (`getNodes`, `guestName`, `findVMID`, `storageIsShared`, `getNodeById`) |
| `Proxmox.UserName` | `setAuthData` | 49 places (user menus, permissions, TFA, password) |
| `Proxmox.NodeName` | index page | 26 places: storage wizards (scan node), `/nodes/{NodeName}/version`, `ComboBoxSetStoreNode` default, ACME |
| `PVE.ClusterName` | `updateLoginData` (`clustername` from the ticket answer) | tree root text "Datacenter (<name>)", CmdMenu title, PBS edit, TFA issuer |
| `GuiCap` (state provider key; `cap` of the ticket answer) | `updateLoginData` | 43 `sp.get('GuiCap')` / `Ext.state.Manager.get('GuiCap')` |
| `PVE.UIOptions` (singleton: `options`, `tagList`, `tagOverrides`, `serverTimeOffset`) | `/cluster/options` | 60 places |
| `PVE.VersionInfo` | `/nodes/{NodeName}/version` every 2 min | header, ClusterEdit join check |
| `Proxmox.LoggedOut`, `Proxmox.CSRFPreventionToken` | `setAuthData` | `authOK`, beforerequest hook |
| `PVE.curSelectedNode` | tree selection | `NodeSelector` preferred value |
| `PVE.Utils.silenceAuthFailures` | cluster join | workspace 401 handler |

`Proxmox.Utils.authOK()` (cookie `PVEAuthCookie` present and not `PVE:tfa!`, and `UserName` set) gates
`UpdateStore` polling (pwt:data/UpdateStore.js), the ticket renewal task and the version task.

## Login, renewal, 401

- `PVE.Workspace.initComponent`: `requestexception` with status 401 counts up; after 6 it calls
  `showLogin()` (global logout: clears cookie, `GuiCap`, user name, tree, content).
- Renewal: `Ext.TaskManager` every 15 min POSTs `/api2/json/access/ticket` with `password: <ticket
  cookie>`.
- `PVE.window.LoginWindow` (pm:window/LoginWindow.js): form posts `/api2/extjs/access/ticket` with
  `username, password, realm, new-format=1`; a ticket starting with `PVE:!tfa!` carries the challenge
  JSON (URL-encoded) after `!tfa!`, and `Proxmox.window.TfaLoginWindow` (pwt:window/TfaWindow.js)
  finishes with `POST /api2/extjs/access/ticket` `{username, 'tfa-challenge': ticket, password:
  'totp:…' | 'recovery:…' | 'webauthn:{json}' | 'yubico:…' | 'u2f:{json}'}`. Old-style `NeedTFA` +
  `/access/tfa` is legacy (not used with `new-format`).
- OpenID: `POST /api2/extjs/access/openid/auth-url {realm, redirect-url: location.origin}`, deeplink in
  `sessionStorage['openid-deeplink']`, browser goes to the provider, returns to `origin?state&code`; the
  login window's `show` handler posts `/api2/extjs/access/openid/login {state, code, redirect-url}`.
- Realm list: `pmxRealmComboBox` loads `/api2/json/access/domains` (no auth needed).
- Success data used: `username`, `cap`, `clustername`, `ticket`, `CSRFPreventionToken`; after login
  `checked_command` shows the subscription notice (`/nodes/localhost/subscription`).
- Consent text: shown by the login window when `Proxmox.ConsentText` is set.

## Resource tree (pm:tree/ResourceTree.js) and views

- One `Ext.data.TreeStore` with root `{id: 'root', text: 'Datacenter'}`; the renderer appends
  ` (${PVE.ClusterName})` to the root. `updateTree()` diffs `PVE.data.ResourceStore` against a
  `dataIndex` (by record ID), groups by `viewFilter.groups` (pm:form/ViewSelector.js: server = node,
  folder = type, pool = pool, tag = tags with `itemMap` duplicating guests per tag, IDs `qemu/100-tag`).
- Selection → `PVE.StdWorkspace` maps `data.type` to the content class (`root` → `PVE.dc.Config`,
  `node`, `qemu`, `lxc`, `storage`, `sdn`, `network`, `pool`, `tag`) and passes `pveSelNode`.
- State: the selected ID is `rid` in the URL hash (`PVE.StateProvider`, `#v1:…`); tabs per type in
  `nodetab`, `kvmtab`, … Other state goes to `localStorage` (`Ext.state.LocalStorageProvider`, prefix
  `ext-`).
- `selectById(id)` is called with stock IDs from many places (search, resource grids, pool members,
  image view, SAN).
- Context menu `PVE.Utils.createCmdMenu`, double-click `PVE.Utils.openTreeConsole`.

## Bottom panel

`PVE.panel.StatusPanel` holds `PVE.dc.Tasks` (`UpdateStore` on `/api2/json/cluster/tasks` + `DiffStore`)
and `PVE.dc.Log` (`/api2/json/cluster/log`, model `proxmox-cluster-log`, ID `uid:node`). Opening a task
creates `Proxmox.window.TaskViewer` with the UPID (node from the UPID).

## Consoles

- Main UI: see request paths 3. Console page templates `novnc/index.html.tpl` and
  `xtermjs/index.html.tpl` use only `[% nodename %]`, `[% username %]`, `[% token %]` (no logic).
- Their WebSocket and XHR URLs are absolute (`/api2/json/…`) and built from `location`.

## Theme and language

Cookies `PVEThemeCookie` and `PVELangCookie` set by `Proxmox.window.ThemeEditWindow` /
`LanguageEditWindow` (and the login window's language field), then `location.reload()`. The index page
reads them. Works through the hub unchanged as long as the hub renders the index the same way.

---

## Design consequences

1. **Cluster in the URL path for console pages:** `/c/<cluster>/?console=…`. Relative `'?' + params`
   navigations in the console pages then keep the cluster; a small script injected into the rendered
   template rewrites absolute `/api2/` XHR and WebSocket URLs to `/c/<cluster>/api2/` (cluster from
   `location.pathname`). Upstream console files stay untouched.
2. **Login through the stock windows, intercepted by the hub:** the hub answers
   `POST /c/<cluster>/api2/{extjs,json}/access/ticket` and `…/access/openid/{auth-url,login}` itself
   (its own endpoints mounted on those paths, not the proxy): it performs the PVE login, keeps ticket +
   CSRF token encrypted, and answers in PVE's shape **without** `ticket` and `CSRFPreventionToken`
   (`username`, `cap`, `clustername`). For a second factor it answers with a placeholder ticket
   `PVE:!tfa!<challenge>` (challenge only, no signature) so the stock TFA window works; the real
   half-ticket stays on the hub, and the hub ignores the browser's `tfa-challenge`. `GET
   …/access/domains` passes through without credentials. So `LoginWindow` and `TfaLoginWindow` need no
   logic override, only the cluster context. This replaces the plan's separate
   `/hub/api/clusters/{id}/login` JSON endpoints for the UI.
3. **Context-aware globals instead of swapping:** the per-cluster globals become property getters
   (`Object.defineProperty`) that return the value of the *current context cluster*: the dispatch
   context (rule 4) if set, else the active cluster. The same context decides request attribution, so
   one mechanism covers both. `PVE.data.ResourceStore` and `PVE.UIOptions` return per-cluster
   instances (created from the singletons' classes, `instance.self`).
4. **Callbacks carry their cluster:** the request layer wraps `success`/`failure`/`callback` of every
   request so they run in the request's cluster context; component handlers/listeners run in the
   component's cluster (rule 3/4). Promise continuations after `await` lose the context (fallback rule
   5 applies and is logged in debug builds).

## Override list

Phase 1 (one cluster, identical to stock; "cluster" is the single configured one, but every item is
written for N clusters from the start):

| # | Target | Change | Risk |
|---|---|---|---|
| O1 | `Ext.data.Connection.request` | rewrite `/api2/<fmt>/…` → `/c/<cluster>/api2/<fmt>/…`; add the hub CSRF header on writes; wrap callbacks in the request's cluster context | central; must not double-prefix (`/c/…` URLs untouched) |
| O2 | `XMLHttpRequest.prototype.open` | same rewrite for raw XHR (upload window) using the dispatch context | runs for Ext too: idempotent |
| O3 | `Proxmox.Utils.downloadAsFile`, `Proxmox.window.FileBrowser` controller `buildUrl` | prefix download URLs | FileBrowser builds absolute URLs from `location.origin` |
| O4 | `PVE.Utils.openVNCViewer`, `Proxmox.Utils.openXtermJsViewer`, `Ext.ux.IFrame.load` (console URLs `/?console=`) | open `/c/<cluster>/?…` | SPICE stays direct to the node (v1) |
| O5 | `Proxmox.Utils.setAuthData`, `authOK`, `authClear` | per-cluster login state, no cookies, no `ProxmoxUser` token in localStorage | `authOK` gates polling |
| O6 | `PVE.Workspace` 401 handler, ticket renewal task, `showLogin` | per cluster: 401/`pve_login_required` marks only that cluster logged out and shows its login window; renewal removed (hub renews), caps refreshed from the hub (see below) | stock re-login after 6×401 |
| O7 | `Ext.Ajax beforerequest` hook | do not send `CSRFPreventionToken`/`Authorization` (hub strips them anyway) | harmless either way |
| O8 | Index page + console pages (hub-rendered) | as described above | template drift on upgrades: render test per page |
| O9 | Hub error envelopes (`{error: {code, message, fields}}`) on `/c/…` | shown as PVE errors: response converted on the client in O1 into PVE's `/api2/extjs` shape (`success:0, message, errors`) or HTTP status text for `/api2/json` | only hub-generated errors; PVE answers untouched |
| O10 | Branding | `proxmoxLogoSvg` header item → text "PVE Multicluster"; `PVE.Workspace.title`, login window title "PVE Multicluster Login" (cluster name added), page `<title>`, favicon | D2 |
| O11 | Hub login window (new class, stock look) + first-run setup | before the workspace starts | new code |

Caps refresh: the stock UI gets `cap` only from the ticket answer and refreshes it every 15 min through
renewal. The hub keeps the latest `cap` from its own renewals and the UI reads it from the hub session
(`GET /hub/api/session` clusters[].cap) every 15 min instead.

Phase 2 (multi-cluster core):

| # | Target | Change | Risk |
|---|---|---|---|
| O20 | `MC` registry + context (`MC.withCluster(id, fn)`, `MC.contextId()`; `web/mc/core.js`, `context.js`) | dispatch context stack; component cluster stamped in `Ext.Component` constructor (from `pveSelNode`, owner chain, or current context) | components created inside callbacks |
| O21 | getters for `PVE.data.ResourceStore`, `Proxmox.UserName`, `Proxmox.NodeName`, `PVE.ClusterName`, `PVE.VersionInfo`, `PVE.UIOptions`, `PVE.curSelectedNode`, `Proxmox.LoggedOut`; `PVE.StateProvider.get/set('GuiCap')` per cluster | context-aware globals | stock code assigning them (setAuthData, Workspace) goes through setters into the context cluster |
| O22 | `Ext.util.Observable` event firing / `Ext.button.Button` handler / menu item handler / `Ext.app.ViewController` method calls | run in the component's cluster | performance of wrapping `fireEvent` |
| O23 | `Ext.data.proxy.Server` | stamp cluster at construction; requests use it | stores created in one cluster and reused? (selectors are per window) |
| O24 | `PVE.tree.ResourceTree` (replaced `initComponent`, `web/mc/tree.js`) | hidden super-root, one "Datacenter" root per cluster (ID `root` inside its cluster, prefixed in the tree store as `<cluster>|root`, `<cluster>|qemu/100`), the stock `updateTree` logic per cluster; not-logged-in / unreachable states; `selectById` resolves unprefixed IDs in the context cluster | largest override; keep it close to upstream code for rebases |
| O25 | `PVE.StdWorkspace` selection handler (`web/mc/workspace.js`) | sets active cluster, `pveSelNode` keeps stock `data` (ID unprefixed in a copy?) | content classes read `pveSelNode.data.*` |
| O26 | `PVE.StateProvider` | `rid` carries the cluster (`<cluster>|<id>`) | old hashes without cluster → first cluster |
| O27 | Non-modal windows | audited 9.3.1: only the permission view window (`PVE.dc.PermissionView`, pwt `Proxmox.PermissionView`) is non-modal; every window carries the cluster it was opened in (O20), so it keeps requesting from its cluster after a switch; nothing is closed on a switch | new non-modal windows in later versions (re-run the audit on upgrades) |
| O28 | `PVE.Workspace` logout menu | "Logout" (this datacenter) and "Sign out of hub" | |
| O29 | `PVE.dc.Tasks`, `PVE.dc.Log` (replaced `initComponent`, `web/mc/global.js`) | stock code with a merged per-cluster store, Datacenter column; tasks open in their cluster | stock column changes on upgrades |
| O30 | `PVE.form.GlobalSearchField` (`grid` config, `loadValues`, `selectAndHide`) | results from every cluster's resource store, Datacenter column, picks and context menus in the result's cluster | |
| O31 | `Ext.data.StoreManager.lookup('pve-cluster-tasks')` | the context cluster's task store (`PVE.window.GuestStop`) | other store-ID lookups on upgrades |

Phase 3 (global parts): `PVE.dc.Tasks`, `PVE.dc.Log` (merged stores + Datacenter column),
`PVE.form.GlobalSearchField` (store over all clusters, Datacenter column, select in the right root),
`PVE.StdWorkspace` header (version per active cluster, Create VM/CT enabled per active cluster's caps),
subscription notice per cluster after its login (`checked_command` in that cluster's context).

## Risks found in the study

- **Everything is synchronous-context-dependent:** stock code reads globals deep inside handlers;
  context getters make that work, but `await` continuations (e.g. `PVE.UIOptions.updateTokenPolicy`,
  `LoginWindow.onLogon`, TFA windows) lose the context. Mitigation: modal windows stamp their cluster,
  and while a modal window of cluster X is open the fallback (active cluster) is X anyway, because the
  tree cannot change selection under a modal.
- `Proxmox.NodeName` must be a node of that cluster: the hub reports the node it talks to (from
  `/cluster/status` `local` flag of its connection); `localhost` paths work on any node.
- `PVE.UIOptions.updateTagSettings` calls `Ext.ComponentQuery.query('pveResourceTree')[0].setUserCls`
  (tag style class on the whole tree): with several clusters the tag style is per cluster, so the
  multi-root tree applies it per subtree (CSS class on rows), not on the panel.
- The stock UI treats `/cluster/resources` IDs as unique; across clusters they are not (`qemu/100`,
  `node/pve1`), hence tree-internal prefixes only.
- Upgrades: overrides of `initComponent` (tree) and inline handlers are the brittle part; keep them
  small and diffable against upstream, and test each against the pinned version (Phase 6 procedure).

## Version spread (checked 2026-12-02)

The bundled UI (9.3.1) against a cluster reporting 9.1 (mock `--version 9.1`; walk of 137 tabs,
`e2e/real/walk.spec.ts` with `REAL_COLLECT=1`): two views added after 9.1 show PVE's "not
implemented" error, everything else works:
- Datacenter → CPU Types (`GET /cluster/qemu/custom-cpu-models`)
- Node → Updates → History (`GET /nodes/{node}/apt/history`)

This rests on the mock's imitation of 9.1; check against a real older 9.x node when one is at
hand. Hiding views per cluster version is not done (a version map to maintain for every release).
