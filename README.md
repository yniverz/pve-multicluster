# <img src="web/mc/favicon.svg" width="40" height="40" alt="" align="top"> PVE MultiCluster

**The stock Proxmox VE web interface for several clusters at once.** The resource tree gets one
**Datacenter (&lt;name&gt;)** root per connected cluster, and everything under a root works exactly as if
you were logged in to that cluster. A single Go binary, the hub, serves the interface and proxies
each cluster's API.

- **All clusters in one interface:** VMs, containers, storage, consoles, wizards and edit windows of
  every cluster side by side, in the look and behaviour you already know (the PVE 9.3.1 UI, unchanged).
- **Merged views:** the task list and cluster log combine all datacenters (with a Datacenter column),
  and the header search finds objects in every datacenter.
- **PVE decides:** each cluster keeps its own login (stock login window: realms, TFA, WebAuthn, OpenID)
  and its own permissions; the hub never re-implements or overrides them.
- **Secrets stay on the hub:** PVE tickets, CSRF tokens and API tokens are kept server-side, encrypted
  at rest, and never reach the browser. Node TLS is pinned by fingerprint or checked against the
  system roots, with failover across a cluster's nodes.
- **Requests never go to the wrong cluster:** every API call is attributed to exactly one cluster;
  when the interface cannot tell, it refuses.
- **Easy to run:** one static binary with the UI embedded, or a container image; hub users (password,
  OpenID Connect or trusted reverse proxy), datacenters and an audit log in a Hub Administration
  window in the stock style.

<img src="docs/images/datacenters.png" width="360" alt="The resource tree with two datacenters, Lab and Branch, each with its nodes pve1, pve2 and pve3 (collapsed) and the pools lab and prod">

![The resource tree with two Datacenter roots, "Lab" and "Branch"; a VM of the Branch datacenter is open, and the task list below shows tasks of both datacenters with a Datacenter column](docs/images/overview.png)

![The header search for "web" lists matching VMs and containers from both datacenters, each row with its Datacenter](docs/images/search.png)

![The Hub Administration window with the tabs Datacenters, Users, Settings and Audit log, listing the datacenters Lab and Branch with their node URLs, PVE version and the current login](docs/images/hub-admin.png)

<sub>Screenshots taken with the built-in mock clusters (`cmd/pve-mock`), not a real installation.</sub>

**Status:** v0.1.2 ([releases](https://github.com/yniverz/pve-multicluster/releases),
`CHANGELOG.md`). Supported: Proxmox VE 9.x; the bundled interface is 9.3.1 (against older 9.x
clusters, views added later show PVE's "not implemented" error).

## How it works

- The stock web interface files (pve-manager, proxmox-widget-toolkit, Ext JS, translations, noVNC,
  xterm.js, docs) are taken unchanged from Proxmox VE's public Debian packages, pinned by hash and
  verified at every start.
- All changes live in this project's own files, loaded after the stock ones (`web/mc/`).
- You sign in to the hub first; opening a datacenter you are not logged in to shows the stock PVE
  login window for that cluster. The hub keeps the PVE ticket server-side, encrypted; the browser
  never sees it.
- The hub proxies each cluster's API under `/c/<cluster>/` without rewriting request or response
  bodies; noVNC and xterm.js consoles go through the hub as well. SPICE connects the client directly
  to the node (port 3128), as stock does.

Design decisions and their reasons: `docs/PLAN.md`; security review: `docs/security.md`.

## Deploy

One binary with the UI embedded (release archives, or `go build -tags embedui`) or the container
image `ghcr.io/yniverz/pve-multicluster` (`deploy/compose.yaml` with a reverse proxy). Read
`docs/deploy.md` (TLS, `--public-url`, reverse proxy requirements, backups and upgrades). Hub sign-in
by OpenID Connect or a trusted proxy: `docs/sso.md`. New Proxmox VE releases: `docs/upstream-update.md`.

Datacenters, hub users and settings are managed in **User menu → Hub Administration**.

## Quick start (development)

Requirements: Go (see `go.mod`), Python 3.14+ (upstream fetch), Node.js (end-to-end tests).

```bash
python3 -I scripts/upstream-fetch.py
```

```bash
sh scripts/dev-restart.sh all
```

```bash
sh scripts/dev-setup.sh
```

Then open http://localhost:18080, sign in to the hub as `admin` / `dev password 1`, and log in to
the mock datacenters "Branch" and "Lab" (two mocks of the same scenario) as `root@pam` / `mockpass`.
The hub runs with `--insecure-dev` (plain HTTP, loopback only) and serves `web/mc` from disk.

Tests: `go test -race ./...`, `node --test 'web/test/*.test.js'`, and in `e2e/` after
`npm install`: `npx playwright test`.

## Licence and disclaimer

AGPL-3.0-or-later (see `LICENSE`). The running hub links to its source. Bundled third-party files and
their licences are listed in `THIRD_PARTY_NOTICES.md`.

This project is not affiliated with or endorsed by Proxmox Server Solutions GmbH. Proxmox and Proxmox
VE are trademarks of Proxmox Server Solutions GmbH; "PVE" is used only to say what this software works
with.
