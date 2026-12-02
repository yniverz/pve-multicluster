# <img src="web/mc/favicon.svg" width="40" height="40" alt="" align="top"> PVE MultiCluster

The Proxmox VE web interface, unchanged in look and behaviour, for several clusters at once: the
resource tree shows one **Datacenter** root per connected cluster, and everything under a root works
as if you were logged in to that cluster. A single Go binary (the hub) serves the interface and
proxies each cluster's API; PVE tickets stay on the hub.

**Status:** v0.1.1 ([releases](https://github.com/yniverz/pve-multicluster/releases),
`CHANGELOG.md`). Deployment: `docs/deploy.md`.

## How it works

- The stock web interface files (pve-manager, proxmox-widget-toolkit, Ext JS, translations, noVNC,
  xterm.js, docs) are taken unchanged from Proxmox VE's public Debian packages, pinned by hash.
- All changes live in this project's own files, loaded after the stock ones (`web/mc/`).
- You sign in to the hub first; opening a datacenter you are not logged in to shows the stock PVE
  login window for that cluster (realms, TFA, WebAuthn, OpenID as usual). The hub keeps the PVE ticket
  server-side, encrypted; the browser never sees it.
- Supported: Proxmox VE 9.x. The bundled interface is 9.3.1.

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
the mock datacenters "Branch" and "Lab" (two mocks of the same scenario) as `root@pam` / `mockpass`. The hub runs with `--insecure-dev` (plain
HTTP, loopback only) and serves `web/mc` from disk.

Tests: `go test -race ./...`, `node --test 'web/test/*.test.js'`, and in `e2e/` after
`npm install`: `npx playwright test`.

Datacenters, hub users and settings are managed in **User menu → Hub Administration**.

## Deploy

One binary with the UI embedded (release archives, or `go build -tags embedui`) or the container
image `ghcr.io/yniverz/pve-multicluster` (`deploy/compose.yaml` with a reverse proxy). Read `docs/deploy.md` (TLS, `--public-url`, reverse
proxy requirements, backups and upgrades). New Proxmox VE releases: `docs/upstream-update.md`.

## Licence and disclaimer

AGPL-3.0-or-later (see `LICENSE`). The running hub links to its source. Bundled third-party files and
their licences are listed in `THIRD_PARTY_NOTICES.md`.

This project is not affiliated with or endorsed by Proxmox Server Solutions GmbH. Proxmox and Proxmox
VE are trademarks of Proxmox Server Solutions GmbH; "PVE" is used only to say what this software works
with.
