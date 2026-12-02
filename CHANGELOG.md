# Changelog

## v0.1.2 (2026-12-02)

- New logo: an orange hub with four clusters around it (favicon, header, README); the product
  name is now spelled "PVE MultiCluster", with an orange M and C in the header.

## v0.1.1 (2026-12-02)

- Container image published for every release: `ghcr.io/yniverz/pve-multicluster:<version>` and
  `:latest` (linux/amd64, linux/arm64); v0.1.0 was published afterwards from its tag.
- Container image: `/data` belongs to the image's user (65532). A new named volume was root-owned
  before, and the hub stopped at start with `chmod /data: operation not permitted`.

## v0.1.0 (2026-12-02)

First release. The stock Proxmox VE 9.3.1 web interface for several clusters at once, served by
one binary (the hub).

**Multi-cluster interface**
- One "Datacenter (<name>)" root per connected cluster in the resource tree (all four views),
  each with its own login (stock login window: password, TFA, WebAuthn, OpenID realms), logout,
  session expiry, "not logged in" and "not reachable" states, and optional consent text.
- Every request goes to the cluster of the object it is about; windows, wizards and consoles
  keep their cluster. A request the interface cannot attribute while a window of another
  datacenter is open is refused.
- Task list and cluster log merge all datacenters (Datacenter column); the header search finds
  objects in every datacenter; the header shows the active datacenter's user and version.
- Reload returns to the same object in the same datacenter.

**Hub**
- PVE tickets and API tokens stay on the hub, encrypted at rest; the browser never sees them.
- Node TLS pinned by fingerprint or verified by the system roots; failover across a cluster's
  nodes.
- Hub sign-in by password, OpenID Connect or a trusted reverse proxy; hub users, datacenters,
  settings and an audit log in the Hub Administration window (stock look).
- The upstream UI files are pinned by hash and verified at every start; they are never changed.

**Packaging**
- Single static binary with the UI embedded (Linux and macOS, amd64 and arm64), container image
  (`Dockerfile`, distroless), compose example with a reverse proxy, `docs/deploy.md`.
- AGPL-3.0-or-later; the hub links to its source; the release carries the corresponding source
  (`pve-multicluster-0.1.0-source.tar.gz`, including the upstream packages' sources).

**Known limits**
- Supported: Proxmox VE 9.x. The bundled UI is 9.3.1; against older 9.x clusters, views added
  later show PVE's "not implemented" error (checked against a 9.1 imitation: CPU Types, APT
  history).
- SPICE connects the client directly to the node (port 3128), as stock does.
- Node failover was tested with mock clusters.
