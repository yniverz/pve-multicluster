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

## Commands

- `python3 -I scripts/upstream-fetch.py [--sources]`, `python3 -I scripts/upstream-fetch.py --check`

## Lessons (keep them true)

- Proxmox's git repositories have no release tags; the release commit is "bump version to X".
- Reading the upstream sources is allowed (fork). Read them in `upstream/.cache/src/` at the pinned
  commit, not on the internet (other versions differ).

## Working style

- Phase by phase (`docs/PLAN.md`); small verified steps with local commits. Never push.
- Tests with the code; verify in the browser; keep the browser console clean.
- Keep `docs/STATUS.md` and the plan current so a compacted session can continue.
