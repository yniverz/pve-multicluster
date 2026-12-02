# Moving to a new Proxmox VE release

The bundled UI is pinned file by file (`upstream/lock.json`, `upstream/manifest.sha256`). A new
PVE release means new pins, a review of what our overrides copy or depend on, and the full test
run. Upstream files stay byte-identical (hard rule 9): only `web/mc/` changes.

1. **Bump the lock** (dry run first):

   ```bash
   python3 -I scripts/upstream-update.py --dry-run
   ```

   ```bash
   python3 -I scripts/upstream-update.py
   ```

   It takes the newest version of every package from the Proxmox repository (or
   `--pve-manager <version>`), with URL and SHA-256 checked against the repository index, and the
   git commit "bump version to <version>" of each package's source. Debian packages
   (fonts-font-awesome) stay. Only the changed values in `upstream/lock.json` change.

2. **Fetch, verify and re-pin the files**:

   ```bash
   python3 -I scripts/upstream-fetch.py --write-manifest --sources
   ```

   `git diff --stat upstream/manifest.sha256` shows which served files changed.

3. **Review the upstream changes our overrides depend on**:

   ```bash
   python3 -I scripts/upstream-update.py --review HEAD
   ```

   For every changed package it shows the changes in the watched files (the list `WATCHED` in the
   script: the stock code that `web/mc/` copies — `tree/ResourceTree.js` → `tree.js`, `dc/Tasks.js`,
   `dc/Log.js`, `form/GlobalSearchField.js` → `global.js` — or depends on closely: `Workspace.js`,
   `UIOptions.js`, `data/ResourceStore.js`, `window/LoginWindow.js`, the widget toolkit's `Edit`,
   `UpdateStore`, `DiffStore`, `TaskViewer`, `TfaWindow`, `Utils.js`). Full diffs land in
   `upstream/.cache/review-<package>.diff`. Port every change of copied code into the override (the
   overrides name the stock file and version they follow) and update that version note.
   Also look at `docs/upstream-notes.md` (request paths, per-cluster globals): new globals or
   singletons that hold per-cluster state need an entry in `core.js`.

4. **Test**:

   ```bash
   go test -race ./... && node --test 'web/test/*.test.js'
   ```

   ```bash
   cd e2e && npx playwright test
   ```

   then the read-only walk against a real cluster of the new version, and against an older 9.x
   one for the version spread (`docs/upstream-notes.md`, "Version spread"):

   ```bash
   cd e2e && REAL_HUB=http://localhost:18081 REAL_CLUSTER=<id> REAL_HUB_USER=<user> REAL_HUB_PASS=<password> REAL_COLLECT=1 npx playwright test -c real.config.ts
   ```

   The mock (`internal/mock`) imitates PVE's API; new UI views may call paths it lacks (the walk
   shows them as 501): add them to the mock, compared with a real node.

5. **Release notes**: `README.md` (bundled version), `THIRD_PARTY_NOTICES.md` (package versions),
   the decision log if something was decided, `docs/STATUS.md`.

The procedure was tried on 2026-12-02 by moving pve-manager from 9.3.1 to 9.2.41 and back (no
newer release existed): the bump changed exactly the five pinned values, the review reported the
watched files unchanged between the two (only `lxc/Network.js` differs, which no override uses).
