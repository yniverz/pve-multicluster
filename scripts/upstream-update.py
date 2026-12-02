#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Move the pinned upstream packages to a newer Proxmox VE release (docs/upstream-update.md).

Usage (from the repository root):

    python3 -I scripts/upstream-update.py                      # newest versions in the repository
    python3 -I scripts/upstream-update.py --dry-run            # only list what would change
    python3 -I scripts/upstream-update.py --pve-manager 9.4.1  # pve-manager at that version
    python3 -I scripts/upstream-update.py --review <git ref>   # upstream changes since the lock at <ref>

Update mode rewrites upstream/lock.json: for every package from download.proxmox.com the newest
version in the repository (or the given pve-manager version), its URL and SHA-256, and the git
commit "bump version to <version>" of its source. Packages from Debian (fonts-font-awesome) stay.
It changes nothing else; run upstream-fetch.py --write-manifest --sources next.

Review mode compares the lock at <git ref> with the current one and shows, per changed package,
the upstream changes in the files our overrides copy or depend on (WATCHED): read them and adapt
web/mc/ before anything else. Stdlib only.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "upstream" / "lock.json"
SRC = ROOT / "upstream" / ".cache" / "src"
REPO = "https://download.proxmox.com/debian/pve"
SUITE = "dists/trixie/pve-no-subscription/binary-amd64/Packages.gz"
USER_AGENT = "pve-multicluster-upstream-update/1"

# Upstream files the override layer copies code from or depends on closely (docs/upstream-notes.md,
# override list). A change in any of them needs a look at the override before the release.
WATCHED = {
    "pve-manager": [
        "www/index.html.tpl",
        "www/manager6/Workspace.js",
        "www/manager6/StateProvider.js",
        "www/manager6/UIOptions.js",
        "www/manager6/data/ResourceStore.js",
        "www/manager6/tree/ResourceTree.js",
        "www/manager6/form/GlobalSearchField.js",
        "www/manager6/form/ViewSelector.js",
        "www/manager6/dc/Tasks.js",
        "www/manager6/dc/Log.js",
        "www/manager6/panel/StatusPanel.js",
        "www/manager6/window/LoginWindow.js",
        "www/manager6/window/GuestStop.js",
        "www/manager6/Utils.js",
    ],
    "proxmox-widget-toolkit": [
        "src/Utils.js",
        "src/data/UpdateStore.js",
        "src/data/DiffStore.js",
        "src/data/ProxmoxProxy.js",
        "src/window/Edit.js",
        "src/window/TaskViewer.js",
        "src/window/TfaWindow.js",
    ],
    "novnc-pve": [],  # any change: check the console page script (web/mc/console.js)
    "pve-xtermjs": [],
    "libjs-extjs": [],  # any change: run the whole e2e suite with care (overrides of Ext internals)
}


def die(msg: str) -> None:
    print(f"upstream-update: {msg}", file=sys.stderr)
    sys.exit(1)


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def git(*args: str, cwd: Path) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def version_key(v: str) -> list:
    """Debian version order, good enough for Proxmox's versions (epoch:upstream-revision)."""
    out = []
    for part in re.split(r"([0-9]+)", v):
        out.append(int(part) if part.isdigit() else part)
    return out


def packages_index() -> dict[str, list[dict]]:
    text = gzip.decompress(fetch(f"{REPO}/{SUITE}")).decode()
    out: dict[str, list[dict]] = {}
    for stanza in text.split("\n\n"):
        fields = {}
        for line in stanza.splitlines():
            if ":" in line and not line.startswith(" "):
                k, v = line.split(":", 1)
                fields[k] = v.strip()
        if "Package" in fields:
            out.setdefault(fields["Package"], []).append(fields)
    return out


def bump_commit(pkg: dict, version: str) -> str:
    """The commit "bump version to <version>" in the package's git repository."""
    dest = SRC / pkg["name"]
    if not (dest / ".git").exists():
        git("clone", "--quiet", "--no-checkout", pkg["source"]["git"], str(dest), cwd=ROOT)
    else:
        git("fetch", "--quiet", "origin", cwd=dest)
    plain = version.split(":", 1)[-1]
    for candidate in (plain, plain.rsplit("-", 1)[0]):
        found = git("log", "--all", "--format=%H", "--fixed-strings", f"--grep=bump version to {candidate}", cwd=dest).split()
        if found:
            return found[0]
    die(f"{pkg['name']}: no commit 'bump version to {plain}' in {pkg['source']['git']}")
    return ""


def update(args: argparse.Namespace) -> None:
    text = LOCK.read_text()
    lock = json.loads(text)
    index = packages_index()
    changed = []
    for pkg in lock["packages"]:
        if not pkg["url"].startswith(REPO):
            continue  # Debian packages stay at their pin
        candidates = index.get(pkg["name"], [])
        if not candidates:
            die(f"{pkg['name']}: not in {REPO}/{SUITE}")
        if pkg["name"] == "pve-manager" and args.pve_manager:
            candidates = [c for c in candidates if c["Version"] == args.pve_manager]
            if not candidates:
                die(f"pve-manager {args.pve_manager} is not in the repository")
        newest = max(candidates, key=lambda c: version_key(c["Version"]))
        if newest["Version"] == pkg["version"]:
            continue
        url = f"{REPO}/{newest['Filename']}"
        if args.dry_run:
            changed.append(f"{pkg['name']}: {pkg['version']} -> {newest['Version']} ({url})")
            continue
        data = fetch(url)
        sha = hashlib.sha256(data).hexdigest()
        if sha != newest.get("SHA256", sha):
            die(f"{pkg['name']}: SHA-256 of {url} does not match the index")
        old = pkg["version"]
        # edit the values in place: the lock's layout (one-line sources) stays, the diff is small
        text = re.sub(rf'("name": "{re.escape(pkg["name"])}",\s*"version": ")[^"]*"', rf'\g<1>{newest["Version"]}"', text, count=1)
        if pkg["name"] == "pve-manager":
            text = text.replace(f'"ui": "{old}"', f'"ui": "{newest["Version"]}"', 1)
        text = text.replace(pkg["url"], url, 1).replace(pkg["sha256"], sha, 1)
        if "git" in pkg["source"]:
            text = text.replace(pkg["source"]["commit"], bump_commit(pkg, newest["Version"]), 1)
        changed.append(f"{pkg['name']}: {old} -> {newest['Version']}")
    if not changed:
        print("all packages are at the newest version in the repository; lock unchanged")
        return
    if args.dry_run:
        print("would update (dry run, lock unchanged):\n" + "\n".join(changed))
        return
    json.loads(text)  # still valid
    LOCK.write_text(text)
    print("\n".join(changed))
    print("next: python3 -I scripts/upstream-fetch.py --write-manifest --sources, then "
          "python3 -I scripts/upstream-update.py --review HEAD (docs/upstream-update.md)")


def review(ref: str) -> None:
    old = json.loads(subprocess.run(["git", "show", f"{ref}:upstream/lock.json"], cwd=ROOT, check=True,
                                    capture_output=True, text=True).stdout)
    new = json.loads(LOCK.read_text())
    old_by = {p["name"]: p for p in old["packages"]}
    any_change = False
    for pkg in new["packages"]:
        before = old_by.get(pkg["name"])
        if not before or before["version"] == pkg["version"]:
            continue
        any_change = True
        print(f"== {pkg['name']}: {before['version']} -> {pkg['version']}")
        if pkg["name"] not in WATCHED:
            print("   not watched (no override depends on its code)")
            continue
        a, b = before["source"].get("commit"), pkg["source"].get("commit")
        dest = SRC / pkg["name"]
        if not a or not b or not (dest / ".git").exists():
            print("   sources missing: run upstream-fetch.py --sources first")
            continue
        files = WATCHED[pkg["name"]]
        if not files:
            print("   " + git("diff", "--stat", f"{a}..{b}", cwd=dest).strip().replace("\n", "\n   "))
            continue
        stat = git("diff", "--stat", f"{a}..{b}", "--", *files, cwd=dest).strip()
        print("   " + (stat.replace("\n", "\n   ") if stat else "watched files unchanged"))
        if stat:
            out = ROOT / "upstream" / ".cache" / f"review-{pkg['name']}.diff"
            out.write_text(git("diff", f"{a}..{b}", "--", *files, cwd=dest))
            print(f"   full diff: {out.relative_to(ROOT)}")
    if not any_change:
        print(f"lock unchanged since {ref}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pve-manager", help="pin pve-manager to this version instead of the newest")
    ap.add_argument("--dry-run", action="store_true", help="only list what would change")
    ap.add_argument("--review", metavar="REF", help="show upstream changes since the lock at this git ref")
    args = ap.parse_args()
    if args.review:
        review(args.review)
    else:
        update(args)


if __name__ == "__main__":
    main()
