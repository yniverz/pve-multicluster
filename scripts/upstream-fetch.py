#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fetch the pinned upstream packages and extract the files the hub serves.

Usage (from the repository root):

    python3 -I scripts/upstream-fetch.py              # download (cached), verify, extract, compare with manifest
    python3 -I scripts/upstream-fetch.py --sources    # also fetch the matching sources (git / Debian source files)
    python3 -I scripts/upstream-fetch.py --check      # no network: compare upstream/.cache/dist with the manifest
    python3 -I scripts/upstream-fetch.py --write-manifest   # after changing upstream/lock.json

Everything lands in upstream/.cache/ (git-ignored):
    debs/   the downloaded .deb files (verified by the SHA-256 in upstream/lock.json)
    dist/   the extracted files, laid out as the lock's "extract" maps say
    src/    sources: one git checkout per package at the pinned commit, or Debian source files

upstream/manifest.sha256 (committed) lists every file in dist/ with its SHA-256. Without
--write-manifest the run fails when the extracted files differ from it, so a build can never ship
upstream files other than the pinned ones. Stdlib only (Python 3.14+ for zstd).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import posixpath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "upstream" / "lock.json"
MANIFEST = ROOT / "upstream" / "manifest.sha256"
CACHE = ROOT / "upstream" / ".cache"
DEBS = CACHE / "debs"
DIST = CACHE / "dist"
SRC = CACHE / "src"

USER_AGENT = "pve-multicluster-upstream-fetch/1"


def die(msg: str) -> None:
    print(f"upstream-fetch: {msg}", file=sys.stderr)
    sys.exit(1)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: Path, sha256: str) -> None:
    """Download url to dest unless a file with the right hash is already there."""
    if dest.exists() and sha256_file(dest) == sha256:
        return
    if not url.startswith("https://"):
        die(f"refusing non-https URL {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    print(f"  downloading {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
        shutil.copyfileobj(resp, out, 1 << 20)
    got = sha256_file(tmp)
    if got != sha256:
        tmp.unlink()
        die(f"SHA-256 mismatch for {url}: expected {sha256}, got {got}")
    tmp.replace(dest)


def ar_members(data: bytes) -> dict[str, bytes]:
    """Parse a Debian .deb (ar archive) into {member name: content}."""
    if not data.startswith(b"!<arch>\n"):
        die("not an ar archive")
    pos, out = 8, {}
    while pos < len(data):
        hdr = data[pos : pos + 60]
        if len(hdr) < 60 or hdr[58:60] != b"`\n":
            die("corrupt ar header")
        name = hdr[0:16].decode().strip().rstrip("/")
        size = int(hdr[48:58].decode().strip())
        pos += 60
        out[name] = data[pos : pos + size]
        pos += size + (size & 1)
    return out


def norm(path: str) -> str:
    """Normalise a tar member path to 'usr/share/...' (no leading ./ or /)."""
    while path.startswith("./"):
        path = path[2:]
    p = posixpath.normpath(path.lstrip("/")) if path else ""
    if p in (".", ""):
        return ""
    if p.startswith("../") or p == "..":
        die(f"unsafe path in archive: {path}")
    return p


class DataTar:
    """Random access to a .deb's data.tar, with symlinks resolved inside the archive."""

    def __init__(self, deb: Path):
        members = ar_members(deb.read_bytes())
        name = next((n for n in members if n.startswith("data.tar")), None)
        if name is None:
            die(f"{deb.name}: no data.tar")
        mode = {"data.tar.xz": "r:xz", "data.tar.zst": "r:zst", "data.tar.gz": "r:gz", "data.tar": "r:"}.get(name)
        if mode is None:
            die(f"{deb.name}: unsupported {name}")
        self.tar = tarfile.open(fileobj=io.BytesIO(members[name]), mode=mode)
        self.entries: dict[str, tarfile.TarInfo] = {}
        for m in self.tar.getmembers():
            p = norm(m.name)
            if p:
                self.entries[p] = m

    def resolve(self, path: str, depth: int = 0) -> str:
        """Follow symlinks in every component of path (within the archive)."""
        if depth > 40:
            die(f"symlink loop at {path}")
        parts = path.split("/")
        cur = ""
        for i, part in enumerate(parts):
            cur = f"{cur}/{part}" if cur else part
            m = self.entries.get(cur)
            if m is not None and m.issym():
                target = m.linkname
                if target.startswith("/"):
                    base = norm(target)
                else:
                    base = norm(posixpath.join(posixpath.dirname(cur), target))
                rest = "/".join(parts[i + 1 :])
                return self.resolve(f"{base}/{rest}" if rest else base, depth + 1)
        return cur

    def read(self, path: str) -> bytes:
        real = self.resolve(path)
        m = self.entries.get(real)
        if m is None or not m.isfile():
            die(f"{path} (-> {real}) is not a file in the package")
        f = self.tar.extractfile(m)
        assert f is not None
        return f.read()

    def files_under(self, prefix: str) -> list[str]:
        """Archive paths (as listed, not resolved) of files and symlinks-to-files under prefix."""
        real_prefix = self.resolve(prefix.rstrip("/")) + "/"
        out = []
        for p, m in self.entries.items():
            if not p.startswith(real_prefix):
                continue
            if m.isfile():
                out.append(p)
            elif m.issym():
                tgt = self.entries.get(self.resolve(p))
                if tgt is not None and tgt.isfile():
                    out.append(p)
        return sorted(p[len(real_prefix) :] for p in out)


def extract(pkg: dict, deb: Path, dist: Path) -> int:
    tar = DataTar(deb)
    count = 0
    for src, dst in pkg["extract"].items():
        if src.endswith("/"):
            rels = tar.files_under(src)
            if not rels:
                die(f"{pkg['name']}: nothing under {src}")
            real_prefix = tar.resolve(src.rstrip("/")) + "/"
            for rel in rels:
                write(dist / dst / rel, tar.read(real_prefix + rel))
                count += 1
        else:
            write(dist / dst, tar.read(src))
            count += 1
    return count


def write(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    dest.chmod(0o644)


def manifest_of(dist: Path) -> list[str]:
    lines = []
    for p in sorted(dist.rglob("*")):
        if p.is_file():
            lines.append(f"{sha256_file(p)}  {p.relative_to(dist).as_posix()}")
    return lines


def compare_manifest(lines: list[str]) -> None:
    if not MANIFEST.exists():
        die("upstream/manifest.sha256 is missing; run with --write-manifest after reviewing the lock")
    want = MANIFEST.read_text().splitlines()
    if want != lines:
        a, b = set(want), set(lines)
        for line in sorted(a - b)[:20]:
            print(f"  expected: {line}", file=sys.stderr)
        for line in sorted(b - a)[:20]:
            print(f"  found:    {line}", file=sys.stderr)
        die("extracted upstream files differ from upstream/manifest.sha256")


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def fetch_source(pkg: dict) -> None:
    src = pkg["source"]
    dest = SRC / pkg["name"]
    if "git" in src:
        commit = src["commit"]
        if not (dest / ".git").exists():
            print(f"  cloning {src['git']}")
            git("clone", "--quiet", "--no-checkout", src["git"], str(dest))
        try:
            git("cat-file", "-e", f"{commit}^{{commit}}", cwd=dest)
        except subprocess.CalledProcessError:
            git("fetch", "--quiet", "origin", cwd=dest)
        git("-c", "advice.detachedHead=false", "checkout", "--quiet", "--force", commit, cwd=dest)
        if src.get("submodules"):
            git("submodule", "update", "--quiet", "--init", "--recursive", cwd=dest)
        head = git("rev-parse", "HEAD", cwd=dest).strip()
        if head != commit:
            die(f"{pkg['name']}: checkout is at {head}, expected {commit}")
    for f in src.get("files", []):
        download(f["url"], dest / posixpath.basename(f["url"]), f["sha256"])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="only compare upstream/.cache/dist with the manifest")
    ap.add_argument("--sources", action="store_true", help="also fetch the pinned sources into upstream/.cache/src")
    ap.add_argument("--write-manifest", action="store_true", help="write upstream/manifest.sha256 from this extraction")
    args = ap.parse_args()

    lock = json.loads(LOCK.read_text())

    if args.check:
        if not DIST.is_dir():
            die("upstream/.cache/dist is missing; run scripts/upstream-fetch.py")
        compare_manifest(manifest_of(DIST))
        print("upstream files match the manifest")
        return

    CACHE.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="dist.", dir=CACHE))
    try:
        for pkg in lock["packages"]:
            deb = DEBS / posixpath.basename(pkg["url"])
            download(pkg["url"], deb, pkg["sha256"])
            n = extract(pkg, deb, tmp)
            print(f"{pkg['name']} {pkg['version']}: {n} files")
        lines = manifest_of(tmp)
        if args.write_manifest:
            MANIFEST.write_text("\n".join(lines) + "\n")
            print(f"wrote {MANIFEST.relative_to(ROOT)} ({len(lines)} files)")
        else:
            compare_manifest(lines)
        if DIST.exists():
            shutil.rmtree(DIST)
        tmp.rename(DIST)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)

    if args.sources:
        for pkg in lock["packages"]:
            fetch_source(pkg)
            print(f"source {pkg['name']}: ok")


if __name__ == "__main__":
    main()
