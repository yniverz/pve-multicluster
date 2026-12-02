#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Builds the corresponding source of a release (AGPL-3.0 section 6/13), attached to every release:
#   dist/pve-multicluster-<version>-source.tar.gz
# containing
#   pve-multicluster-<version>/            this repository at <ref> (default HEAD)
#   pve-multicluster-<version>/vendor/     the Go modules the build uses (go mod vendor)
#   pve-multicluster-<version>/upstream-sources/<package>/
#                                          the source of every bundled upstream package at the
#                                          pinned commit / Debian source version (upstream/lock.json)
#
#   sh scripts/source-bundle.sh <version> [<git ref>]
set -eu
cd "$(dirname "$0")/.."
version=${1:?usage: sh scripts/source-bundle.sh <version> [<git ref>]}
ref=${2:-HEAD}
name=pve-multicluster-$version

python3 -I scripts/upstream-fetch.py --sources

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive --format=tar --prefix="$name/" "$ref" | tar -x -C "$work"
(cd "$work/$name" && go mod vendor)
mkdir -p "$work/$name/upstream-sources"
for dir in upstream/.cache/src/*/; do
	pkg=$(basename "$dir")
	mkdir -p "$work/$name/upstream-sources/$pkg"
	# the checkout at the pinned commit (with submodules), without git metadata
	tar -C "$dir" --exclude .git -cf - . | tar -x -C "$work/$name/upstream-sources/$pkg"
done
cat >"$work/$name/upstream-sources/README" <<EOF
Sources of the upstream packages bundled in PVE MultiCluster $version, at the versions pinned in
upstream/lock.json (git commit or Debian source version per package). Their licences are in each
package's debian/copyright and in THIRD_PARTY_NOTICES.md.
EOF

mkdir -p dist
tar -C "$work" -czf "dist/$name-source.tar.gz" "$name"
echo "dist/$name-source.tar.gz ($(du -h "dist/$name-source.tar.gz" | cut -f1))"
