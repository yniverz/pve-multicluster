#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Builds the files of a release into dist/:
#   pve-multicluster-<version>-<os>-<arch>.tar.gz   the binary (UI embedded) with LICENSE, notices,
#                                                   README and docs/deploy.md
#   pve-multicluster-<version>-source.tar.gz        the corresponding source (scripts/source-bundle.sh)
#   SHA256SUMS
#
#   sh scripts/release.sh <version>      (from a clean checkout of the tag)
set -eu
cd "$(dirname "$0")/.."
version=${1:?usage: sh scripts/release.sh <version>}
if [ -n "$(git status --porcelain)" ]; then
	echo "release: the working tree is not clean" >&2
	exit 1
fi
python3 -I scripts/upstream-fetch.py
rm -rf dist
mkdir -p dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
	os=${target%/*}
	arch=${target#*/}
	name=pve-multicluster-$version-$os-$arch
	mkdir -p "dist/$name"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -tags embedui -trimpath \
		-ldflags "-s -w -X main.version=$version" -o "dist/$name/pve-multicluster" ./cmd/pve-multicluster
	cp LICENSE README.md THIRD_PARTY_NOTICES.md THIRD_PARTY_NOTICES_GO.md "dist/$name/"
	cp docs/deploy.md "dist/$name/DEPLOY.md"
	tar -C dist -czf "dist/$name.tar.gz" "$name"
	rm -rf "dist/${name:?}"
done
sh scripts/source-bundle.sh "$version"
(cd dist && shasum -a 256 *.tar.gz >SHA256SUMS)
ls -l dist
