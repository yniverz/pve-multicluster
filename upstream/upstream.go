// SPDX-License-Identifier: AGPL-3.0-or-later

// Package upstream holds the pinned upstream web UI files: the manifest (always embedded) and,
// with the build tag embedui, the extracted files themselves (upstream/.cache/dist, filled by
// scripts/upstream-fetch.py).
package upstream

import (
	_ "embed"
	"io/fs"
)

// Manifest is upstream/manifest.sha256: "<sha256>  <path>" for every file of the dist tree.
//
//go:embed manifest.sha256
var Manifest []byte

// Dist is the embedded dist tree, or nil when built without the embedui tag.
var Dist fs.FS
