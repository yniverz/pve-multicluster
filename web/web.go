// SPDX-License-Identifier: AGPL-3.0-or-later

// Package web embeds this project's own browser files (web/mc): the override layer loaded after
// the stock UI, the index and console page additions, and the branding.
package web

import (
	"embed"
	"io/fs"
)

//go:embed mc
var files embed.FS

// MC returns the embedded web/mc tree.
func MC() fs.FS {
	sub, err := fs.Sub(files, "mc")
	if err != nil {
		panic(err)
	}
	return sub
}
