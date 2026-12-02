// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build embedui

package upstream

import (
	"embed"
	"io/fs"
)

//go:embed all:.cache/dist
var dist embed.FS

func init() {
	sub, err := fs.Sub(dist, ".cache/dist")
	if err != nil {
		panic(err)
	}
	Dist = sub
}
