// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// dirMap is pveproxy's directory table (PVE/Service/pveproxy.pm, 9.3.1): URL prefix → folder of
// the dist tree. Longer prefixes first.
var dirMap = []struct{ prefix, dir string }{
	{"/pve-docs/api-viewer/extjs/", "extjs/"},
	{"/pve-docs/", "docs/"},
	{"/novnc/", "novnc/"},
	{"/pve2/css/", "manager/css/"},
	{"/pve2/ext6/", "extjs/"},
	{"/pve2/fa/css/", "fontawesome/css/"},
	{"/pve2/fa/fonts/", "fontawesome/fonts/"},
	{"/pve2/font-logos/", "fontlogos/"},
	{"/pve2/images/", "manager/images/"},
	{"/pve2/js/", "manager/js/"},
	{"/pve2/locale/", "i18n/"},
	{"/pwt/css/", "widgettoolkit/css/"},
	{"/pwt/images/", "widgettoolkit/images/"},
	{"/pwt/themes/", "widgettoolkit/themes/"},
	{"/xtermjs/", "xtermjs/"},
}

// fileMap holds pveproxy's single-file pages.
var fileMap = map[string]string{
	"/proxmoxlib.js": "widgettoolkit/proxmoxlib.js",
	"/qrcode.min.js": "qrcodejs/qrcode.min.js",
}

// notServed are dist files that stay in the tree (byte-identical, rule 9) but are never served:
// Proxmox logos (D2; the header and favicon are ours) and the package copyright files (served
// under /mc/licenses/ instead).
var notServed = map[string]bool{
	"manager/images/proxmox_logo.png":           true,
	"manager/images/logo-128.png":               true,
	"manager/images/favicon.ico":                true,
	"widgettoolkit/images/proxmox_logo.svg":     true,
	"widgettoolkit/images/proxmox-symbol-x.svg": true,
}

// StaticPrefixes are the URL prefixes the static handler answers (for the router).
func StaticPrefixes() []string {
	out := []string{"/mc/"}
	seen := map[string]bool{}
	for _, d := range dirMap {
		top := "/" + strings.SplitN(strings.TrimPrefix(d.prefix, "/"), "/", 2)[0] + "/"
		if !seen[top] {
			seen[top] = true
			out = append(out, top)
		}
	}
	for p := range fileMap {
		out = append(out, p)
	}
	return append(out, "/favicon.ico")
}

// resolveUpstream maps a URL path to a dist file, or "" when it is not an upstream file the hub
// serves.
func resolveUpstream(urlPath string) string {
	if f, ok := fileMap[urlPath]; ok {
		return f
	}
	for _, d := range dirMap {
		rest, ok := strings.CutPrefix(urlPath, d.prefix)
		if !ok {
			continue
		}
		name := d.dir + rest
		if rest == "" || !fs.ValidPath(name) || path.Clean(name) != name {
			return ""
		}
		// templates are rendered by the hub, never served raw
		if strings.HasSuffix(name, ".tpl") || strings.HasSuffix(name, ".hbs") || notServed[name] {
			return ""
		}
		return name
	}
	return ""
}

// serveStatic answers GET/HEAD for upstream files, /mc/ files and the favicon.
func (h *Handler) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := r.URL.Path
	if p == "/favicon.ico" {
		h.serveFile(w, r, h.mc, "favicon.svg", "")
		return
	}
	if rest, ok := strings.CutPrefix(p, "/mc/"); ok {
		if rest == "" || !fs.ValidPath(rest) || strings.HasSuffix(rest, ".tmpl") {
			http.NotFound(w, r)
			return
		}
		if lic, ok := strings.CutPrefix(rest, "licenses/"); ok {
			// the debian/copyright file of every bundled package (THIRD_PARTY_NOTICES.md)
			name := "copyright/" + lic
			if _, known := h.manifest[name]; !known || strings.Contains(lic, "/") {
				http.NotFound(w, r)
				return
			}
			h.serveFile(w, r, h.dist, name, h.manifest[name])
			return
		}
		h.serveFile(w, r, h.mc, rest, "")
		return
	}
	name := resolveUpstream(p)
	sum, known := h.manifest[name]
	if name == "" || !known {
		http.NotFound(w, r)
		return
	}
	h.serveFile(w, r, h.dist, name, sum)
}

// serveFile serves one file with revalidation caching: the ETag is the file's SHA-256 (from the
// manifest for upstream files, computed for our own).
func (h *Handler) serveFile(w http.ResponseWriter, r *http.Request, fsys fs.FS, name, sum string) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if sum == "" {
		sum = sha256Hex(data)
	}
	hdr := w.Header()
	hdr.Set("ETag", `"`+sum[:32]+`"`)
	hdr.Set("Cache-Control", "no-cache")
	if ct := contentType(name); ct != "" {
		hdr.Set("Content-Type", ct)
	}
	http.ServeContent(w, r, path.Base(name), time.Time{}, bytes.NewReader(data))
}

// contentType pins the types of the files we serve (the platform's MIME table varies).
func contentType(name string) string {
	switch path.Ext(name) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".json", ".map":
		return "application/json"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".gif":
		return "image/gif"
	case ".ico":
		return "image/x-icon"
	case ".woff":
		return "font/woff"
	case ".woff2":
		return "font/woff2"
	case ".ttf":
		return "font/ttf"
	case ".otf":
		return "font/otf"
	case ".eot":
		return "application/vnd.ms-fontobject"
	case ".pdf":
		return "application/pdf"
	case ".epub":
		return "application/epub+zip"
	case ".mp3":
		return "audio/mpeg"
	case ".oga", ".ogg":
		return "audio/ogg"
	case ".pl", ".adoc", ".txt", "":
		return "text/plain; charset=utf-8"
	}
	return ""
}

func readAll(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
