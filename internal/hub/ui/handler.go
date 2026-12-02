// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// PermissionsPolicy is the hub's Permissions-Policy header. The index page adds unload=(self):
// Ext JS registers an unload handler, which Chrome otherwise reports as a policy violation.
const PermissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"

// Options configure the UI handler.
type Options struct {
	// Dist is the upstream dist tree (verified against Manifest by New).
	Dist fs.FS
	// Manifest is upstream/manifest.sha256.
	Manifest []byte
	// MC is the web/mc tree.
	MC fs.FS
	// HubVersion is the hub's version (shown in "About", cache busting of our files).
	HubVersion string
}

// Handler serves the static files, the index page and the console pages.
type Handler struct {
	dist     fs.FS
	mc       fs.FS
	manifest Manifest
	index    *template.Template
	version  string
	// cache-busting versions as the stock index uses them
	managerVer, pwtVer, i18nVer string
}

// New verifies the upstream files and prepares the templates.
func New(opts Options) (*Handler, error) {
	if opts.Dist == nil {
		return nil, errors.New("no upstream files: build with -tags embedui or pass --upstream-dir")
	}
	m, err := ParseManifest(opts.Manifest)
	if err != nil {
		return nil, err
	}
	if err := Verify(opts.Dist, m); err != nil {
		return nil, err
	}
	src, err := fs.ReadFile(opts.MC, "index.html.tmpl")
	if err != nil {
		return nil, fmt.Errorf("web/mc: %w", err)
	}
	idx, err := template.New("index").Parse(string(src))
	if err != nil {
		return nil, fmt.Errorf("web/mc/index.html.tmpl: %w", err)
	}
	h := &Handler{dist: opts.Dist, mc: opts.MC, manifest: m, index: idx, version: opts.HubVersion}
	h.managerVer = m["manager/js/pvemanagerlib.js"][:12]
	h.pwtVer = m["widgettoolkit/proxmoxlib.js"][:12]
	h.i18nVer = m["i18n/pve-lang-de.js"][:12]
	return h, nil
}

// ServeStatic is the handler for StaticPrefixes.
func (h *Handler) ServeStatic(w http.ResponseWriter, r *http.Request) { h.serveStatic(w, r) }

// Licenses lists the bundled upstream packages whose copyright files /mc/licenses/<name> serves.
func (h *Handler) Licenses() []string {
	out := []string{}
	for name := range h.manifest {
		if pkg, ok := strings.CutPrefix(name, "copyright/"); ok && !strings.Contains(pkg, "/") {
			out = append(out, pkg)
		}
	}
	slices.Sort(out)
	return out
}

var (
	langRe  = regexp.MustCompile(`^[a-z]{2,3}(_[A-Z]{2,3})?$`)
	themeRe = regexp.MustCompile(`^[a-z]{1,10}(-[a-z]{1,10}){0,5}$`)
)

// IndexData are the values of web/mc/index.html.tmpl.
type IndexData struct {
	Lang       string
	LangFile   bool // /pve2/locale/pve-lang-<lang>.js exists
	ExtLocale  bool // /pve2/ext6/locale/locale-<lang>.js exists
	ThemeCSS   string
	ThemeMedia string
	Debug      bool
	ManagerVer string
	PwtVer     string
	I18nVer    string
	MCVer      string
	Consent    string // base64 of the hub's consent text, or ''
	UIVersion  string
}

// IndexOptions are the per-request inputs of the index page.
type IndexOptions struct {
	// DefaultLang is used when the browser has no language cookie ('' = en).
	DefaultLang string
	// Consent is the hub's consent text ('' = none).
	Consent string
}

// ServeIndex renders the index page like pveproxy's get_index: language and theme from the
// PVELangCookie / PVEThemeCookie cookies, debug assets with ?debug=1.
func (h *Handler) ServeIndex(w http.ResponseWriter, r *http.Request, opts IndexOptions) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d := IndexData{
		Lang:       "en",
		ManagerVer: h.managerVer,
		PwtVer:     h.pwtVer,
		I18nVer:    h.i18nVer,
		MCVer:      h.mcVersion(),
		UIVersion:  h.uiVersion(),
	}
	if l := opts.DefaultLang; langRe.MatchString(l) {
		d.Lang = l
	}
	if c, err := r.Cookie("PVELangCookie"); err == nil && langRe.MatchString(c.Value) {
		d.Lang = c.Value
	}
	theme := "auto"
	if c, err := r.Cookie("PVEThemeCookie"); err == nil && themeRe.MatchString(c.Value) {
		theme = c.Value
	}
	switch theme {
	case "crisp":
	case "auto":
		d.ThemeCSS, d.ThemeMedia = "theme-proxmox-dark.css", "(prefers-color-scheme: dark)"
	default:
		if _, ok := h.manifest["widgettoolkit/themes/theme-"+theme+".css"]; ok {
			d.ThemeCSS = "theme-" + theme + ".css"
		}
	}
	_, d.LangFile = h.manifest["i18n/pve-lang-"+d.Lang+".js"]
	_, d.ExtLocale = h.manifest["extjs/locale/locale-"+d.Lang+".js"]
	if v, ok := r.URL.Query()["debug"]; ok {
		d.Debug = len(v) == 0 || v[0] == "" || v[0] == "1"
	}
	if opts.Consent != "" {
		d.Consent = base64.StdEncoding.EncodeToString([]byte(opts.Consent))
	}
	var buf bytes.Buffer
	if err := h.index.Execute(&buf, d); err != nil {
		http.Error(w, "index page: "+err.Error(), http.StatusInternalServerError)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Content-Security-Policy", PageCSP(buf.Bytes(), false))
	hdr.Set("Permissions-Policy", PermissionsPolicy+", unload=(self)")
	_, _ = w.Write(buf.Bytes())
}

// uiVersion is what pveproxy calls ui_version: "<pve-manager version>-<widget toolkit version>".
func (h *Handler) uiVersion() string {
	pwt := ""
	if data, err := readAll(h.dist, "widgettoolkit/proxmoxlib.js"); err == nil {
		line, _, _ := strings.Cut(string(data[:min(len(data), 200)]), "\n")
		pwt = strings.TrimPrefix(line, "// ")
	}
	return "bundled-" + pwt
}

// mcVersion is the cache-busting version of our own files: a hash over all of them.
func (h *Handler) mcVersion() string {
	sum := sha256.New()
	_ = fs.WalkDir(h.mc, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(h.mc, name)
		if err != nil {
			return err
		}
		fmt.Fprintf(sum, "%s %d\n", name, len(data))
		sum.Write(data)
		return nil
	})
	return hex.EncodeToString(sum.Sum(nil))[:12]
}

// ConsoleOptions are the values the hub fills into a console page.
type ConsoleOptions struct {
	// Cluster is the cluster ID (the page lives at /c/<cluster>/).
	Cluster string
	// Node is the node name shown in the title.
	Node string
	// PVEUser is the user's PVE identity on that cluster (xterm.js sends it with the terminal
	// ticket); '' when not logged in.
	PVEUser string
	// CSRF is the hub session's CSRF token (the page's raw XHR sends it).
	CSRF string
}

// ServeConsole renders the stock noVNC or xterm.js page (query console=…&novnc=1|xtermjs=1) as
// pveproxy does, plus /mc/console.js, which makes its absolute /api2/ URLs cluster-relative.
func (h *Handler) ServeConsole(w http.ResponseWriter, r *http.Request, opts ConsoleOptions) {
	q := r.URL.Query()
	tpl := ""
	switch {
	case q.Get("novnc") != "" && q.Get("novnc") != "0":
		tpl = "novnc/index.html.tpl"
	case q.Get("xtermjs") != "" && q.Get("xtermjs") != "0":
		tpl = "xtermjs/index.html.tpl"
	default:
		http.NotFound(w, r)
		return
	}
	src, err := readAll(h.dist, tpl)
	if err != nil {
		http.Error(w, "console page missing", http.StatusInternalServerError)
		return
	}
	page, err := renderConsole(src, opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Content-Security-Policy", PageCSP(page, true))
	// the embedded console (an iframe in the main UI) must be frameable by the hub itself
	hdr.Set("X-Frame-Options", "SAMEORIGIN")
	_, _ = w.Write(page)
}

var placeholderRe = regexp.MustCompile(`\[%\s*([a-z_]+)\s*%\]`)

// renderConsole fills the console template (it only uses [% nodename %], [% username %] and
// [% token %]) and adds our script as the first element of <head>.
func renderConsole(src []byte, opts ConsoleOptions) ([]byte, error) {
	var unknown []string
	out := placeholderRe.ReplaceAllFunc(src, func(m []byte) []byte {
		switch string(placeholderRe.FindSubmatch(m)[1]) {
		case "nodename":
			return []byte(template.HTMLEscapeString(opts.Node))
		case "username":
			return []byte(jsString(opts.PVEUser))
		case "token":
			return []byte(jsString(opts.CSRF))
		}
		unknown = append(unknown, string(m))
		return m
	})
	if len(unknown) > 0 {
		return nil, fmt.Errorf("console template: unknown placeholders %v", unknown)
	}
	// D2: no Proxmox name as branding in the title (noVNC / xterm.js replace it at runtime anyway)
	out = bytes.Replace(out, []byte("- Proxmox Console</title>"), []byte("- PVE MultiCluster Console</title>"), 1)
	head := []byte("<head>")
	i := bytes.Index(out, head)
	if i < 0 {
		return nil, errors.New("console template: no <head>")
	}
	inject := []byte(`<script src="/mc/console.js"></script>`)
	out = append(out[:i+len(head):i+len(head)], append(inject, out[i+len(head):]...)...)
	return out, nil
}

// jsString escapes s for a single-quoted JavaScript string inside an HTML <script> element.
func jsString(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '\\' || c == '\'' || c == '"' || c == '<' || c == '>' || c == '&' || c == '/' || c < 0x20 || c == 0x2028 || c == 0x2029:
			fmt.Fprintf(&b, `\u%04x`, c)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

var inlineScriptRe = regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`)

// PageCSP is the Content-Security-Policy of a rendered page: scripts only from the hub plus the
// page's own inline scripts by hash. Ext JS compiles templates with new Function ('unsafe-eval').
// Console pages may be framed by the hub itself; data: frames are the stock UI's print helpers.
func PageCSP(page []byte, console bool) string {
	var hashes []string
	for _, m := range inlineScriptRe.FindAllSubmatch(page, -1) {
		if bytes.Contains(bytes.ToLower(m[1]), []byte("src=")) {
			continue
		}
		sum := sha256.Sum256(m[2])
		hashes = append(hashes, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	script := "script-src 'self' 'unsafe-eval'"
	if !console {
		// Ext JS detects event support by setting an empty on<event>="" attribute; allowing the
		// hash of the empty string lets that test run without allowing any handler code
		script += " 'unsafe-hashes' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='"
	}
	if len(hashes) > 0 {
		script += " " + strings.Join(hashes, " ")
	}
	ancestors := "frame-ancestors 'none'"
	if console {
		ancestors = "frame-ancestors 'self'"
	}
	return "default-src 'self'; " + script + "; style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; " +
		"media-src 'self'; frame-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; " + ancestors
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
