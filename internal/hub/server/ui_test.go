// SPDX-License-Identifier: AGPL-3.0-or-later

package server_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/yniverz/pve-multicluster/internal/hub/ui"
	"github.com/yniverz/pve-multicluster/web"
)

const novncTpl = `<!DOCTYPE html>
<html><head>
<title>[% nodename %] - Proxmox Console</title>
<script type="text/javascript">
	if (typeof(PVE) === 'undefined') PVE = {};
	PVE.UserName = '[% username %]';
	PVE.CSRFPreventionToken = '[% token %]';
</script>
<script type="module">import UI from "/novnc/app.js";</script>
</head><body></body></html>
`

// testDist is a small stand-in for the upstream dist tree.
func testDist() fstest.MapFS {
	return fstest.MapFS{
		"manager/js/pvemanagerlib.js":                 {Data: []byte("// manager\n")},
		"manager/images/proxmox_logo.png":             {Data: []byte("logo")},
		"manager/index.html.tpl":                      {Data: []byte("<html>[% nodename %]</html>")},
		"widgettoolkit/proxmoxlib.js":                 {Data: []byte("// v5.2.23-t1\nExt.ns('Proxmox');\n")},
		"widgettoolkit/themes/theme-proxmox-dark.css": {Data: []byte("body{}")},
		"i18n/pve-lang-de.js":                         {Data: []byte("// de\n")},
		"extjs/ext-all.js":                            {Data: []byte("// ext\n")},
		"extjs/locale/locale-de.js":                   {Data: []byte("// ext de\n")},
		"novnc/index.html.tpl":                        {Data: []byte(novncTpl)},
		"novnc/app.js":                                {Data: []byte("// app\n")},
		"xtermjs/index.html.tpl":                      {Data: []byte(strings.Replace(novncTpl, "novnc/app.js", "xtermjs/main.js", 1))},
		"qrcodejs/qrcode.min.js":                      {Data: []byte("// qr\n")},
		"copyright/pve-manager":                       {Data: []byte("AGPL-3+\n")},
	}
}

func manifestOf(fsys fstest.MapFS) []byte {
	names := make([]string, 0, len(fsys))
	for n := range fsys {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		sum := sha256.Sum256(fsys[n].Data)
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(sum[:]), n)
	}
	return []byte(b.String())
}

func testUI(t *testing.T) *ui.Handler {
	t.Helper()
	dist := testDist()
	h, err := ui.New(ui.Options{Dist: dist, Manifest: manifestOf(dist), MC: web.MC(), HubVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestUIFiles(t *testing.T) {
	h := newHub(t, true)
	c := h.client()
	cases := []struct {
		path   string
		status int
		ctype  string
	}{
		{"/pve2/js/pvemanagerlib.js", 200, "text/javascript"},
		{"/proxmoxlib.js", 200, "text/javascript"},
		{"/qrcode.min.js", 200, "text/javascript"},
		{"/pve2/ext6/ext-all.js", 200, "text/javascript"},
		{"/novnc/app.js", 200, "text/javascript"},
		{"/favicon.ico", 200, "image/svg+xml"},
		{"/mc/boot.js", 200, "text/javascript"},
		{"/mc/licenses/pve-manager", 200, ""},
		// never served: logos (D2), templates, our template, unknown and traversal paths
		{"/pve2/images/proxmox_logo.png", 404, ""},
		{"/novnc/index.html.tpl", 404, ""},
		{"/mc/index.html.tmpl", 404, ""},
		{"/mc/licenses/nope", 404, ""},
		{"/pve2/js/missing.js", 404, ""},
		{"/pve2/js/../../copyright/pve-manager", 404, ""},
		{"/pve2/js/", 404, ""},
		{"/somewhere", 404, ""},
	}
	for _, tc := range cases {
		r := c.do("GET", tc.path, nil)
		if r.status != tc.status {
			t.Errorf("%s: status %d, want %d", tc.path, r.status, tc.status)
			continue
		}
		if tc.ctype != "" && !strings.HasPrefix(r.header.Get("Content-Type"), tc.ctype) {
			t.Errorf("%s: content type %q", tc.path, r.header.Get("Content-Type"))
		}
		if tc.status == 200 && (r.header.Get("ETag") == "" || r.header.Get("Cache-Control") != "no-cache") {
			t.Errorf("%s: caching headers %v", tc.path, r.header)
		}
	}
	if r := c.do("POST", "/pve2/js/pvemanagerlib.js", nil); r.status != 405 {
		t.Errorf("POST static: %d", r.status)
	}
	// revalidation by ETag
	r := c.do("GET", "/proxmoxlib.js", nil)
	req, _ := http.NewRequest("GET", h.srv.URL+"/proxmoxlib.js", nil)
	req.Header.Set("If-None-Match", r.header.Get("ETag"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 304 {
		t.Errorf("If-None-Match: %d", resp.StatusCode)
	}
}

func TestUIIndex(t *testing.T) {
	h := newHub(t, true)
	c := h.client()
	r := c.do("GET", "/", nil)
	body := string(r.body)
	if r.status != 200 || !strings.HasPrefix(r.header.Get("Content-Type"), "text/html") {
		t.Fatalf("index: %d %v", r.status, r.header)
	}
	for _, want := range []string{
		"<title>PVE Multicluster</title>",
		`src="/mc/gettext.js`, // en: no language file
		`src="/pve2/ext6/ext-all.js?ver=7.0.0"`,
		`src="/mc/setup.js`,
		`src="/proxmoxlib.js?ver=`,
		`src="/pve2/js/pvemanagerlib.js?ver=`,
		`src="/mc/boot.js?ver=`,
		`media="(prefers-color-scheme: dark)" href="/pwt/themes/theme-proxmox-dark.css`,
		`data-uiversion="bundled-v5.2.23-t1"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("index lacks %q", want)
		}
	}
	if strings.Contains(body, "locale-en.js") {
		t.Error("index links a missing Ext JS locale")
	}
	csp := r.header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'unsafe-eval' 'unsafe-hashes' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("index CSP: %q", csp)
	}
	if !strings.Contains(r.header.Get("Permissions-Policy"), "unload=(self)") {
		t.Errorf("index permissions policy: %q", r.header.Get("Permissions-Policy"))
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "<script type=\"text/javascript\">") {
		t.Error("index has inline scripts")
	}

	// language and theme cookies, debug assets
	req, _ := http.NewRequest("GET", h.srv.URL+"/?debug=1", nil)
	req.AddCookie(&http.Cookie{Name: "PVELangCookie", Value: "de"})
	req.AddCookie(&http.Cookie{Name: "PVEThemeCookie", Value: "crisp"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	_, _ = fmt.Fprint(&sb, readBody(resp))
	b := sb.String()
	for _, want := range []string{`src="/pve2/locale/pve-lang-de.js`, `src="/pve2/ext6/locale/locale-de.js`, `ext-all-debug.js`, `lang="de"`} {
		if !strings.Contains(b, want) {
			t.Errorf("de/debug index lacks %q", want)
		}
	}
	if strings.Contains(b, "/pwt/themes/") {
		t.Error("crisp theme links a theme file")
	}
	// bad cookie values fall back
	req, _ = http.NewRequest("GET", h.srv.URL+"/", nil)
	req.AddCookie(&http.Cookie{Name: "PVELangCookie", Value: "../x"})
	req.AddCookie(&http.Cookie{Name: "PVEThemeCookie", Value: "missing"})
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	b = readBody(resp2)
	if !strings.Contains(b, `lang="en"`) || strings.Contains(b, "/pwt/themes/") {
		t.Errorf("fallbacks: %s", b)
	}
}

func readBody(resp *http.Response) string {
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			return sb.String()
		}
	}
}

func TestUIConsolePage(t *testing.T) {
	h := newHub(t, true)
	c := h.admin()
	h.fake.AddToken("root@pam!hub", "11111111-2222-3333-4444-555555555555")
	c.do("POST", "/hub/api/clusters", map[string]any{"id": "home", "name": "Home", "nodes": []map[string]string{{"url": h.fake.URL(), "fingerprint": h.fake.Fingerprint()}}})

	// not logged in to the cluster: the page still renders, without a PVE user
	r := c.do("GET", "/c/home/?console=kvm&novnc=1&vmid=100&node=pve1", nil)
	if r.status != 200 {
		t.Fatalf("console page: %d %s", r.status, r.body)
	}
	body := string(r.body)
	if !strings.Contains(body, `<head><script src="/mc/console.js"></script>`) {
		t.Errorf("console.js not first in head: %s", body)
	}
	if !strings.Contains(body, "<title>pve1 - PVE Multicluster Console</title>") || strings.Contains(body, "[%") {
		t.Errorf("placeholders: %s", body)
	}
	if !strings.Contains(body, "PVE.UserName = '';") || !strings.Contains(body, "PVE.CSRFPreventionToken = '"+c.csrf+"';") {
		t.Errorf("values: %s", body)
	}
	csp := r.header.Get("Content-Security-Policy")
	if strings.Count(csp, "'sha256-") != 2 || !strings.Contains(csp, "frame-ancestors 'self'") || r.header.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Errorf("console headers: %q %q", csp, r.header.Get("X-Frame-Options"))
	}

	// logged in with a token: the PVE identity is filled in
	c.do("POST", "/hub/api/clusters/home/token", map[string]string{"tokenId": "root@pam!hub", "secret": "11111111-2222-3333-4444-555555555555"})
	r = c.do("GET", "/c/home/?console=shell&xtermjs=1&node=pve1", nil)
	// (a token's terminal ticket belongs to the token: its full ID, escaped for the script)
	if r.status != 200 || !strings.Contains(string(r.body), "PVE.UserName = 'root@pam!hub';") || !strings.Contains(string(r.body), "/xtermjs/main.js") {
		t.Fatalf("xterm.js page: %d %s", r.status, r.body)
	}

	// a node name that is not a node name is left out
	// not from a link on another site; the hub's own pages and the address bar may
	if r := c.do("GET", "/c/home/?console=shell&xtermjs=1&node=pve1", nil, "Sec-Fetch-Site", "cross-site"); r.status != 403 {
		t.Fatalf("cross-site console page: %d", r.status)
	}
	for _, site := range []string{"same-origin", "none"} {
		if r := c.do("GET", "/c/home/?console=shell&xtermjs=1&node=pve1", nil, "Sec-Fetch-Site", site); r.status != 200 {
			t.Fatalf("%s console page: %d", site, r.status)
		}
	}
	r = c.do("GET", "/c/home/?console=shell&xtermjs=1&node=%3Cscript%3E", nil)
	if strings.Contains(string(r.body), "<script>-") || !strings.Contains(string(r.body), "<title> - PVE") {
		t.Errorf("node name: %s", r.body)
	}
	for _, p := range []string{"/c/home/?console=kvm", "/c/home/", "/c/nope/?console=kvm&novnc=1"} {
		if r := c.do("GET", p, nil); r.status != 404 {
			t.Errorf("%s: %d", p, r.status)
		}
	}
	if r := h.client().do("GET", "/c/home/?console=kvm&novnc=1", nil); r.status != 401 {
		t.Errorf("console page without session: %d", r.status)
	}
}

func TestUIRejectsChangedUpstream(t *testing.T) {
	dist := testDist()
	manifest := manifestOf(dist)
	dist["manager/js/pvemanagerlib.js"] = &fstest.MapFile{Data: []byte("// patched\n")}
	if _, err := ui.New(ui.Options{Dist: dist, Manifest: manifest, MC: web.MC()}); err == nil || !strings.Contains(err.Error(), "changed file manager/js/pvemanagerlib.js") {
		t.Fatalf("changed file: %v", err)
	}
	dist = testDist()
	dist["extra.js"] = &fstest.MapFile{Data: []byte("x")}
	if _, err := ui.New(ui.Options{Dist: dist, Manifest: manifest, MC: web.MC()}); err == nil || !strings.Contains(err.Error(), "unexpected file extra.js") {
		t.Fatalf("extra file: %v", err)
	}
	dist = testDist()
	delete(dist, "novnc/app.js")
	if _, err := ui.New(ui.Options{Dist: dist, Manifest: manifest, MC: web.MC()}); err == nil || !strings.Contains(err.Error(), "missing file novnc/app.js") {
		t.Fatalf("missing file: %v", err)
	}
}
