package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/pve/pvetest"
	"github.com/yniverz/pve-multicluster/internal/hub/server"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
	"github.com/yniverz/pve-multicluster/internal/hub/store/storetest"
)

var cheap = auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

type hub struct {
	t     *testing.T
	srv   *httptest.Server
	st    *store.Store
	setup *auth.SetupToken
	fake  *pvetest.Fake
}

func newHub(t *testing.T, insecure bool) *hub {
	t.Helper()
	return newHubWith(t, insecure, nil)
}

func newHubWith(t *testing.T, insecure bool, mod func(*server.Options)) *hub {
	t.Helper()
	st := storetest.New(t)
	fake := pvetest.New(t)
	m, err := cluster.New(context.Background(), st, cluster.Options{RootCAs: fake.CertPool()})
	if err != nil {
		t.Fatal(err)
	}
	setup := auth.NewSetupToken()
	opts := server.Options{
		Store: st, Clusters: m, Setup: setup, InsecureDev: insecure, Argon2: &cheap, Log: slog.New(slog.DiscardHandler),
		UI: testUI(t),
	}
	if mod != nil {
		mod(&opts)
	}
	s := server.New(opts)
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return &hub{t: t, srv: srv, st: st, setup: setup, fake: fake}
}

// client is a browser-like client with a cookie jar and the CSRF token.
type client struct {
	h    *hub
	c    *http.Client
	csrf string
}

func (h *hub) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{h: h, c: &http.Client{Jar: jar}}
}

type result struct {
	status int
	header http.Header
	body   []byte
}

func (r result) data(t *testing.T, v any) {
	t.Helper()
	var env struct{ Data json.RawMessage }
	if err := json.Unmarshal(r.body, &env); err != nil {
		t.Fatalf("not an envelope: %s", r.body)
	}
	if err := json.Unmarshal(env.Data, v); err != nil {
		t.Fatalf("data: %s: %v", env.Data, err)
	}
}

// code is the hub's error code: from the envelope, or from the header of a hub error written in
// PVE's format (under /c/<cluster>/api2/…).
func (r result) code() string {
	if c := r.header.Get("X-PVEMC-Error"); c != "" {
		return c
	}
	var env struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(r.body, &env)
	return env.Error.Code
}

func (c *client) do(method, path string, body any, hdr ...string) result {
	c.h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.h.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set(auth.CSRFHeader, c.csrf)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return result{status: resp.StatusCode, header: resp.Header, body: b}
}

// admin runs setup and returns a logged-in admin client with its CSRF token.
func (h *hub) admin() *client {
	h.t.Helper()
	c := h.client()
	r := c.do("POST", "/hub/api/setup", map[string]string{"token": h.setup.Value(), "username": "admin", "password": "correct horse battery"})
	if r.status != 200 {
		h.t.Fatalf("setup: %d %s", r.status, r.body)
	}
	c.loadCSRF()
	return c
}

func (c *client) loadCSRF() {
	r := c.do("GET", "/hub/api/session", nil)
	var s struct{ CSRF string }
	r.data(c.h.t, &s)
	if s.CSRF == "" {
		c.h.t.Fatal("no csrf token in session")
	}
	c.csrf = s.CSRF
}

func TestHealthAndSecurityHeaders(t *testing.T) {
	h := newHub(t, true)
	r := h.client().do("GET", "/healthz", nil)
	if r.status != 200 || string(r.body) != "ok" {
		t.Fatalf("healthz %d %q", r.status, r.body)
	}
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"X-Frame-Options":        "DENY",
	} {
		if r.header.Get(k) != want {
			t.Errorf("%s = %q", k, r.header.Get(k))
		}
	}
	csp := r.header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("CSP %q", csp)
	}
}

func TestSetupFlow(t *testing.T) {
	h := newHub(t, true)
	c := h.client()
	var st struct{ Needed bool }
	c.do("GET", "/hub/api/setup", nil).data(t, &st)
	if !st.Needed {
		t.Fatal("setup not needed on empty hub")
	}
	r := c.do("POST", "/hub/api/setup", map[string]string{"token": "wrong", "username": "admin", "password": "correct horse battery"})
	if r.status != 403 || r.code() != "invalid_setup_token" {
		t.Fatalf("wrong token: %d %s", r.status, r.body)
	}
	r = c.do("POST", "/hub/api/setup", map[string]string{"token": h.setup.Value(), "username": "admin", "password": "short"})
	if r.status != 400 || r.code() != "invalid_input" {
		t.Fatalf("short password: %d %s", r.status, r.body)
	}
	tok := h.setup.Value()
	r = c.do("POST", "/hub/api/setup", map[string]string{"token": tok, "username": "admin", "password": "correct horse battery"})
	var out struct {
		User struct {
			Username string
			Admin    bool
		}
	}
	r.data(t, &out)
	if r.status != 200 || !out.User.Admin || out.User.Username != "admin" {
		t.Fatalf("setup: %d %s", r.status, r.body)
	}
	// Logged in right away.
	if r := c.do("GET", "/hub/api/session", nil); r.status != 200 {
		t.Fatalf("not logged in after setup: %d", r.status)
	}
	r = h.client().do("POST", "/hub/api/setup", map[string]string{"token": tok, "username": "x", "password": "correct horse battery"})
	if r.status != 409 || r.code() != "setup_done" {
		t.Fatalf("second setup: %d %s", r.status, r.body)
	}
	c.do("GET", "/hub/api/setup", nil).data(t, &st)
	if st.Needed {
		t.Fatal("setup still needed")
	}
}

func TestLoginLogoutSession(t *testing.T) {
	h := newHub(t, true)
	h.admin()
	c := h.client()
	if r := c.do("GET", "/hub/api/session", nil); r.status != 200 || !strings.Contains(string(r.body), `"data":null`) {
		t.Fatalf("anonymous session: %d %s", r.status, r.body)
	}
	if r := c.do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "nope"}); r.status != 401 || r.code() != "invalid_credentials" {
		t.Fatalf("wrong password: %d %s", r.status, r.body)
	}
	if r := c.do("POST", "/hub/api/login", map[string]string{"username": "ghost", "password": "nope"}); r.status != 401 {
		t.Fatalf("unknown user: %d", r.status)
	}
	r := c.do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "correct horse battery"})
	if r.status != 200 {
		t.Fatalf("login: %d %s", r.status, r.body)
	}
	c.loadCSRF()
	var sess struct {
		User struct {
			ID       int64
			Username string
			Admin    bool
		}
		CSRF     string
		Clusters []any
	}
	c.do("GET", "/hub/api/session", nil).data(t, &sess)
	if sess.User.Username != "admin" || sess.Clusters == nil {
		t.Fatalf("session: %+v", sess)
	}
	// Logout needs the CSRF token while the session is valid.
	csrf := c.csrf
	c.csrf = ""
	if r := c.do("POST", "/hub/api/logout", nil); r.status != 403 {
		t.Fatalf("logout without csrf: %d", r.status)
	}
	c.csrf = csrf
	if r := c.do("POST", "/hub/api/logout", nil); r.status != 200 {
		t.Fatalf("logout: %d", r.status)
	}
	if r := c.do("GET", "/hub/api/session", nil); r.status != 200 || !strings.Contains(string(r.body), `"data":null`) {
		t.Fatal("session survived logout")
	}
}

func TestLoginRateLimit(t *testing.T) {
	h := newHub(t, true)
	h.admin()
	c := h.client()
	var last result
	for range 11 {
		last = c.do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "wrong"})
	}
	if last.status != 429 || last.code() != "rate_limited" || last.header.Get("Retry-After") == "" {
		t.Fatalf("no rate limit: %d %s", last.status, last.body)
	}
	// Even the right password is refused while limited.
	if r := c.do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "correct horse battery"}); r.status != 429 {
		t.Fatalf("limited login: %d", r.status)
	}
}

func TestSecureCookieOutsideDevMode(t *testing.T) {
	h := newHub(t, false)
	body, _ := json.Marshal(map[string]string{"token": h.setup.Value(), "username": "admin", "password": "correct horse battery"})
	resp, err := http.Post(h.srv.URL+"/hub/api/setup", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cookies := resp.Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie: %+v", cookies)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	h := newHub(t, false)
	_ = h
	h = newHub(t, true)
	c := h.admin()
	in := map[string]any{"id": "home", "name": "Home", "nodes": []map[string]string{{"url": h.fake.URL(), "fingerprint": h.fake.Fingerprint()}}}

	csrf := c.csrf
	c.csrf = ""
	if r := c.do("POST", "/hub/api/clusters", in); r.status != 403 || r.code() != "csrf_failed" {
		t.Fatalf("no csrf: %d %s", r.status, r.body)
	}
	c.csrf = "wrong"
	if r := c.do("POST", "/hub/api/clusters", in); r.status != 403 {
		t.Fatalf("wrong csrf: %d", r.status)
	}
	c.csrf = csrf
	if r := c.do("POST", "/hub/api/clusters", in, "Origin", "https://evil.example"); r.status != 403 || r.code() != "origin_mismatch" {
		t.Fatalf("foreign origin: %d %s", r.status, r.body)
	}
	// Origin check also guards GETs (WebSocket hijacking) and the proxy.
	if r := c.do("GET", "/hub/api/session", nil, "Origin", "https://evil.example"); r.status != 403 {
		t.Fatalf("foreign origin GET: %d", r.status)
	}
	if r := c.do("GET", "/c/home/api2/json/version", nil, "Origin", "https://evil.example"); r.status != 403 {
		t.Fatalf("foreign origin proxy: %d", r.status)
	}
	// Login is protected by the Origin check too.
	if r := h.client().do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "x"}, "Origin", "https://evil.example"); r.status != 403 {
		t.Fatalf("foreign origin login: %d", r.status)
	}
	// Same origin and (dev mode) localhost origins pass.
	if r := c.do("POST", "/hub/api/clusters", in, "Origin", h.srv.URL); r.status != 200 {
		t.Fatalf("same origin: %d %s", r.status, r.body)
	}
	if r := c.do("GET", "/hub/api/clusters", nil, "Origin", "http://localhost:5173"); r.status != 200 {
		t.Fatalf("dev localhost origin: %d", r.status)
	}
	// The proxy requires the CSRF header on writes.
	c.csrf = ""
	if r := c.do("POST", "/c/home/api2/json/nodes/pve1/qemu/100/status/start", nil); r.status != 403 || r.code() != "csrf_failed" {
		t.Fatalf("proxy write without csrf: %d %s", r.status, r.body)
	}
}

func TestLocalhostOriginRejectedOutsideDevMode(t *testing.T) {
	h := newHub(t, false)
	r := h.client().do("POST", "/hub/api/login", map[string]string{"username": "a", "password": "b"}, "Origin", "http://localhost:5173")
	if r.status != 403 {
		t.Fatalf("status %d", r.status)
	}
}

func TestAdminOnlyRegistryWrites(t *testing.T) {
	h := newHub(t, true)
	h.admin()
	hash, _ := auth.HashPassword("user password 1", cheap)
	if _, err := h.st.CreateUser(context.Background(), "bob", hash, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	c := h.client()
	if r := c.do("POST", "/hub/api/login", map[string]string{"username": "bob", "password": "user password 1"}); r.status != 200 {
		t.Fatalf("login bob: %d", r.status)
	}
	c.loadCSRF()
	for _, p := range [][2]string{{"POST", "/hub/api/clusters"}, {"POST", "/hub/api/clusters/probe"}, {"PUT", "/hub/api/clusters/x"}, {"DELETE", "/hub/api/clusters/x"}} {
		if r := c.do(p[0], p[1], map[string]string{}); r.status != 403 || r.code() != "forbidden" {
			t.Errorf("%s %s by non-admin: %d", p[0], p[1], r.status)
		}
	}
	if r := c.do("GET", "/hub/api/clusters", nil); r.status != 200 {
		t.Fatalf("list by non-admin: %d", r.status)
	}
}

func TestClusterLifecycleEndToEnd(t *testing.T) {
	h := newHub(t, true)
	c := h.admin()

	var probe struct {
		Fingerprint     string
		TrustedBySystem bool
	}
	c.do("POST", "/hub/api/clusters/probe", map[string]string{"url": h.fake.URL()}).data(t, &probe)
	if probe.Fingerprint != h.fake.Fingerprint() {
		t.Fatalf("probe: %+v", probe)
	}

	r := c.do("POST", "/hub/api/clusters", map[string]any{"id": "home", "name": "Home", "nodes": []map[string]string{{"url": h.fake.URL(), "fingerprint": probe.Fingerprint}}})
	var view cluster.View
	r.data(t, &view)
	if r.status != 200 || view.ID != "home" || view.Fingerprints[h.fake.URL()] != probe.Fingerprint || view.Credential.Mode != nil {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	if r := c.do("POST", "/hub/api/clusters", map[string]any{"id": "Bad", "name": "x", "nodes": []map[string]string{{"url": h.fake.URL()}}}); r.status != 400 || !strings.Contains(string(r.body), `"fields":{"id"`) {
		t.Fatalf("invalid id: %d %s", r.status, r.body)
	}

	// Realms, unauthenticated at PVE.
	var realms []struct{ Realm string }
	c.do("GET", "/hub/api/clusters/home/realms", nil).data(t, &realms)
	if len(realms) != 2 || realms[0].Realm != "pam" {
		t.Fatalf("realms: %+v", realms)
	}
	var reach struct{ Reachable bool }
	if r := c.do("GET", "/hub/api/clusters/home/reachable", nil); r.status != 200 {
		t.Fatalf("reachable: %d %s", r.status, r.body)
	} else if r.data(t, &reach); !reach.Reachable {
		t.Fatalf("reachable: %s", r.body)
	}

	// Proxy before PVE login.
	if r := c.do("GET", "/c/home/api2/json/version", nil); r.status != 401 || r.code() != "pve_login_required" {
		t.Fatalf("proxy without credential: %d %s", r.status, r.body)
	}

	// PVE login with TFA.
	h.fake.SetTOTP("root@pam", "424242")
	var tfa struct {
		NeedTFA   bool                       `json:"needTfa"`
		Challenge map[string]json.RawMessage `json:"challenge"`
	}
	r = c.do("POST", "/hub/api/clusters/home/login", map[string]string{"username": "root", "realm": "pam", "password": "secret"})
	r.data(t, &tfa)
	if !tfa.NeedTFA || string(tfa.Challenge["totp"]) != "true" {
		t.Fatalf("tfa: %s", r.body)
	}
	if strings.Contains(string(r.body), "PVE:") {
		t.Fatal("half ticket sent to the browser")
	}
	if r := c.do("POST", "/hub/api/clusters/home/login/tfa", map[string]any{"type": "sms", "response": "1"}); r.status != 400 {
		t.Fatalf("bad tfa type: %d", r.status)
	}
	if r := c.do("POST", "/hub/api/clusters/home/login/tfa", map[string]any{"type": "totp", "response": "000000"}); r.status != 401 || r.code() != "pve_auth_failed" {
		t.Fatalf("wrong tfa: %d %s", r.status, r.body)
	}
	var ok struct {
		Mode    string     `json:"mode"`
		PVEUser string     `json:"pveUser"`
		Expires *time.Time `json:"expires"`
	}
	r = c.do("POST", "/hub/api/clusters/home/login/tfa", map[string]any{"type": "totp", "response": "424242"})
	r.data(t, &ok)
	if ok.Mode != "ticket" || ok.PVEUser != "root@pam" || ok.Expires == nil {
		t.Fatalf("tfa success: %s", r.body)
	}
	if strings.Contains(string(r.body), "PVE:") || strings.Contains(string(r.body), "csrf") {
		t.Fatal("secret material sent to the browser")
	}

	// Proxy works now; session view shows the credential.
	if r := c.do("GET", "/c/home/api2/json/version", nil); r.status != 200 || !strings.Contains(string(r.body), `"release":"9.1"`) {
		t.Fatalf("proxy: %d %s", r.status, r.body)
	}
	var sess struct{ Clusters []cluster.View }
	c.do("GET", "/hub/api/session", nil).data(t, &sess)
	if len(sess.Clusters) != 1 || *sess.Clusters[0].Credential.Mode != "ticket" || sess.Clusters[0].Version == nil {
		t.Fatalf("session clusters: %+v", sess.Clusters)
	}

	// Switch to an API token.
	h.fake.AddToken("root@pam!hub", "11111111-2222-3333-4444-555555555555")
	if r := c.do("POST", "/hub/api/clusters/home/token", map[string]string{"tokenId": "root@pam", "secret": "x"}); r.status != 400 {
		t.Fatalf("bad token id: %d", r.status)
	}
	if r := c.do("POST", "/hub/api/clusters/home/token", map[string]string{"tokenId": "root@pam!hub", "secret": "wrong"}); r.status != 401 {
		t.Fatalf("wrong token secret: %d %s", r.status, r.body)
	}
	r = c.do("POST", "/hub/api/clusters/home/token", map[string]string{"tokenId": "root@pam!hub", "secret": "11111111-2222-3333-4444-555555555555"})
	r.data(t, &ok)
	if ok.Mode != "token" || ok.Expires != nil || strings.Contains(string(r.body), "11111111") {
		t.Fatalf("token: %s", r.body)
	}
	if r := c.do("GET", "/c/home/api2/json/version", nil); r.status != 200 {
		t.Fatalf("proxy with token: %d", r.status)
	}

	// Version refresh after an upgrade.
	h.fake.Version.Store(json.RawMessage(`{"release":"9.3","version":"9.3.1","repoid":"feedbeef"}`))
	var ver struct {
		Version cluster.VersionView `json:"version"`
	}
	c.do("POST", "/hub/api/clusters/home/version", nil).data(t, &ver)
	if ver.Version.Version != "9.3.1" {
		t.Fatalf("version refresh: %+v", ver)
	}
	c.do("GET", "/hub/api/session", nil).data(t, &sess)
	if sess.Clusters[0].Version == nil || sess.Clusters[0].Version.Release != "9.3" {
		t.Fatalf("stored version: %+v", sess.Clusters[0].Version)
	}
	if r := c.do("POST", "/hub/api/clusters/nope/version", nil); r.status != 404 {
		t.Fatalf("version of unknown cluster: %d", r.status)
	}

	// Forget credentials.
	if r := c.do("DELETE", "/hub/api/clusters/home/credentials", nil); r.status != 200 {
		t.Fatalf("forget: %d", r.status)
	}
	if r := c.do("GET", "/c/home/api2/json/version", nil); r.status != 401 {
		t.Fatalf("proxy after forget: %d", r.status)
	}
	if r := c.do("POST", "/hub/api/clusters/home/version", nil); r.status != 401 || r.code() != "pve_login_required" {
		t.Fatalf("version without credential: %d %s", r.status, r.body)
	}

	// Update (id immutable) and delete.
	r = c.do("PUT", "/hub/api/clusters/home", map[string]any{"name": "Renamed", "nodes": []map[string]string{{"url": h.fake.URL()}}})
	var updated cluster.View
	r.data(t, &updated)
	if r.status != 200 || updated.Name != "Renamed" || len(updated.Fingerprints) != 0 {
		t.Fatalf("update: %d %s", r.status, r.body)
	}
	if r := c.do("PUT", "/hub/api/clusters/home", map[string]any{"id": "other", "name": "x", "nodes": []map[string]string{{"url": h.fake.URL()}}}); r.status != 400 {
		t.Fatalf("id change: %d", r.status)
	}
	if r := c.do("DELETE", "/hub/api/clusters/home", nil); r.status != 200 {
		t.Fatalf("delete: %d", r.status)
	}
	if r := c.do("DELETE", "/hub/api/clusters/home", nil); r.status != 404 || r.code() != "unknown_cluster" {
		t.Fatalf("delete again: %d", r.status)
	}
}

func TestOpenIDRealmLogin(t *testing.T) {
	h := newHub(t, true)
	h.fake.EnableOpenID("sso", "carol@sso")
	c := h.admin()
	if r := c.do("POST", "/hub/api/clusters", map[string]any{"id": "home", "name": "Home", "nodes": []map[string]string{{"url": h.fake.URL(), "fingerprint": h.fake.Fingerprint()}}}); r.status != 200 {
		t.Fatalf("add cluster: %d %s", r.status, r.body)
	}
	if r := c.do("POST", "/hub/api/clusters/home/login/openid/start", map[string]string{"realm": ""}); r.status != 400 {
		t.Fatalf("no realm: %d", r.status)
	}
	if r := c.do("POST", "/hub/api/clusters/home/login/openid/start", map[string]string{"realm": "pam"}); r.status != 502 || !strings.Contains(string(r.body), "wrong realm type") {
		t.Fatalf("pam realm: %d %s", r.status, r.body)
	}
	start := func(cl *client, next string) (state string) {
		t.Helper()
		var out struct{ URL string }
		r := cl.do("POST", "/hub/api/clusters/home/login/openid/start", map[string]string{"realm": "sso", "next": next}, "Origin", "http://localhost:5173")
		r.data(t, &out)
		u, err := url.Parse(out.URL)
		if err != nil || u.Query().Get("redirect_uri") != "http://localhost:5173/hub/openid/callback" {
			t.Fatalf("start: %s", r.body)
		}
		return u.Query().Get("state")
	}
	callback := func(cl *client, q url.Values) string {
		t.Helper()
		cl.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		defer func() { cl.c.CheckRedirect = nil }()
		r := cl.do("GET", "/hub/openid/callback?"+q.Encode(), nil)
		if r.status != 302 || r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("callback: %d %v", r.status, r.header)
		}
		return r.header.Get("Location")
	}
	if loc := callback(c, url.Values{"state": {"unknown"}, "code": {"good-code"}}); loc != "/?openid=expired" {
		t.Fatalf("unknown state: %s", loc)
	}
	// another browser session cannot finish the flow
	st := start(c, "/cluster/home?tab=x")
	if loc := callback(h.client(), url.Values{"state": {st}, "code": {"good-code"}}); loc != "/cluster/home?cluster=home&openid=expired&tab=x" {
		t.Fatalf("foreign session: %s", loc)
	}
	st = start(c, "//evil.example")
	if loc := callback(c, url.Values{"state": {st}, "error": {"access_denied"}}); loc != "/?cluster=home&openid=denied" {
		t.Fatalf("denied: %s", loc)
	}
	st = start(c, "/")
	if loc := callback(c, url.Values{"state": {st}, "code": {"bad"}}); loc != "/?cluster=home&openid=failed" {
		t.Fatalf("bad code: %s", loc)
	}
	st = start(c, "/")
	if loc := callback(c, url.Values{"state": {st}, "code": {"good-code"}}); loc != "/?cluster=home&openid=ok" {
		t.Fatalf("ok: %s", loc)
	}
	var sess struct{ Clusters []cluster.View }
	c.do("GET", "/hub/api/session", nil).data(t, &sess)
	if len(sess.Clusters) != 1 || sess.Clusters[0].Credential.Mode == nil || *sess.Clusters[0].Credential.Mode != "ticket" || *sess.Clusters[0].Credential.PVEUser != "carol@sso" {
		t.Fatalf("credential: %+v", sess.Clusters[0].Credential)
	}
	// a state works once
	if loc := callback(c, url.Values{"state": {st}, "code": {"good-code"}}); loc != "/?openid=expired" {
		t.Fatalf("replay: %s", loc)
	}
}

func TestConsentAndAudit(t *testing.T) {
	h := newHub(t, true)
	c := h.admin()

	// consent text: set by an admin, public in the login options
	var set struct{ ConsentText string }
	c.do("PUT", "/hub/api/settings", map[string]string{"consentText": "  Authorised use only.\r\n  "}).data(t, &set)
	if set.ConsentText != "Authorised use only." {
		t.Fatalf("settings: %+v", set)
	}
	var opts struct{ Consent string }
	h.client().do("GET", "/hub/api/login/options", nil).data(t, &opts)
	if opts.Consent != "Authorised use only." {
		t.Fatalf("login options: %+v", opts)
	}

	// a proxied write is recorded without its query; reads are not
	h.fake.AddToken("root@pam!hub", "11111111-2222-3333-4444-555555555555")
	c.do("POST", "/hub/api/clusters", map[string]any{"id": "home", "name": "Home", "nodes": []map[string]string{{"url": h.fake.URL(), "fingerprint": h.fake.Fingerprint()}}})
	c.do("POST", "/hub/api/clusters/home/token", map[string]string{"tokenId": "root@pam!hub", "secret": "11111111-2222-3333-4444-555555555555"})
	h.fake.Handle("DELETE /api2/json/access/tfa/root@pam/x", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"data":null}`)) })
	c.do("GET", "/c/home/api2/json/version", nil)
	if r := c.do("DELETE", "/c/home/api2/json/access/tfa/root@pam/x?password=secret", nil); r.status != 200 {
		t.Fatalf("proxied delete: %d %s", r.status, r.body)
	}
	var list []store.AuditEntry
	c.do("GET", "/hub/api/audit", nil).data(t, &list)
	actions := []string{}
	for _, e := range list {
		actions = append(actions, e.Action)
	}
	if strings.Join(actions, ",") != "pve,cluster_token,cluster_create,settings,setup" {
		t.Fatalf("audit actions: %v", actions)
	}
	pv := list[0]
	if pv.Method != "DELETE" || pv.Path != "/api2/json/access/tfa/root@pam/x" || pv.Status != 200 || pv.Cluster != "home" || pv.PVEUser != "root@pam" || pv.Username != "admin" || pv.Client == "" {
		t.Fatalf("proxied entry: %+v", pv)
	}
	if b, _ := json.Marshal(list); strings.Contains(string(b), "secret") {
		t.Fatalf("a secret reached the audit log: %s", b)
	}
	c.do("GET", "/hub/api/audit?cluster=home&limit=1", nil).data(t, &list)
	if len(list) != 1 || list[0].Action != "pve" {
		t.Fatalf("filtered audit: %+v", list)
	}

	// admin only
	hash, _ := auth.HashPassword("user password 1", cheap)
	_, _ = h.st.CreateUser(context.Background(), "bob", hash, false, time.Now())
	bob := h.client()
	bob.do("POST", "/hub/api/login", map[string]string{"username": "bob", "password": "user password 1"})
	bob.loadCSRF()
	for _, p := range [][2]string{{"GET", "/hub/api/audit"}, {"GET", "/hub/api/settings"}, {"PUT", "/hub/api/settings"}} {
		if r := bob.do(p[0], p[1], map[string]string{}); r.status != 403 {
			t.Errorf("%s %s by non-admin: %d", p[0], p[1], r.status)
		}
	}
}
