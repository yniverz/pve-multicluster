package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/oidc"
	"github.com/yniverz/pve-multicluster/internal/hub/server"
	"github.com/yniverz/pve-multicluster/internal/oidctest"
)

// newSSOHub is a hub with single sign-on through a fake provider whose
// users are oidctest.DefaultUsers (ada: admins+users, bob: users, eve: none).
func newSSOHub(t *testing.T, mod func(*oidc.Config), opt func(*server.Options)) *hub {
	t.Helper()
	idp := oidctest.New("pvemc", "s3cret", oidctest.DefaultUsers)
	idpSrv := httptest.NewServer(idp)
	t.Cleanup(idpSrv.Close)
	idp.Issuer = idpSrv.URL
	cfg := oidc.Config{Issuer: idp.Issuer, ClientID: "pvemc", ClientSecret: "s3cret",
		RedirectURL: "http://hub.test/hub/oidc/callback", Name: "Test IdP"}
	if mod != nil {
		mod(&cfg)
	}
	p, err := oidc.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return newHubWith(t, true, func(o *server.Options) {
		o.OIDC = p
		if opt != nil {
			opt(o)
		}
	})
}

// sso runs a sign-in from this browser: start at the hub, pick the user at
// the provider (sub "" cancels), and return where the hub's callback
// redirects to.
func (c *client) sso(body map[string]any, sub string) string {
	t := c.h.t
	t.Helper()
	r := c.do("POST", "/hub/api/oidc/start", body)
	var out struct{ URL string }
	r.data(t, &out)
	if r.status != 200 || out.URL == "" {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	return c.callback(approveAt(t, out.URL, sub))
}

func (c *client) callback(query string) string {
	t := c.h.t
	t.Helper()
	nofollow := &http.Client{Jar: c.c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := nofollow.Get(c.h.srv.URL + "/hub/oidc/callback?" + query)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("callback status %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// approveAt plays the person at the provider and returns the callback query.
func approveAt(t *testing.T, authURL, sub string) string {
	t.Helper()
	u, _ := url.Parse(authURL)
	q := u.Query()
	form := url.Values{"redirect_uri": {q.Get("redirect_uri")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")},
		"code_challenge": {q.Get("code_challenge")}, "sub": {sub}}
	if sub == "" {
		form.Set("cancel", "1")
	}
	nofollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := nofollow.PostForm(u.Scheme+"://"+u.Host+"/approve", form)
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("approve: %v %v", err, resp)
	}
	resp.Body.Close()
	back, _ := url.Parse(resp.Header.Get("Location"))
	return back.RawQuery
}

type sessionUser struct {
	Username string
	Admin    bool
	Password bool
	OIDC     bool
}

func (c *client) me() *sessionUser {
	var s *struct{ User sessionUser }
	c.do("GET", "/hub/api/session", nil).data(c.h.t, &s)
	if s == nil {
		return nil
	}
	return &s.User
}

func TestLoginOptions(t *testing.T) {
	var opts struct {
		Password bool
		OIDC     *struct{ Name string }
	}
	newHub(t, true).client().do("GET", "/hub/api/login/options", nil).data(t, &opts)
	if !opts.Password || opts.OIDC != nil {
		t.Fatalf("without sso: %+v", opts)
	}
	h := newSSOHub(t, nil, func(o *server.Options) { o.PasswordLoginOff = true })
	h.client().do("GET", "/hub/api/login/options", nil).data(t, &opts)
	if opts.Password || opts.OIDC == nil || opts.OIDC.Name != "Test IdP" {
		t.Fatalf("with sso: %+v", opts)
	}
	if r := newHub(t, true).client().do("POST", "/hub/api/oidc/start", map[string]any{}); r.status != 404 || r.code() != "oidc_disabled" {
		t.Fatalf("start without sso: %d %s", r.status, r.body)
	}
}

func TestOIDCLinkThenSignIn(t *testing.T) {
	h := newSSOHub(t, nil, nil)
	admin := h.admin()

	// Not linked and no auto-create: refused.
	anon := h.client()
	if loc := anon.sso(map[string]any{}, "u-ada"); loc != "/?sso=not_linked" {
		t.Fatalf("unlinked sign-in: %s", loc)
	}
	if anon.me() != nil {
		t.Fatal("signed in without a linked user")
	}

	// Linking needs the session's CSRF token.
	csrfless := &client{h: h, c: admin.c}
	if r := csrfless.do("POST", "/hub/api/oidc/start", map[string]any{"link": true}); r.status != 403 || r.code() != "csrf_failed" {
		t.Fatalf("link without csrf: %d %s", r.status, r.body)
	}
	if r := h.client().do("POST", "/hub/api/oidc/start", map[string]any{"link": true}); r.status != 401 {
		t.Fatalf("link without session: %d", r.status)
	}
	if loc := admin.sso(map[string]any{"link": true, "next": "/settings/preferences"}, "u-ada"); loc != "/settings/preferences?sso=linked" {
		t.Fatalf("link: %s", loc)
	}
	if me := admin.me(); !me.OIDC || !me.Password || me.Username != "admin" {
		t.Fatalf("after link: %+v", me)
	}

	// Now ada signs in as the admin, and lands on the page she asked for.
	browser := h.client()
	if loc := browser.sso(map[string]any{"next": "/cluster/lab/guest/101?x=1"}, "u-ada"); loc != "/cluster/lab/guest/101?x=1" {
		t.Fatalf("sign-in: %s", loc)
	}
	if me := browser.me(); me == nil || me.Username != "admin" {
		t.Fatalf("session after sso: %+v", me)
	}
	// An outside return path is dropped.
	if loc := h.client().sso(map[string]any{"next": "//evil.example"}, "u-ada"); loc != "/" {
		t.Fatalf("outside next: %s", loc)
	}

	// Unlink (the admin has a password, so it is allowed); sign-in is refused again.
	if r := admin.do("DELETE", "/hub/api/oidc/link", nil); r.status != 200 {
		t.Fatalf("unlink: %d %s", r.status, r.body)
	}
	if loc := h.client().sso(map[string]any{}, "u-ada"); loc != "/?sso=not_linked" {
		t.Fatalf("after unlink: %s", loc)
	}
}

func TestOIDCAutoCreateAndGroups(t *testing.T) {
	h := newSSOHub(t, func(c *oidc.Config) {
		c.AutoCreate = true
		c.AdminGroups = []string{"pvemc-admins"}
		c.AllowedGroups = []string{"pvemc-users"}
	}, nil)
	admin := h.admin()

	bob := h.client()
	if loc := bob.sso(map[string]any{}, "u-bob"); loc != "/" {
		t.Fatalf("bob: %s", loc)
	}
	if me := bob.me(); me.Username != "bob" || me.Admin || me.Password || !me.OIDC {
		t.Fatalf("bob: %+v", me)
	}
	bob.loadCSRF()
	if r := bob.do("DELETE", "/hub/api/oidc/link", nil); r.status != 409 || r.code() != "last_sign_in" {
		t.Fatalf("unlink without password: %d %s", r.status, r.body)
	}
	// Bob has no password: password sign-in fails like a wrong password.
	if r := h.client().do("POST", "/hub/api/login", map[string]string{"username": "bob", "password": "anything at all"}); r.status != 401 || r.code() != "invalid_credentials" {
		t.Fatalf("password for sso user: %d %s", r.status, r.body)
	}

	ada := h.client()
	ada.sso(map[string]any{}, "u-ada")
	if me := ada.me(); !me.Admin || me.Username != "ada" {
		t.Fatalf("ada: %+v", me)
	}
	// Eve is in no allowed group.
	if loc := h.client().sso(map[string]any{}, "u-eve"); loc != "/?sso=not_allowed" {
		t.Fatalf("eve: %s", loc)
	}

	// Ada's identity cannot be linked to the setup admin: it belongs to the user "ada".
	admin.loadCSRF()
	if loc := admin.sso(map[string]any{"link": true, "next": "/settings/preferences"}, "u-ada"); loc != "/settings/preferences?sso=linked_elsewhere" {
		t.Fatalf("link taken identity: %s", loc)
	}
	// The setup admin linked to bob (no admin group) is not demoted: it is the break-glass admin.
	h.st.UnlinkOIDC(context.Background(), mustUser(t, h, "bob"))
	admin.sso(map[string]any{"link": true}, "u-bob")
	c := h.client()
	c.sso(map[string]any{}, "u-bob")
	if me := c.me(); me.Username != "admin" || !me.Admin {
		t.Fatalf("break-glass admin demoted: %+v", me)
	}
}

func mustUser(t *testing.T, h *hub, name string) int64 {
	t.Helper()
	u, err := h.st.UserByUsername(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestOIDCRejectedCallbacks(t *testing.T) {
	h := newSSOHub(t, func(c *oidc.Config) { c.AutoCreate = true }, nil)
	h.admin()
	c := h.client()
	if loc := c.sso(map[string]any{}, ""); loc != "/?sso=denied" {
		t.Fatalf("cancel: %s", loc)
	}
	// A callback without this browser's flow cookie (another browser, or forged).
	r := c.do("POST", "/hub/api/oidc/start", map[string]any{})
	var out struct{ URL string }
	r.data(t, &out)
	query := approveAt(t, out.URL, "u-bob")
	if loc := h.client().callback(query); loc != "/?sso=expired" {
		t.Fatalf("other browser: %s", loc)
	}
	if c.me() != nil {
		t.Fatal("signed in")
	}
	// The flow cookie is limited to the callback path.
	for _, ck := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(ck, "pvemc_oidc=") && (!strings.Contains(ck, "Path=/hub/oidc/") || !strings.Contains(ck, "HttpOnly") || !strings.Contains(ck, "SameSite=Lax")) {
			t.Fatalf("flow cookie %s", ck)
		}
	}
	if loc := c.callback("state=x&code=y"); loc != "/?sso=expired" {
		t.Fatalf("no flow: %s", loc)
	}
}

func TestOIDCProviderDown(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	p, _ := oidc.New(oidc.Config{Issuer: dead.URL, ClientID: "c", RedirectURL: "http://hub.test/hub/oidc/callback"})
	h := newHubWith(t, true, func(o *server.Options) { o.OIDC = p })
	if r := h.client().do("POST", "/hub/api/oidc/start", map[string]any{}); r.status != 502 || r.code() != "oidc_unavailable" {
		t.Fatalf("down: %d %s", r.status, r.body)
	}
}

func TestPasswordLoginOff(t *testing.T) {
	h := newSSOHub(t, nil, func(o *server.Options) { o.PasswordLoginOff = true })
	h.admin()
	// The setup admin is the break-glass admin and keeps password sign-in.
	if r := h.client().do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "correct horse battery"}); r.status != 200 {
		t.Fatalf("break-glass: %d %s", r.status, r.body)
	}
	hash, _ := auth.HashPassword("another good password", cheap)
	if _, err := h.st.CreateUser(context.Background(), "carol", hash, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if r := h.client().do("POST", "/hub/api/login", map[string]string{"username": "carol", "password": "another good password"}); r.status != 401 || r.code() != "invalid_credentials" {
		t.Fatalf("other local user: %d %s", r.status, r.body)
	}
	// A named break-glass user replaces the default.
	h2 := newSSOHub(t, nil, func(o *server.Options) { o.PasswordLoginOff = true; o.BreakGlassUser = "carol" })
	h2.admin()
	h2.st.CreateUser(context.Background(), "carol", hash, true, time.Now())
	if r := h2.client().do("POST", "/hub/api/login", map[string]string{"username": "carol", "password": "another good password"}); r.status != 200 {
		t.Fatalf("named break-glass: %d %s", r.status, r.body)
	}
	if r := h2.client().do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "correct horse battery"}); r.status != 401 {
		t.Fatalf("setup admin when another is break-glass: %d", r.status)
	}
}
