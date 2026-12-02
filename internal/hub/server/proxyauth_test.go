package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/proxyauth"
	"github.com/yniverz/pve-multicluster/internal/hub/server"
)

const (
	testProxySecret = "0123456789abcdef0123456789abcdef-proxy"
	testUserHeader  = "X-Test-User"
	testGroupHeader = "X-Test-Groups"
)

// newProxyHub is a hub with proxy sign-in; requests "through the proxy" carry
// the shared secret (see via).
func newProxyHub(t *testing.T, mod func(*proxyauth.Config), opt func(*server.Options)) *hub {
	t.Helper()
	cfg := proxyauth.Config{UserHeader: testUserHeader, GroupsHeader: testGroupHeader, Secret: testProxySecret, Name: "Test proxy"}
	if mod != nil {
		mod(&cfg)
	}
	a, err := proxyauth.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return newHubWith(t, true, func(o *server.Options) {
		o.ProxyAuth = a
		if opt != nil {
			opt(o)
		}
	})
}

// via returns the headers the proxy adds for a signed-in person.
func via(user, groups string) []string {
	h := []string{proxyauth.DefaultSecretHeader, testProxySecret, testUserHeader, user}
	if groups != "" {
		h = append(h, testGroupHeader, groups)
	}
	return h
}

type proxyOpts struct {
	Proxy *struct {
		Name   string
		User   *string
		Status *string
	}
}

func TestProxyLoginOptions(t *testing.T) {
	var o proxyOpts
	newHub(t, true).client().do("GET", "/hub/api/login/options", nil).data(t, &o)
	if o.Proxy != nil {
		t.Fatalf("proxy sign-in off: %+v", o.Proxy)
	}
	h := newProxyHub(t, nil, nil)
	c := h.client()
	c.do("GET", "/hub/api/login/options", nil).data(t, &o)
	if o.Proxy == nil || o.Proxy.Name != "Test proxy" || o.Proxy.User != nil {
		t.Fatalf("no identity: %+v", o.Proxy)
	}
	c.do("GET", "/hub/api/login/options", nil, via("ada@example.com", "")...).data(t, &o)
	if o.Proxy.User == nil || *o.Proxy.User != "ada@example.com" || o.Proxy.Status == nil || *o.Proxy.Status != "not_linked" {
		t.Fatalf("with identity: %+v", o.Proxy)
	}
	admin := h.admin()
	if r := admin.do("POST", "/hub/api/proxy/link", nil, via("ada@example.com", "")...); r.status != 200 {
		t.Fatalf("link: %d %s", r.status, r.body)
	}
	c.do("GET", "/hub/api/login/options", nil, via("ada@example.com", "")...).data(t, &o)
	if o.Proxy.Status == nil || *o.Proxy.Status != "ok" {
		t.Fatalf("linked: %+v", o.Proxy)
	}
	// the identity header alone, or with a wrong secret, is not believed
	c.do("GET", "/hub/api/login/options", nil, testUserHeader, "ada@example.com").data(t, &o)
	if o.Proxy.User != nil {
		t.Fatal("identity without secret believed")
	}
	c.do("GET", "/hub/api/login/options", nil, proxyauth.DefaultSecretHeader, testProxySecret+"x", testUserHeader, "ada@example.com").data(t, &o)
	if o.Proxy.User != nil {
		t.Fatal("identity with a wrong secret believed")
	}
}

func TestProxyLoginNeedsSecret(t *testing.T) {
	if r := newHub(t, true).client().do("POST", "/hub/api/proxy/login", nil, via("ada@example.com", "")...); r.status != 404 || r.code() != "proxy_auth_disabled" {
		t.Fatalf("proxy sign-in off: %d %s", r.status, r.body)
	}
	h := newProxyHub(t, func(c *proxyauth.Config) { c.AutoCreate = true }, nil)
	c := h.client()
	for name, hdr := range map[string][]string{
		"no headers":     nil,
		"forged user":    {testUserHeader, "ada@example.com"},
		"wrong secret":   {proxyauth.DefaultSecretHeader, "nope", testUserHeader, "ada@example.com"},
		"secret, no one": {proxyauth.DefaultSecretHeader, testProxySecret},
	} {
		if r := c.do("POST", "/hub/api/proxy/login", nil, hdr...); r.status != 401 || r.code() != "no_proxy_identity" {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
	}
	if c.me() != nil {
		t.Fatal("signed in without the secret")
	}
}

func TestProxyLinkThenSignIn(t *testing.T) {
	h := newProxyHub(t, nil, nil)
	stranger := h.client()
	if r := stranger.do("POST", "/hub/api/proxy/login", nil, via("ada@example.com", "")...); r.status != 403 || r.code() != "not_linked" {
		t.Fatalf("unlinked: %d %s", r.status, r.body)
	}
	admin := h.admin()
	// linking needs a session with the CSRF token, and the proxy's identity
	if r := admin.do("POST", "/hub/api/proxy/link", nil); r.status != 401 || r.code() != "no_proxy_identity" {
		t.Fatalf("link without identity: %d %s", r.status, r.body)
	}
	if r := admin.do("POST", "/hub/api/proxy/link", nil, via("ada@example.com", "")...); r.status != 200 {
		t.Fatalf("link: %d %s", r.status, r.body)
	}
	if me := admin.me(); me == nil || !me.OIDC || !me.Password {
		t.Fatalf("after link: %+v", me)
	}
	c := h.client()
	r := c.do("POST", "/hub/api/proxy/login", nil, via("ada@example.com", "")...)
	if r.status != 200 {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	if me := c.me(); me == nil || me.Username != "admin" || !me.Admin {
		t.Fatalf("signed in as %+v", me)
	}
	// a second hub user cannot take over the same account
	hash, err := auth.HashPassword("correct horse battery 2", cheap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.CreateUser(context.Background(), "bob", hash, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	other := h.client()
	if r := other.do("POST", "/hub/api/login", map[string]string{"username": "bob", "password": "correct horse battery 2"}); r.status != 200 {
		t.Fatalf("bob: %d %s", r.status, r.body)
	}
	other.loadCSRF()
	if r := other.do("POST", "/hub/api/proxy/link", nil, via("ada@example.com", "")...); r.status != 409 || r.code() != "linked_elsewhere" {
		t.Fatalf("link taken account: %d %s", r.status, r.body)
	}
}

func TestProxySessionFollowsTheProxy(t *testing.T) {
	h := newProxyHub(t, func(c *proxyauth.Config) {
		c.AutoCreate, c.AllowedGroups = true, []string{"users"}
	}, nil)
	c := h.client()
	if r := c.do("POST", "/hub/api/proxy/login", nil, via("ada@example.com", "users")...); r.status != 200 {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	c.loadCSRF()
	// the same person through the proxy, and the session alone (no proxy headers), both work
	if r := c.do("GET", "/hub/api/clusters", nil, via("ada@example.com", "users")...); r.status != 200 {
		t.Fatalf("same person: %d %s", r.status, r.body)
	}
	if r := c.do("GET", "/hub/api/clusters", nil); r.status != 200 {
		t.Fatalf("session only: %d %s", r.status, r.body)
	}
	// a forged identity without the secret changes nothing
	if r := c.do("GET", "/hub/api/clusters", nil, testUserHeader, "bob@example.com"); r.status != 200 {
		t.Fatalf("forged other person: %d %s", r.status, r.body)
	}
	// the proxy naming someone else ends the session
	if r := c.do("GET", "/hub/api/clusters", nil, via("bob@example.com", "users")...); r.status != 401 {
		t.Fatalf("other person: %d %s", r.status, r.body)
	}
	if c.me() != nil {
		t.Fatal("session survived another person")
	}
}

func TestProxyAutoCreateAndGroups(t *testing.T) {
	h := newProxyHub(t, func(c *proxyauth.Config) {
		c.AutoCreate, c.AllowedGroups, c.AdminGroups = true, []string{"users"}, []string{"admins"}
	}, nil)
	ada := h.client()
	if r := ada.do("POST", "/hub/api/proxy/login", nil, via("ada@example.com", "admins, users")...); r.status != 200 {
		t.Fatalf("ada: %d %s", r.status, r.body)
	}
	if me := ada.me(); me == nil || me.Username != "ada@example.com" || !me.Admin || me.Password || !me.OIDC {
		t.Fatalf("ada: %+v", me)
	}
	bob := h.client()
	if r := bob.do("POST", "/hub/api/proxy/login", nil, via("bob@example.com", "users")...); r.status != 200 {
		t.Fatalf("bob: %d %s", r.status, r.body)
	}
	if me := bob.me(); me == nil || me.Admin {
		t.Fatalf("bob: %+v", me)
	}
	eve := h.client()
	if r := eve.do("POST", "/hub/api/proxy/login", nil, via("eve@example.com", "")...); r.status != 403 || r.code() != "not_allowed" {
		t.Fatalf("eve: %d %s", r.status, r.body)
	}
	// ada leaves the admin group: the flag follows at the next sign-in
	ada2 := h.client()
	if r := ada2.do("POST", "/hub/api/proxy/login", nil, via("ada@example.com", "users")...); r.status != 200 {
		t.Fatalf("ada again: %d %s", r.status, r.body)
	}
	if me := ada2.me(); me == nil || me.Admin {
		t.Fatalf("ada demoted: %+v", me)
	}
}

func TestProxyPasswordLoginOff(t *testing.T) {
	h := newProxyHub(t, nil, func(o *server.Options) { o.PasswordLoginOff = true })
	h.admin() // the break-glass admin still signs in with a password
	var o struct{ Password bool }
	h.client().do("GET", "/hub/api/login/options", nil).data(t, &o)
	if o.Password {
		t.Fatal("password sign-in offered")
	}
	if r := h.client().do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "correct horse battery"}); r.status != 200 {
		t.Fatalf("break-glass: %d %s", r.status, r.body)
	}
}
