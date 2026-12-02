package proxyauth

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const secret = "0123456789abcdef0123456789abcdef"

func newAuth(t *testing.T, mod func(*Config)) (*Auth, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	cfg := Config{UserHeader: "X-User", GroupsHeader: "X-Groups", Secret: secret}
	if mod != nil {
		mod(&cfg)
	}
	a, err := New(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return a, &logs
}

func TestNewChecksConfig(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no user header":    {Secret: secret},
		"short secret":      {UserHeader: "X-User", Secret: "short"},
		"same headers":      {UserHeader: "X-User", SecretHeader: "x-user", Secret: secret},
		"groups = user":     {UserHeader: "X-User", GroupsHeader: "X-USER", Secret: secret},
		"bad header name":   {UserHeader: "X User", Secret: secret},
		"header with colon": {UserHeader: "X-User:", Secret: secret},
	} {
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	a, _ := newAuth(t, nil)
	if c := a.Config(); c.SecretHeader != DefaultSecretHeader || c.Name != "single sign-on" {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestIdentify(t *testing.T) {
	a, logs := newAuth(t, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set(DefaultSecretHeader, secret)
	r.Header.Set("X-User", " ada@example.com ")
	r.Header.Add("X-Groups", "admins, users,,")
	r.Header.Add("X-Groups", "ops")
	id, ok := a.Identify(r)
	if !ok || id.Issuer != Issuer || id.Subject != "ada@example.com" || id.Email != "ada@example.com" ||
		strings.Join(id.Groups, "|") != "admins|users|ops" {
		t.Fatalf("identity: %+v %v", id, ok)
	}
	if !a.Allowed(id) {
		t.Fatal("no allowed groups configured: everyone allowed")
	}
	if _, ok := a.Admin(id); ok {
		t.Fatal("no admin groups configured: flag left alone")
	}

	bad := map[string]func(*httptestReq){
		"no secret":     func(x *httptestReq) { x.del(DefaultSecretHeader) },
		"wrong secret":  func(x *httptestReq) { x.set(DefaultSecretHeader, secret+"0") },
		"secret prefix": func(x *httptestReq) { x.set(DefaultSecretHeader, secret[:31]) },
		"two secrets":   func(x *httptestReq) { x.add(DefaultSecretHeader, secret) },
		"no user":       func(x *httptestReq) { x.del("X-User") },
		"empty user":    func(x *httptestReq) { x.set("X-User", "  ") },
		"two users":     func(x *httptestReq) { x.add("X-User", "bob@example.com") },
		"control char":  func(x *httptestReq) { x.set("X-User", "ada\x01@example.com") },
		"too long":      func(x *httptestReq) { x.set("X-User", strings.Repeat("a", 300)) },
		"invalid utf-8": func(x *httptestReq) { x.set("X-User", "ad\xffa") },
	}
	for name, mod := range bad {
		x := newReq()
		mod(x)
		if id, ok := a.Identify(x.r); ok {
			t.Errorf("%s: identified %+v", name, id)
		}
	}
	if !strings.Contains(logs.String(), "without a valid secret") {
		t.Fatalf("forged header not logged: %s", logs)
	}
}

func TestWarningsAreRateLimited(t *testing.T) {
	a, logs := newAuth(t, nil)
	now := time.Unix(1000, 0)
	a.Now = func() time.Time { return now }
	forged := newReq()
	forged.del(DefaultSecretHeader)
	for range 5 {
		a.Identify(forged.r)
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 {
		t.Fatalf("%d warnings, want 1", n)
	}
	now = now.Add(2 * time.Minute)
	a.Identify(forged.r)
	if n := strings.Count(logs.String(), "level=WARN"); n != 2 {
		t.Fatalf("%d warnings after a minute, want 2", n)
	}
}

func TestGroups(t *testing.T) {
	a, _ := newAuth(t, func(c *Config) { c.AllowedGroups, c.AdminGroups = []string{"users"}, []string{"admins"} })
	x := newReq()
	x.set("X-Groups", "users")
	id, _ := a.Identify(x.r)
	if admin, ok := a.Admin(id); !a.Allowed(id) || !ok || admin {
		t.Fatalf("user: allowed %v admin %v/%v", a.Allowed(id), admin, ok)
	}
	x.set("X-Groups", "admins")
	id, _ = a.Identify(x.r)
	if admin, _ := a.Admin(id); a.Allowed(id) || !admin {
		t.Fatalf("admin only: allowed %v admin %v", a.Allowed(id), admin)
	}
	x.del("X-Groups")
	id, _ = a.Identify(x.r)
	if a.Allowed(id) {
		t.Fatal("no groups: allowed")
	}
}

type httptestReq struct{ r *http.Request }

func newReq() *httptestReq {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set(DefaultSecretHeader, secret)
	r.Header.Set("X-User", "ada@example.com")
	return &httptestReq{r: r}
}

func (x *httptestReq) set(k, v string) { x.r.Header.Set(k, v) }
func (x *httptestReq) add(k, v string) { x.r.Header.Add(k, v) }
func (x *httptestReq) del(k string)    { x.r.Header.Del(k) }
