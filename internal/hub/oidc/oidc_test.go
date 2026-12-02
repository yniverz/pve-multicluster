package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/oidctest"
)

func fakeIdP(t *testing.T, users []oidctest.User) *oidctest.Provider {
	t.Helper()
	idp := oidctest.New("pvemc", "s3cret", users)
	srv := httptest.NewServer(idp)
	t.Cleanup(srv.Close)
	idp.Issuer = srv.URL
	return idp
}

func newProvider(t *testing.T, idp *oidctest.Provider, mod func(*Config)) *Provider {
	t.Helper()
	cfg := Config{Issuer: idp.Issuer, ClientID: "pvemc", ClientSecret: "s3cret", RedirectURL: "https://hub.test/hub/oidc/callback"}
	if mod != nil {
		mod(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// approve plays the browser at the provider: opens the auth URL, picks the
// user (or cancels) and returns the callback query.
func approve(t *testing.T, authURL, sub string, cancel bool) url.Values {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u, _ := url.Parse(authURL)
	resp, err := client.Get(authURL)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("authorize: %v %v", err, resp)
	}
	resp.Body.Close()
	q := u.Query()
	form := url.Values{"redirect_uri": {q.Get("redirect_uri")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")},
		"code_challenge": {q.Get("code_challenge")}, "sub": {sub}}
	if cancel {
		form.Set("cancel", "1")
	}
	resp, err = client.PostForm(u.Scheme+"://"+u.Host+"/approve", form)
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("approve: %v %v", err, resp)
	}
	resp.Body.Close()
	back, _ := url.Parse(resp.Header.Get("Location"))
	if !strings.HasPrefix(back.String(), "https://hub.test/hub/oidc/callback?") {
		t.Fatalf("redirect to %s", back)
	}
	return back.Query()
}

func callback(flowID string, q url.Values) Callback {
	return Callback{FlowID: flowID, State: q.Get("state"), Code: q.Get("code"), Error: q.Get("error"), ErrorDescription: q.Get("error_description")}
}

func TestSignInFlow(t *testing.T) {
	idp := fakeIdP(t, oidctest.DefaultUsers)
	p := newProvider(t, idp, func(c *Config) {
		c.AdminGroups = []string{"pvemc-admins"}
		c.AllowedGroups = []string{"pvemc-users"}
	})
	ctx := context.Background()
	authURL, flowID, err := p.Start(ctx, Flow{Next: "/cluster/lab"})
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(authURL)
	if q.Query().Get("code_challenge_method") != "S256" || q.Query().Get("nonce") == "" || !strings.Contains(q.Query().Get("scope"), "openid") {
		t.Fatalf("auth URL %s", authURL)
	}
	back := approve(t, authURL, "u-ada", false)
	f, id, err := p.Finish(ctx, callback(flowID, back))
	if err != nil {
		t.Fatal(err)
	}
	if f.Next != "/cluster/lab" || id.Subject != "u-ada" || id.Username != "ada" || id.Email != "ada@example.test" || id.Issuer != idp.Issuer {
		t.Fatalf("flow %+v identity %+v", f, id)
	}
	if admin, ok := p.Admin(id); !admin || !ok || !p.Allowed(id) {
		t.Fatalf("ada admin=%v ok=%v allowed=%v", admin, ok, p.Allowed(id))
	}
	// The flow is single use.
	if _, _, err := p.Finish(ctx, callback(flowID, back)); !errors.Is(err, ErrFlow) {
		t.Fatalf("replay: %v", err)
	}
}

func TestGroupsFromUserinfo(t *testing.T) {
	idp := fakeIdP(t, []oidctest.User{{Subject: "u-z", PreferredUsername: "zed", Groups: []string{"ops"}, GroupsInUserinfo: true}})
	p := newProvider(t, idp, nil)
	authURL, flowID, err := p.Start(context.Background(), Flow{})
	if err != nil {
		t.Fatal(err)
	}
	_, id, err := p.Finish(context.Background(), callback(flowID, approve(t, authURL, "u-z", false)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(id.Groups, []string{"ops"}) {
		t.Fatalf("groups %v", id.Groups)
	}
	if admin, ok := p.Admin(id); admin || ok {
		t.Fatal("no admin groups configured: flag must be left alone")
	}
}

func TestRejectedCallbacks(t *testing.T) {
	idp := fakeIdP(t, oidctest.DefaultUsers)
	p := newProvider(t, idp, nil)
	ctx := context.Background()

	// cancelled at the provider
	authURL, flowID, _ := p.Start(ctx, Flow{Next: "/x"})
	f, _, err := p.Finish(ctx, callback(flowID, approve(t, authURL, "", true)))
	if !errors.Is(err, ErrDenied) || f.Next != "/x" {
		t.Fatalf("cancel: %v %+v", err, f)
	}

	// a callback from another browser (no or wrong flow cookie) or with a forged state
	authURL, flowID, _ = p.Start(ctx, Flow{})
	back := approve(t, authURL, "u-bob", false)
	if _, _, err := p.Finish(ctx, callback("other", back)); !errors.Is(err, ErrFlow) {
		t.Fatalf("wrong cookie: %v", err)
	}
	forged := callback(flowID, back)
	forged.State = "forged"
	if _, _, err := p.Finish(ctx, forged); !errors.Is(err, ErrFlow) {
		t.Fatalf("forged state: %v", err)
	}
	// the real callback still works after the forged one
	if _, id, err := p.Finish(ctx, callback(flowID, back)); err != nil || id.Subject != "u-bob" {
		t.Fatalf("real callback after forged: %v", err)
	}

	// an expired flow
	authURL, flowID, _ = p.Start(ctx, Flow{})
	back = approve(t, authURL, "u-bob", false)
	p.Now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if _, _, err := p.Finish(ctx, callback(flowID, back)); !errors.Is(err, ErrFlow) {
		t.Fatalf("expired: %v", err)
	}
	p.Now = time.Now

	// a wrong client secret fails the exchange
	bad := newProvider(t, idp, func(c *Config) { c.ClientSecret = "wrong" })
	authURL, flowID, _ = bad.Start(ctx, Flow{})
	if _, _, err := bad.Finish(ctx, callback(flowID, approve(t, authURL, "u-bob", false))); !errors.Is(err, ErrProvider) {
		t.Fatalf("bad secret: %v", err)
	}
}

func TestProviderDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	p, err := New(Config{Issuer: srv.URL, ClientID: "c", RedirectURL: "https://hub.test/cb"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Start(context.Background(), Flow{}); !errors.Is(err, ErrProvider) {
		t.Fatalf("down: %v", err)
	}
}

func TestGroupsClaimShapes(t *testing.T) {
	cases := []struct {
		in   any
		want []string
	}{
		{[]any{"a", "b", 3}, []string{"a", "b"}},
		{"solo", []string{"solo"}},
		{map[string]any{"admin": map[string]any{"x": "y"}, "dev": true}, []string{"admin", "dev"}},
		{nil, nil},
		{42.0, nil},
	}
	for _, c := range cases {
		if got := groupsOf(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("groupsOf(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	if got := SplitList(" a, b c,,"); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("SplitList: %v", got)
	}
}
