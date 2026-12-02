// SPDX-License-Identifier: AGPL-3.0-or-later

package server_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/server"
)

type userOut struct {
	ID         int64
	Username   string
	Admin      bool
	Password   bool
	BreakGlass bool
}

func TestUserAdministration(t *testing.T) {
	h := newHub(t, true)
	a := h.admin()

	// create, with validation and uniqueness
	if r := a.do("POST", "/hub/api/users", map[string]any{"username": "bob", "password": "short"}); r.status != 400 {
		t.Fatalf("short password: %d %s", r.status, r.body)
	}
	var bob userOut
	r := a.do("POST", "/hub/api/users", map[string]any{"username": "bob", "password": "bob password 1"})
	r.data(t, &bob)
	if r.status != 200 || bob.Username != "bob" || bob.Admin || !bob.Password {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	if r := a.do("POST", "/hub/api/users", map[string]any{"username": "bob", "password": "bob password 1"}); r.status != 409 {
		t.Fatalf("duplicate: %d %s", r.status, r.body)
	}

	var list []userOut
	a.do("GET", "/hub/api/users", nil).data(t, &list)
	if len(list) != 2 || list[0].Username != "admin" || !list[0].BreakGlass || list[1].Username != "bob" {
		t.Fatalf("list: %+v", list)
	}

	// a non-admin cannot administer
	b := h.client()
	if r := b.do("POST", "/hub/api/login", map[string]string{"username": "bob", "password": "bob password 1"}); r.status != 200 {
		t.Fatalf("bob login: %d %s", r.status, r.body)
	}
	b.loadCSRF()
	if r := b.do("GET", "/hub/api/users", nil); r.status != 403 {
		t.Fatalf("non-admin list: %d", r.status)
	}

	// the last admin keeps the flag and cannot be deleted
	adminID := list[0].ID
	if r := a.do("PUT", fmt.Sprintf("/hub/api/users/%d", adminID), map[string]any{"admin": false}); r.status != 409 || r.code() != "last_admin" {
		t.Fatalf("demote last admin: %d %s", r.status, r.body)
	}
	if r := a.do("DELETE", fmt.Sprintf("/hub/api/users/%d", adminID), nil); r.status != 409 {
		t.Fatalf("delete last admin: %d %s", r.status, r.body)
	}

	// a new password ends bob's sessions
	if r := a.do("PUT", fmt.Sprintf("/hub/api/users/%d", bob.ID), map[string]any{"admin": true, "password": "bob password 2"}); r.status != 200 {
		t.Fatalf("update bob: %d %s", r.status, r.body)
	}
	if r := b.do("GET", "/hub/api/users", nil); r.status != 401 {
		t.Fatalf("bob's session after password reset: %d", r.status)
	}

	// now two admins: the first may be demoted; deleting bob removes him
	if r := a.do("PUT", fmt.Sprintf("/hub/api/users/%d", adminID), map[string]any{"admin": false}); r.status != 200 {
		t.Fatalf("demote with another admin: %d %s", r.status, r.body)
	}
	if r := a.do("GET", "/hub/api/users", nil); r.status != 403 {
		t.Fatalf("demoted admin still administers: %d", r.status)
	}
}

func TestOwnPassword(t *testing.T) {
	h := newHub(t, true)
	a := h.admin()
	other := h.client()
	if r := other.do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "correct horse battery"}); r.status != 200 {
		t.Fatalf("second session: %d", r.status)
	}
	other.loadCSRF()
	if r := a.do("PUT", "/hub/api/session/password", map[string]string{"current": "wrong", "password": "new admin password"}); r.status != 400 {
		t.Fatalf("wrong current: %d %s", r.status, r.body)
	}
	if r := a.do("PUT", "/hub/api/session/password", map[string]string{"current": "correct horse battery", "password": "new admin password"}); r.status != 200 {
		t.Fatalf("change: %d %s", r.status, r.body)
	}
	// this session stays, the other one ends
	if r := a.do("GET", "/hub/api/session", nil); r.status != 200 {
		t.Fatalf("own session: %d", r.status)
	}
	if r := other.do("GET", "/hub/api/settings", nil); r.status != 401 {
		t.Fatalf("other session: %d", r.status)
	}
	if r := h.client().do("POST", "/hub/api/login", map[string]string{"username": "admin", "password": "new admin password"}); r.status != 200 {
		t.Fatalf("login with new password: %d", r.status)
	}
}

func TestClusterOrderAndConsent(t *testing.T) {
	h := newHub(t, true)
	a := h.admin()
	for _, id := range []string{"b-one", "a-two"} {
		r := a.do("POST", "/hub/api/clusters", map[string]any{"id": id, "name": id, "consentText": "  Authorised use only.  ",
			"nodes": []map[string]string{{"url": h.fake.URL(), "fingerprint": h.fake.Fingerprint()}}})
		if r.status != 200 {
			t.Fatalf("create %s: %d %s", id, r.status, r.body)
		}
	}
	ids := func() []string {
		var views []struct {
			ID          string
			ConsentText string
		}
		a.do("GET", "/hub/api/clusters", nil).data(t, &views)
		out := []string{}
		for _, v := range views {
			out = append(out, v.ID)
			if v.ConsentText != "Authorised use only." {
				t.Fatalf("consent text %q", v.ConsentText)
			}
		}
		return out
	}
	if got := fmt.Sprint(ids()); got != "[b-one a-two]" {
		t.Fatalf("creation order: %s", got)
	}
	if r := a.do("PUT", "/hub/api/cluster-order", map[string]any{"ids": []string{"a-two"}}); r.status != 400 {
		t.Fatalf("incomplete order: %d %s", r.status, r.body)
	}
	if r := a.do("PUT", "/hub/api/cluster-order", map[string]any{"ids": []string{"a-two", "a-two"}}); r.status != 400 {
		t.Fatalf("duplicate in order: %d %s", r.status, r.body)
	}
	if r := a.do("PUT", "/hub/api/cluster-order", map[string]any{"ids": []string{"a-two", "b-one"}}); r.status != 200 {
		t.Fatalf("order: %d %s", r.status, r.body)
	}
	if got := fmt.Sprint(ids()); got != "[a-two b-one]" {
		t.Fatalf("new order: %s", got)
	}

	var settings struct {
		Startup struct {
			OIDC           any
			TrustedProxies []string
		}
	}
	a.do("GET", "/hub/api/settings", nil).data(t, &settings)
	if settings.Startup.OIDC != nil || settings.Startup.TrustedProxies == nil {
		t.Fatalf("startup config: %+v", settings)
	}
}

func TestOwnPasswordNotForSSOOnlyUsers(t *testing.T) {
	h := newHub(t, true)
	h.admin()
	ctx := context.Background()
	u, err := h.st.CreateOIDCUser(ctx, "dana", "https://idp.example", "sub-1", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	cur, err := auth.NewSessions(h.st, false).Create(ctx, rec, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	c := h.client()
	srvURL, _ := url.Parse(h.srv.URL)
	c.c.Jar.SetCookies(srvURL, rec.Result().Cookies())
	c.csrf = cur.Session.CSRF
	if r := c.do("PUT", "/hub/api/session/password", map[string]string{"password": "a new password 1"}); r.status != 409 || r.code() != "no_password" {
		t.Fatalf("SSO-only user set a password: %d %s", r.status, r.body)
	}
	if r := h.client().do("POST", "/hub/api/login", map[string]string{"username": "dana", "password": "a new password 1"}); r.status == 200 {
		t.Fatal("password sign-in works for an SSO-only user")
	}
}

// AGPL-3.0 section 13: everyone, signed in or not, learns where the source is.
func TestAboutIsPublic(t *testing.T) {
	h := newHubWith(t, true, func(o *server.Options) { o.SourceURL = "https://example.com/src"; o.Version = "1.2.3" })
	var about struct {
		Version, License, SourceURL string
		Notices                     []string
	}
	r := h.client().do("GET", "/hub/api/about", nil)
	r.data(t, &about)
	if r.status != 200 || about.SourceURL != "https://example.com/src" || about.Version != "1.2.3" || about.License != "AGPL-3.0-or-later" || about.Notices == nil {
		t.Fatalf("about: %d %s", r.status, r.body)
	}
}
