package mock

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRealms(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	aud := e.login("auditor@pve", AuditorPassword)

	l := e.mustOK(e.do("GET", "/access/domains", nil, nil)).dataList(t)
	if len(l) != 2 || l[0]["realm"] != "pam" || l[1]["default"] != float64(1) {
		t.Fatalf("list: %v", l)
	}
	// built-in types cannot be added or removed; required properties per type
	if r := e.do("POST", "/access/domains", root, form("realm", "xx", "type", "pve")); r.code != 500 {
		t.Fatalf("builtin create: %s", r.raw)
	}
	if r := e.do("DELETE", "/access/domains/pam", root, nil); r.code != 500 {
		t.Fatalf("builtin delete: %s", r.raw)
	}
	if r := e.do("POST", "/access/domains", root, form("realm", "corp", "type", "ldap", "server1", "ldap.example")); r.code != 400 || !strings.Contains(r.raw, "base_dn") {
		t.Fatalf("missing base_dn: %s", r.raw)
	}
	if r := e.do("POST", "/access/domains", root, form("realm", "corp", "type", "ldap", "base_dn", "dc=x", "user_attr", "uid", "server1", "ldap.invalid", "check-connection", "1")); !strings.Contains(r.raw, "add auth server failed: Name or service not known") {
		t.Fatalf("check-connection: %s", r.raw)
	}
	if r := e.do("POST", "/access/domains", root, form("realm", "corp", "type", "ldap", "base_dn", "dc=x", "user_attr", "uid", "server1", "ldap.example", "client-id", "x")); r.code != 400 {
		t.Fatalf("foreign property: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/access/domains", root, form("realm", "corp", "type", "ldap", "base_dn", "dc=x", "user_attr", "uid",
		"server1", "ldap.example", "password", "bindpw", "default", "1", "tfa", "type=oath,step=30", "sync-defaults-options", "scope=both,enable-new=0")))
	l = e.mustOK(e.do("GET", "/access/domains", nil, nil)).dataList(t)
	if l[1]["default"] != nil || l[2]["realm"] != "corp" || l[2]["default"] != float64(1) || l[2]["tfa"] != "oath" {
		t.Fatalf("default moved: %v", l)
	}
	g := e.mustOK(e.do("GET", "/access/domains/corp", aud, nil)).dataMap(t)
	if g["password"] != nil || g["base_dn"] != "dc=x" || g["digest"] == nil || g["tfa"] != "type=oath,step=30" {
		t.Fatalf("get: %v", g)
	}
	if r := e.do("PUT", "/access/domains/corp", aud, form("comment", "x")); r.code != 403 {
		t.Fatalf("auditor edit: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/access/domains/corp", root, form("comment", "Corporate", "delete", "default,tfa", "digest", g["digest"].(string))))
	if r := e.do("PUT", "/access/domains/corp", root, form("comment", "x", "digest", g["digest"].(string))); r.code != 500 {
		t.Fatalf("stale digest: %s", r.raw)
	}

	// sync: dry run writes nothing, a real run adds users and the group
	upid := e.mustOK(e.do("POST", "/access/domains/corp/sync", root, form("dry-run", "1"))).data().(string)
	if !strings.Contains(upid, ":auth-realm-sync-test:corp:") {
		t.Fatalf("dry upid: %s", upid)
	}
	e.clock.Advance(2 * time.Second)
	if lines := e.taskLogLines(root, upid); !strings.HasPrefix(lines[0], "(dry test run) starting sync for realm corp") {
		t.Fatalf("dry log: %v", lines)
	}
	if e.srv.st.users["jdoe@corp"] != nil {
		t.Fatal("dry run wrote users")
	}
	upid = e.mustOK(e.do("POST", "/access/domains/corp/sync", root, form("scope", "both"))).data().(string)
	e.clock.Advance(2 * time.Second)
	if st, exit := e.taskStatus(root, upid); st != "stopped" || exit != "OK" {
		t.Fatalf("sync: %s %s", st, exit)
	}
	if u := e.srv.st.users["jdoe@corp"]; u == nil || u.Enable || !contains(u.Groups, "staff-corp") {
		t.Fatalf("synced user: %+v", u)
	}
	if r := e.do("POST", "/access/domains/pve/sync", root, form("scope", "users")); r.code != 500 {
		t.Fatalf("pve sync: %s", r.raw)
	}

	// sync jobs
	if r := e.do("POST", "/cluster/jobs/realm-sync/nightly", root, form("realm", "pve", "schedule", "daily")); r.code != 500 {
		t.Fatalf("job for pve: %s", r.raw)
	}
	if r := e.do("POST", "/cluster/jobs/realm-sync/nightly", root, form("realm", "corp", "schedule", "bogus")); r.code != 400 {
		t.Fatalf("bad schedule: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/cluster/jobs/realm-sync/nightly", root, form("realm", "corp", "schedule", "02:00", "scope", "users", "comment", "c")))
	jl := e.mustOK(e.do("GET", "/cluster/jobs/realm-sync", root, nil)).dataList(t)
	if len(jl) != 1 || jl[0]["id"] != "nightly" || jl[0]["next-run"] == nil || jl[0]["scope"] != "users" || jl[0]["last-run"] != nil {
		t.Fatalf("jobs: %v", jl)
	}
	e.mustOK(e.do("PUT", "/cluster/jobs/realm-sync/nightly", root, form("enabled", "0", "delete", "comment", "schedule", "03:00")))
	j := e.mustOK(e.do("GET", "/cluster/jobs/realm-sync/nightly", root, nil)).dataMap(t)
	if j["enabled"] != float64(0) || j["comment"] != nil || j["schedule"] != "03:00" {
		t.Fatalf("job: %v", j)
	}
	e.mustOK(e.do("DELETE", "/cluster/jobs/realm-sync/nightly", root, nil))
	e.mustOK(e.do("DELETE", "/access/domains/corp", root, nil))
	if e.srv.st.users["jdoe@corp"] == nil {
		t.Fatal("users of a removed realm are kept")
	}
}

func TestOpenIDLogin(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	if r := e.do("POST", "/access/openid/auth-url", nil, form("realm", "pve", "redirect-url", "https://hub/x")); !strings.Contains(r.raw, "wrong realm type (pve != openid)") {
		t.Fatalf("pve realm: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/access/domains", root, form("realm", "sso", "type", "openid", "issuer-url", "https://idp.invalid", "client-id", "pve")))
	if r := e.do("POST", "/access/openid/auth-url", nil, form("realm", "sso", "redirect-url", "https://hub/x")); !strings.Contains(r.raw, "Name or service not known") {
		t.Fatalf("unreachable issuer: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/access/domains/sso", root, form("issuer-url", "https://idp.example", "autocreate", "1")))
	if r := e.do("PUT", "/access/domains/sso", root, form("username-claim", "email")); r.code != 400 {
		t.Fatalf("username-claim changed: %s", r.raw)
	}

	redirect := "https://hub.example/hub/openid/callback"
	authURL := e.mustOK(e.do("POST", "/access/openid/auth-url", nil, form("realm", "sso", "redirect-url", redirect))).data().(string)
	u, err := url.Parse(authURL)
	if err != nil || u.Path != "/mock-openid/authorize" || u.Query().Get("redirect_uri") != redirect {
		t.Fatalf("auth url: %s", authURL)
	}
	res, err := http.Get(e.hs.URL + u.RequestURI())
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	m := regexp.MustCompile(`href="(/mock-openid/approve\?[^"]+user=newuser[^"]*)"`).FindStringSubmatch(string(page))
	if m == nil {
		t.Fatalf("authorize page: %s", page)
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err = noFollow.Get(e.hs.URL + strings.ReplaceAll(m[1], "&amp;", "&"))
	if err != nil || res.StatusCode != 302 {
		t.Fatalf("approve: %v %v", err, res)
	}
	back, _ := url.Parse(res.Header.Get("Location"))
	q := back.Query()
	if !strings.HasPrefix(back.String(), redirect) || q.Get("code") == "" || q.Get("state") != u.Query().Get("state") {
		t.Fatalf("redirect: %s", back)
	}
	if r := e.do("POST", "/access/openid/login", nil, form("code", q.Get("code"), "state", "other", "redirect-url", redirect)); r.code != 401 {
		t.Fatalf("wrong state: %s", r.raw)
	}
	// the code was used up by the failed attempt; a new round trip signs in
	authURL = e.mustOK(e.do("POST", "/access/openid/auth-url", nil, form("realm", "sso", "redirect-url", redirect))).data().(string)
	u, _ = url.Parse(authURL)
	res, _ = noFollow.Get(e.hs.URL + "/mock-openid/approve?" + url.Values{"state": {u.Query().Get("state")}, "user": {"newuser"}}.Encode())
	back, _ = url.Parse(res.Header.Get("Location"))
	d := e.mustOK(e.do("POST", "/access/openid/login", nil, form("code", back.Query().Get("code"), "state", back.Query().Get("state"), "redirect-url", redirect))).dataMap(t)
	if d["username"] != "newuser@sso" || !strings.HasPrefix(d["ticket"].(string), "PVE:newuser@sso:") {
		t.Fatalf("login: %v", d)
	}
}
