package mock

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestAccessWrites(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	tok := &auth{token: "root@pam!ci=" + CITokenSecret}
	v := func(kv ...string) url.Values {
		out := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			out.Set(kv[i], kv[i+1])
		}
		return out
	}

	// users: name check, password length, unknown group, create and read back
	if r := e.do("POST", "/access/users", root, v("userid", "probe")); r.code != 500 || !strings.Contains(r.raw, "does not look like a valid user name") {
		t.Fatalf("bad name: %s", r.raw)
	}
	if r := e.do("POST", "/access/users", root, v("userid", "carol@pve", "password", "x")); r.code != 400 || !strings.Contains(r.raw, "at least 8 characters") {
		t.Fatalf("short password: %s", r.raw)
	}
	if r := e.do("POST", "/access/users", root, v("userid", "carol@pve", "groups", "nope")); r.code != 500 || !strings.Contains(r.raw, "no such group 'nope'") {
		t.Fatalf("unknown group: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/access/users", root, v("userid", "carol@pve", "password", "carolpass1", "groups", "ops", "email", "c@x", "expire", "1924988400")))
	if r := e.do("POST", "/access/users", root, v("userid", "carol@pve")); r.code != 500 || !strings.Contains(r.raw, "already exists") {
		t.Fatalf("duplicate: %s", r.raw)
	}
	u := e.mustOK(e.do("GET", "/access/users/carol@pve", root, nil)).dataMap(t)
	if u["tokens"] != nil || u["groups"].([]any)[0] != "ops" || u["email"] != "c@x" {
		t.Fatalf("user: %v", u)
	}
	// edit: no delete parameter, '' clears, groups replace or append
	if r := e.do("PUT", "/access/users/carol@pve", root, v("delete", "email")); e.srv.schema != nil && r.code != 400 {
		t.Fatalf("delete accepted: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/access/users/carol@pve", root, v("email", "", "groups", "", "comment", "hi")))
	e.mustOK(e.do("PUT", "/access/users/carol@pve", root, v("groups", "admins", "append", "1")))
	u = e.mustOK(e.do("GET", "/access/users/carol@pve", root, nil)).dataMap(t)
	if u["email"] != nil && u["email"] != "" || len(u["groups"].([]any)) != 1 || u["comment"] != "hi" {
		t.Fatalf("edited: %v", u)
	}

	// password: tokens refused, confirmation checked, length checked
	if r := e.do("PUT", "/access/password", tok, v("userid", "carol@pve", "password", "newpass123")); r.code != 403 || !strings.Contains(r.raw, "not available with API token") {
		t.Fatalf("token password: %s", r.raw)
	}
	if r := e.do("PUT", "/access/password", root, v("userid", "carol@pve", "password", "newpass123")); r.code != 400 || !strings.Contains(r.raw, "password is required to modify user") {
		t.Fatalf("no confirmation: %d %s", r.code, r.raw)
	}
	if r := e.do("PUT", "/access/password", root, v("userid", "carol@pve", "password", "newpass123", "confirmation-password", "wrong")); r.code != 500 || !strings.Contains(r.raw, "invalid credentials") {
		t.Fatalf("bad confirmation: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", "/access/password", root, v("userid", "carol@pve", "password", "newpass123", "confirmation-password", RootPassword)))
	e.login("carol@pve", "newpass123")

	// groups
	e.mustOK(e.do("POST", "/access/groups", root, v("groupid", "probe", "comment", "c")))
	if r := e.do("POST", "/access/groups", root, v("groupid", "probe")); r.code != 500 || !strings.Contains(r.raw, "already exists") {
		t.Fatalf("dup group: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/access/users/carol@pve", root, v("groups", "probe")))
	g := e.mustOK(e.do("GET", "/access/groups/probe", root, nil)).dataMap(t)
	if g["members"].([]any)[0] != "carol@pve" || g["comment"] != "c" {
		t.Fatalf("group: %v", g)
	}

	// roles
	if r := e.do("POST", "/access/roles", root, v("roleid", "R", "privs", "VM.Nope")); r.code != 400 || !strings.Contains(r.raw, "invalid privilege 'VM.Nope'") {
		t.Fatalf("bad priv: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/access/roles", root, v("roleid", "R", "privs", "VM.Audit,Sys.Audit")))
	e.mustOK(e.do("PUT", "/access/roles/R", root, v("privs", "Pool.Audit", "append", "1")))
	if m := e.mustOK(e.do("GET", "/access/roles/R", root, nil)).dataMap(t); len(m) != 3 {
		t.Fatalf("role privs: %v", m)
	}
	if r := e.do("PUT", "/access/roles/PVEAuditor", root, v("privs", "Pool.Audit")); r.code != 500 || !strings.Contains(r.raw, "cannot be modified") {
		t.Fatalf("builtin role: %s", r.raw)
	}

	// tokens: create shows the secret once, regenerate gives a new one
	c := e.mustOK(e.do("POST", "/access/users/carol@pve/token/t1", root, v("comment", "c", "privsep", "1"))).dataMap(t)
	if c["full-tokenid"] != "carol@pve!t1" || c["value"] == "" || c["info"].(map[string]any)["privsep"] != "1" {
		t.Fatalf("token create: %v", c)
	}
	rg := e.mustOK(e.do("PUT", "/access/users/carol@pve/token/t1", root, v("regenerate", "1"))).dataMap(t)
	if rg["value"] == c["value"] || rg["full-tokenid"] != "carol@pve!t1" {
		t.Fatalf("regenerate: %v", rg)
	}
	newTok := &auth{token: "carol@pve!t1=" + rg["value"].(string)}
	if r := e.do("GET", "/version", &auth{token: "carol@pve!t1=" + c["value"].(string)}, nil); r.code != 401 {
		t.Fatalf("old secret still works: %d", r.code)
	}
	e.mustOK(e.do("GET", "/version", newTok, nil))

	// ACL: path check, unknown subjects, add for user, group and token, remove
	if r := e.do("PUT", "/access/acl", root, v("path", "/garbage/x", "users", "carol@pve", "roles", "R")); r.code != 400 || !strings.Contains(r.raw, "invalid ACL path") {
		t.Fatalf("bad path: %s", r.raw)
	}
	if r := e.do("PUT", "/access/acl", root, v("path", "/", "users", "nobody@pve", "roles", "R")); r.code != 500 || !strings.Contains(r.raw, "user 'nobody@pve' does not exist") {
		t.Fatalf("bad user: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/access/acl", root, v("path", "/vms/100", "users", "carol@pve", "roles", "R")))
	e.mustOK(e.do("PUT", "/access/acl", root, v("path", "/", "groups", "probe", "roles", "PVEAuditor", "propagate", "0")))
	e.mustOK(e.do("PUT", "/access/acl", root, v("path", "/storage/local", "tokens", "carol@pve!t1", "roles", "PVEDatastoreUser")))
	p := e.mustOK(e.do("GET", "/access/permissions", root, v("userid", "carol@pve"))).dataMap(t)
	if p["/"].(map[string]any)["Sys.Audit"] != float64(0) || p["/vms/100"].(map[string]any)["VM.Audit"] != float64(1) {
		t.Fatalf("permissions: %v", p)
	}
	countACL := func(match func(map[string]any) bool) int {
		n := 0
		for _, a := range e.mustOK(e.do("GET", "/access/acl", root, nil)).dataList(t) {
			if match(a) {
				n++
			}
		}
		return n
	}
	e.mustOK(e.do("PUT", "/access/acl", root, v("path", "/vms/100", "users", "carol@pve", "roles", "R", "delete", "1")))
	if countACL(func(a map[string]any) bool { return a["ugid"] == "carol@pve" }) != 0 {
		t.Fatal("ACL entry not removed")
	}

	// removing objects removes their ACL entries
	e.mustOK(e.do("DELETE", "/access/users/carol@pve/token/t1", root, nil))
	if countACL(func(a map[string]any) bool { return a["type"] == "token" && a["ugid"] == "carol@pve!t1" }) != 0 {
		t.Fatal("token ACL kept")
	}
	e.mustOK(e.do("DELETE", "/access/groups/probe", root, nil))
	if countACL(func(a map[string]any) bool { return a["ugid"] == "probe" }) != 0 {
		t.Fatal("group ACL kept")
	}
	e.mustOK(e.do("DELETE", "/access/roles/R", root, nil))
	e.mustOK(e.do("DELETE", "/access/users/carol@pve", root, nil))
	if r := e.do("GET", "/access/users/carol@pve", root, nil); r.code != 500 {
		t.Fatalf("user kept: %s", r.raw)
	}
	if r := e.do("DELETE", "/access/users/root@pam", root, nil); r.code != 500 {
		t.Fatalf("root removed: %s", r.raw)
	}

	// alice (PVEAuditor) may not change other users or ACLs, but her own token
	alice := e.loginAlice()
	if r := e.do("PUT", "/access/users/bob@pve", alice, v("comment", "x")); r.code != 403 {
		t.Fatalf("alice edits bob: %d", r.code)
	}
	if r := e.do("PUT", "/access/acl", alice, v("path", "/", "users", "alice@pve", "roles", "Administrator")); r.code != 403 {
		t.Fatalf("alice ACL: %d", r.code)
	}
	e.mustOK(e.do("POST", "/access/users/alice@pve/token/own", alice, v("privsep", "1")))
}

func TestTokenPolicy(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	now := e.clock.Now().Unix()
	e.mustOK(e.do("PUT", "/cluster/options", root, url.Values{"token-policy": {"max-lifetime=86400,require-privilege-separation=1,disallow-expiry-extension=1"}}))
	if r := e.do("POST", "/access/users/alice@pve/token/x", root, url.Values{"privsep": {"0"}, "expire": {fmt.Sprint(now + 3600)}}); r.code != 400 || !strings.Contains(r.raw, "privsep") {
		t.Fatalf("privsep: %s", r.raw)
	}
	if r := e.do("POST", "/access/users/alice@pve/token/x", root, nil); r.code != 400 || !strings.Contains(r.raw, "expire") {
		t.Fatalf("no expiry: %s", r.raw)
	}
	if r := e.do("POST", "/access/users/alice@pve/token/x", root, url.Values{"expire": {fmt.Sprint(now + 2*86400)}}); r.code != 400 {
		t.Fatalf("too long: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/access/users/alice@pve/token/x", root, url.Values{"expire": {fmt.Sprint(now + 3600)}}))
	if r := e.do("PUT", "/access/users/alice@pve/token/x", root, url.Values{"expire": {fmt.Sprint(now + 7200)}}); r.code != 400 {
		t.Fatalf("extension: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/access/users/alice@pve/token/x", root, url.Values{"expire": {fmt.Sprint(now + 1800)}}))
	e.mustOK(e.do("PUT", "/cluster/options", root, url.Values{"token-policy": {"max-lifetime=86400,disallow-expiry-extension=1,allow-extension-on-regenerate=1"}}))
	e.mustOK(e.do("PUT", "/access/users/alice@pve/token/x", root, url.Values{"expire": {fmt.Sprint(now + 7200)}, "regenerate": {"1"}}))
}
