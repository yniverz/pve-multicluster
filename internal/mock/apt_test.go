package mock

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAptUpdatesAndHistory(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve1/apt"
	ups := e.mustOK(e.do("GET", N+"/update", a, nil)).dataList(t)
	if len(ups) < 5 || ups[0]["Package"] != "pve-manager" || ups[0]["OldVersion"] != "9.3.1" || ups[0]["Version"] != "9.3.2" {
		t.Fatalf("updates %v", ups)
	}
	upid := e.mustOK(e.do("POST", N+"/update", a, nil)).data().(string)
	e.clock.Advance(5 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "OK" || !strings.Contains(upid, ":aptupdate:") {
		t.Fatalf("apt update %s %s", upid, ex)
	}
	if s := e.mustOK(e.do("GET", N+"/changelog?name=passwd", a, nil)).data().(string); !strings.HasPrefix(s, "shadow (1:4.17.4-2+deb13u1) trixie-security; urgency=medium") {
		t.Fatalf("changelog %q", s)
	}
	if s := e.mustOK(e.do("GET", N+"/changelog?name=nope", a, nil)).data().(string); !strings.Contains(s, "Unable to locate package nope") {
		t.Fatalf("changelog unknown %q", s)
	}
	groups := e.mustOK(e.do("GET", N+"/update-changelogs", a, nil)).dataList(t)
	shadow := 0
	for _, g := range groups {
		if g["source"] == "shadow" {
			shadow = len(g["packages"].([]any))
		}
	}
	if shadow != 2 {
		t.Fatalf("groups %v", groups)
	}
	h := e.mustOK(e.do("GET", N+"/history", a, nil)).dataList(t)
	if len(h) != 3 || h[2]["error"] == nil {
		t.Fatalf("history %v", h)
	}
	if l := e.mustOK(e.do("GET", N+"/history?limit=1", a, nil)).dataList(t); len(l) != 1 || l[0]["start-time"] != h[2]["start-time"] {
		t.Fatalf("limit %v", l)
	}
	if l := e.mustOK(e.do("GET", N+"/history?package=zfsutils-linux", a, nil)).dataList(t); len(l) != 1 {
		t.Fatalf("package filter %v", l)
	}
	st := fmt.Sprint(int64(num64(h[1]["start-time"])))
	if s := e.mustOK(e.do("GET", N+"/termlog?start-time="+st, a, nil)).data().(string); !strings.Contains(s, "Setting up zfsutils-linux") || strings.Contains(s, "\x1b[") {
		t.Fatalf("termlog %q", s)
	}
	if s := e.mustOK(e.do("GET", N+"/termlog?format=styled&start-time="+st, a, nil)).data().(string); !strings.Contains(s, "\x1b[1m") {
		t.Fatalf("styled %q", s)
	}
	if r := e.do("GET", N+"/termlog?start-time=1", a, nil); r.code != 404 || !strings.Contains(r.raw, "no terminal output found") {
		t.Fatalf("termlog none %d %s", r.code, r.raw)
	}
	if l := e.mustOK(e.do("GET", N+"/transaction-changelogs?start-time="+st, a, nil)).dataList(t); len(l) < 2 {
		t.Fatalf("tx changelogs %v", l)
	}
	if l := e.mustOK(e.do("GET", N+"/installed-changelog?name=pve-manager", a, nil)).dataList(t); len(l) != 2 || l[0]["version"] != "9.3.1" {
		t.Fatalf("installed %v", l)
	}
	if r := e.do("GET", N+"/installed-changelog?name=nope", a, nil); r.code != 404 {
		t.Fatalf("installed unknown %d", r.code)
	}
	old := newEnv(t, Options{Version: "9.1"})
	oa := old.login("root@pam", RootPassword)
	if r := old.do("GET", N+"/history", oa, nil); r.code != 501 {
		t.Fatalf("9.1 history %d", r.code)
	}
}

func TestAptRepositories(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	R := "/nodes/pve1/apt/repositories"
	get := func() map[string]any { return e.mustOK(e.do("GET", R, a, nil)).dataMap(t) }
	status := func(d map[string]any, h string) any {
		for _, s := range d["standard-repos"].([]any) {
			if m := s.(map[string]any); m["handle"] == h {
				return m["status"]
			}
		}
		return "?"
	}
	d := get()
	dg := d["digest"].(string)
	if status(d, "enterprise") != float64(0) || status(d, "no-subscription") != float64(1) || status(d, "test") != nil {
		t.Fatalf("std %v", d["standard-repos"])
	}
	ent := "/etc/apt/sources.list.d/pve-enterprise.sources"
	e.mustOK(e.do("POST", R, a, url.Values{"path": {ent}, "index": {"0"}, "enabled": {"1"}, "digest": {dg}}))
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"path": {ent}, "index": {"0"}, "enabled": {"0"}, "digest": {dg}}, "detected modified configuration"},
		{url.Values{"path": {ent}, "index": {"5"}, "enabled": {"0"}}, "invalid index - 5"},
		{url.Values{"path": {"/etc/apt/nope.list"}, "index": {"0"}}, "invalid path - /etc/apt/nope.list"},
	} {
		if r := e.do("POST", R, a, c.form); r.code != 500 || !strings.Contains(r.raw, c.want) {
			t.Fatalf("%v: %d %s", c.form, r.code, r.raw)
		}
	}
	d = get()
	if status(d, "enterprise") != float64(1) {
		t.Fatalf("enabled %v", d["standard-repos"])
	}
	e.mustOK(e.do("PUT", R, a, url.Values{"handle": {"test"}}))
	e.mustOK(e.do("PUT", R, a, url.Values{"handle": {"ceph-squid-test"}}))
	if r := e.do("PUT", R, a, url.Values{"handle": {"nope"}}); r.code != 500 || !strings.Contains(r.raw, "no standard repository for handle 'nope' on host product 'pve' and suite 'trixie'") {
		t.Fatalf("bad handle %d %s", r.code, r.raw)
	}
	d = get()
	if status(d, "test") != float64(1) || status(d, "ceph-squid-test") != float64(1) {
		t.Fatalf("added %v", d["standard-repos"])
	}
	for _, f := range d["files"].([]any) {
		m := f.(map[string]any)
		if m["path"] == "/etc/apt/sources.list.d/proxmox.sources" && len(m["repositories"].([]any)) != 2 {
			t.Fatalf("test repo not appended to proxmox.sources: %v", m)
		}
	}
	// apt update fails while the enterprise repository is on without a subscription (pve2 has none)
	e.mustOK(e.do("POST", "/nodes/pve2/apt/repositories", a, url.Values{"path": {ent}, "index": {"0"}, "enabled": {"1"}}))
	upid := e.mustOK(e.do("POST", "/nodes/pve2/apt/update", a, nil)).data().(string)
	e.clock.Advance(5 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "command 'apt-get update' failed: exit code 100" {
		t.Fatalf("update with enterprise %s", ex)
	}
	au := e.login("auditor@pve", AuditorPassword)
	if r := e.do("PUT", R, au, url.Values{"handle": {"test"}}); r.code != 403 {
		t.Fatalf("auditor %d", r.code)
	}
	e8 := newEnv(t, Options{Version: "8.4"})
	a8 := e8.login("root@pam", RootPassword)
	d8 := e8.mustOK(e8.do("GET", R, a8, nil)).dataMap(t)
	if f := d8["files"].([]any)[0].(map[string]any); f["file-type"] != "list" || f["path"] != "/etc/apt/sources.list" {
		t.Fatalf("8.4 files %v", f)
	}
}
