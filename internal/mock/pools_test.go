package mock

import (
	"strings"
	"testing"
)

func TestPoolWrites(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	aud := e.login("auditor@pve", AuditorPassword)

	if r := e.do("POST", "/pools", aud, form("poolid", "probe")); r.code != 403 {
		t.Fatalf("auditor create: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/pools", root, form("poolid", "probe", "comment", "Probe pool")))
	for _, c := range []struct{ id, code, msg string }{
		{"probe", "500", "pool 'probe' already exists"},
		{"nope/child", "500", "parent 'nope' of pool 'nope/child' does not exist"},
		{"probe/a/b/c", "400", "nested too deeply (max levels = 3)"},
		{"bad name", "403", "Permission check failed (, Pool.Allocate)"},
	} {
		if r := e.do("POST", "/pools", root, form("poolid", c.id)); !strings.Contains(r.raw, c.msg) {
			t.Fatalf("create %s: %d %s", c.id, r.code, r.raw)
		}
	}
	e.mustOK(e.do("POST", "/pools", root, form("poolid", "probe/child", "comment", "kid")))
	e.mustOK(e.do("POST", "/pools", root, form("poolid", "probe/child/grand")))

	// members: a guest in another pool needs allow-move; unknown IDs are ignored
	if r := e.do("PUT", "/pools", root, form("poolid", "probe", "vms", "101,999")); !strings.Contains(r.raw, "belongs already to pool 'prod' and 'allow-move' is not set") {
		t.Fatalf("move without allow-move: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/pools", root, form("poolid", "probe", "vms", "101,999", "allow-move", "1", "storage", "local,nostore")))
	p := e.mustOK(e.do("GET", "/pools?poolid=probe", aud, nil)).dataList(t)[0]
	m := p["members"].([]any)
	if p["comment"] != "Probe pool" || len(m) != 2 || m[0].(map[string]any)["vmid"] != float64(101) || m[1].(map[string]any)["id"] != "storage/pve1/local" {
		t.Fatalf("members: %v", p)
	}
	if r := e.do("DELETE", "/pools?poolid=probe", root, nil); !strings.Contains(r.raw, "is not empty (contains pool 'probe/child')") {
		t.Fatalf("delete parent: %s", r.raw)
	}
	e.mustOK(e.do("DELETE", "/pools?poolid=probe/child/grand", root, nil))
	e.mustOK(e.do("DELETE", "/pools?poolid=probe/child", root, nil))
	if r := e.do("DELETE", "/pools?poolid=probe", root, nil); !strings.Contains(r.raw, "is not empty (contains VM 101)") {
		t.Fatalf("delete with guest: %s", r.raw)
	}
	if r := e.do("PUT", "/pools", root, form("poolid", "probe", "vms", "102", "delete", "1")); !strings.Contains(r.raw, "VM 102 is not a pool member") {
		t.Fatalf("remove non-member: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/pools", root, form("poolid", "probe", "vms", "101", "delete", "1", "comment", "")))
	if r := e.do("DELETE", "/pools?poolid=probe", root, nil); !strings.Contains(r.raw, "contains storage 'local'") {
		t.Fatalf("delete with storage: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/pools", root, form("poolid", "probe", "storage", "local", "delete", "1")))
	if p := e.mustOK(e.do("GET", "/pools?poolid=probe", aud, nil)).dataList(t)[0]; p["comment"] != nil || len(p["members"].([]any)) != 0 {
		t.Fatalf("emptied: %v", p)
	}
	e.mustOK(e.do("DELETE", "/pools?poolid=probe", root, nil))
	if r := e.do("PUT", "/pools", root, form("poolid", "probe", "comment", "x")); !strings.Contains(r.raw, "update pools failed: pool 'probe' does not exist") {
		t.Fatalf("update missing: %s", r.raw)
	}
	if r := e.do("GET", "/cluster/resources", aud, nil); strings.Contains(r.raw, "/pool/probe") {
		t.Fatalf("pool still listed: %s", r.raw)
	}
}
