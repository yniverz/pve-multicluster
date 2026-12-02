package mock

import (
	"strings"
	"testing"
	"time"
)

// The cases follow what PVE 9.3.1 answered when probed (see CLAUDE.md, HA).
func TestHAResources(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	aud := e.login("auditor@pve", AuditorPassword)
	const R = "/cluster/ha/resources"

	list := e.mustOK(e.do("GET", R, aud, nil)).dataList(t)
	if len(list) != 4 || list[0]["sid"] != "vm:101" || list[0]["max_restart"] != nil || list[0]["failback"] != nil {
		t.Fatalf("seed resources (only set keys): %v", list)
	}
	digest := list[0]["digest"].(string)
	if r := e.do("POST", R, aud, form("sid", "105")); r.code != 403 {
		t.Fatalf("auditor add: %s", r.raw)
	}
	for _, c := range []struct {
		args []string
		msg  string
	}{
		{[]string{"sid", "foo:1"}, "unknown section type 'foo'"},
		{[]string{"sid", "vm:999"}, "resource 'vm:999' does not exist in cluster"},
		{[]string{"sid", "vm:101"}, "create resource failed: resource ID 'vm:101' already defined"},
	} {
		if r := e.do("POST", R, root, form(c.args...)); r.code != 500 || !strings.Contains(r.raw, c.msg) {
			t.Fatalf("%v: %s", c.args, r.raw)
		}
	}
	if r := e.do("POST", R, root, form("sid", "105", "group", "x")); r.code != 400 || !strings.Contains(r.errors()["group"].(string), "invalid configuration ID 'x'") {
		t.Fatalf("group on 9.x: %s", r.raw)
	}
	if r := e.do("PUT", R+"/vm:101", root, form("state", "nope")); r.code != 400 || !strings.Contains(r.errors()["state"].(string), "'started, stopped, enabled, disabled, ignored'") {
		t.Fatalf("bad state: %s", r.raw)
	}

	// a bare VMID names the guest; only the given keys are stored
	e.mustOK(e.do("POST", R, root, form("sid", "105", "state", "stopped", "max_restart", "2", "comment", "probe", "failback", "0")))
	got := e.mustOK(e.do("GET", R+"/vm:105", aud, nil)).dataMap(t)
	if got["state"] != "stopped" || got["max_restart"] != float64(2) || got["failback"] != float64(0) || got["max_relocate"] != nil || got["digest"] == digest {
		t.Fatalf("created: %v", got)
	}
	if g2 := e.mustOK(e.do("GET", R+"/105", aud, nil)).dataMap(t); g2["sid"] != "vm:105" {
		t.Fatalf("bare get: %v", g2)
	}
	if r := e.do("GET", R+"/vm:104", aud, nil); r.code != 500 || !strings.Contains(r.raw, "no such resource 'vm:104'") {
		t.Fatalf("missing: %s", r.raw)
	}
	if r := e.do("PUT", R+"/vm:105", root, form("comment", "x", "digest", digest)); !strings.Contains(r.raw, "update resources config failed: detected modified configuration") {
		t.Fatalf("stale digest: %s", r.raw)
	}
	e.mustOK(e.do("PUT", R+"/vm:105", root, form("delete", "comment,failback", "max_relocate", "0")))
	got = e.mustOK(e.do("GET", R+"/vm:105", aud, nil)).dataMap(t)
	if got["comment"] != nil || got["failback"] != nil || got["max_relocate"] != float64(0) {
		t.Fatalf("after delete: %v", got)
	}

	// the CRM carries out a requested state
	e.mustOK(e.do("PUT", R+"/vm:105", root, form("state", "started")))
	e.clock.Advance(3 * time.Second)
	e.mustOK(e.do("GET", R, aud, nil)) // the CRM's turn
	e.clock.Advance(2 * time.Second)
	if st := e.mustOK(e.do("GET", "/nodes/pve1/qemu/105/status/current", aud, nil)).dataMap(t); st["status"] != "running" {
		t.Fatalf("HA start: %v", st["status"])
	}
	svc := haService(t, e, aud, "vm:105")
	if svc["state"] != "started" || svc["failback"] != float64(1) || svc["auto-rebalance"] != float64(1) || svc["max_relocate"] != float64(0) {
		t.Fatalf("service entry: %v", svc)
	}

	// migrate answers at once, the move follows
	m := e.mustOK(e.do("POST", R+"/vm:105/migrate", root, form("node", "pve3"))).dataMap(t)
	if m["sid"] != "vm:105" || m["requested-node"] != "pve3" {
		t.Fatalf("migrate: %v", m)
	}
	e.clock.Advance(2 * time.Second)
	e.mustOK(e.do("GET", R, aud, nil))
	e.clock.Advance(4 * time.Second)
	if svc := haService(t, e, aud, "vm:105"); svc["node"] != "pve3" {
		t.Fatalf("after migrate: %v", svc)
	}
	if m := e.mustOK(e.do("POST", R+"/vm:105/relocate", root, form("node", "nonode"))).dataMap(t); m["requested-node"] != "nonode" {
		t.Fatalf("relocate to an unknown node is queued too: %v", m)
	}

	// removing purges from rules by default
	e.mustOK(e.do("DELETE", R+"/vm:102", root, nil))
	for _, r := range e.mustOK(e.do("GET", "/cluster/ha/rules", aud, nil)).dataList(t) {
		if strings.Contains(r["resources"].(string), "vm:102") {
			t.Fatalf("vm:102 still in a rule: %v", r)
		}
	}
	e.mustOK(e.do("DELETE", R+"/vm:103", root, form("purge", "0")))
	if r := e.mustOK(e.do("GET", "/cluster/ha/rules/ha-group-prod-nodes", aud, nil)).dataMap(t); !strings.Contains(r["resources"].(string), "vm:103") {
		t.Fatalf("purge=0 keeps rules: %v", r)
	}
}

func haService(t *testing.T, e *testEnv, a *auth, sid string) map[string]any {
	t.Helper()
	for _, x := range e.mustOK(e.do("GET", "/cluster/ha/status/current", a, nil)).dataList(t) {
		if x["sid"] == sid {
			return x
		}
	}
	t.Fatalf("no status entry for %s", sid)
	return nil
}

func TestHARules(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	aud := e.login("auditor@pve", AuditorPassword)
	const U = "/cluster/ha/rules"

	rules := e.mustOK(e.do("GET", U, aud, nil)).dataList(t)
	if len(rules) != 2 || rules[0]["affinity"] != "positive" || rules[0]["order"] != float64(1) || rules[1]["affinity"] != "negative" {
		t.Fatalf("seed rules: %v", rules)
	}
	digest := rules[0]["digest"].(string)
	e.mustOK(e.do("POST", "/cluster/ha/resources", root, form("sid", "ct:203", "state", "stopped")))
	e.mustOK(e.do("POST", "/cluster/ha/resources", root, form("sid", "vm:105", "state", "disabled")))

	for _, c := range []struct {
		args  []string
		field string
		msg   string
	}{
		{[]string{"rule", "1x", "type", "node-affinity", "resources", "ct:203", "nodes", "pve1"}, "rule", "invalid configuration ID '1x'"},
		{[]string{"rule", "na", "type", "node-affinity", "resources", "ct:203"}, "nodes", "property is missing and it is not optional"},
		{[]string{"rule", "ra", "type", "resource-affinity", "resources", "ct:203,vm:105"}, "affinity", "property is missing and it is not optional"},
		{[]string{"rule", "ra", "type", "resource-affinity", "resources", "ct:203,vm:105", "affinity", "positive", "nodes", "pve1"}, "nodes", "property is not defined in schema"},
	} {
		if r := e.do("POST", U, root, form(c.args...)); r.code != 400 || !strings.Contains(r.errors()[c.field].(string), c.msg) {
			t.Fatalf("%v: %s", c.args, r.raw)
		}
	}
	for _, c := range []struct {
		args []string
		msg  string
	}{
		{[]string{"rule", "web-apart", "type", "resource-affinity", "resources", "ct:203,vm:105", "affinity", "positive"}, "create ha rule failed: HA rule 'web-apart' already defined"},
		{[]string{"rule", "na", "type", "node-affinity", "resources", "ct:201", "nodes", "pve1"}, "create ha rule failed: cannot use unmanaged resource(s) ct:201."},
		{[]string{"rule", "na", "type", "node-affinity", "resources", "ct:203", "nodes", "nonode"}, "create ha rule failed: cannot use non-existent node(s) nonode."},
		{[]string{"rule", "ra", "type", "resource-affinity", "resources", "ct:203", "affinity", "negative"}, "Rule 'ra' is invalid.\nresources: rule is ineffective as there are less than two resources"},
		{[]string{"rule", "na", "type", "node-affinity", "resources", "vm:101", "nodes", "pve3"}, "resources: resource 'vm:101' is already used in another node affinity rule"},
	} {
		if r := e.do("POST", U, root, form(c.args...)); r.code != 500 || !strings.Contains(r.body["message"].(string), c.msg) {
			t.Fatalf("%v: %s", c.args, r.raw)
		}
	}
	// disabled rules are not checked; nodes and resources come back sorted
	e.mustOK(e.do("POST", U, root, form("rule", "solo", "type", "resource-affinity", "resources", "ct:203", "affinity", "negative", "disable", "1")))
	e.mustOK(e.do("POST", U, root, form("rule", "pin", "type", "node-affinity", "resources", "vm:105,ct:203", "nodes", "pve3:2,pve1", "strict", "1", "comment", "c")))
	pin := e.mustOK(e.do("GET", U+"/pin", aud, nil)).dataMap(t)
	if pin["nodes"] != "pve1,pve3:2" || pin["resources"] != "ct:203,vm:105" || pin["strict"] != float64(1) || pin["affinity"] != "positive" || pin["order"] != float64(4) {
		t.Fatalf("pin: %v", pin)
	}
	if l := e.mustOK(e.do("GET", U, aud, form("type", "resource-affinity"))).dataList(t); len(l) != 2 {
		t.Fatalf("type filter: %v", l)
	}
	if l := e.mustOK(e.do("GET", U, aud, form("resource", "vm:105"))).dataList(t); len(l) != 1 || l[0]["rule"] != "pin" {
		t.Fatalf("resource filter: %v", l)
	}

	if r := e.do("PUT", U+"/pin", root, form("comment", "x")); r.code != 400 || r.errors()["type"] == nil {
		t.Fatalf("put without type: %s", r.raw)
	}
	if r := e.do("PUT", U+"/pin", root, form("type", "resource-affinity")); !strings.Contains(r.raw, "update HA rules failed: unexpected property 'type'") {
		t.Fatalf("put other type: %s", r.raw)
	}
	if r := e.do("PUT", U+"/pin", root, form("type", "node-affinity", "comment", "y", "digest", digest)); !strings.Contains(r.raw, "update HA rules failed: detected modified configuration") {
		t.Fatalf("stale digest: %s", r.raw)
	}
	e.mustOK(e.do("PUT", U+"/pin", root, form("type", "node-affinity", "delete", "comment,strict", "disable", "1")))
	pin = e.mustOK(e.do("GET", U+"/pin", aud, nil)).dataMap(t)
	if pin["comment"] != nil || pin["strict"] != nil || pin["disable"] != float64(1) {
		t.Fatalf("pin after edit: %v", pin)
	}
	if r := e.do("PUT", U+"/solo", root, form("type", "resource-affinity", "delete", "disable")); r.code != 500 || !strings.Contains(r.raw, "update HA rules failed: 400 Rule 'solo' is invalid.") {
		t.Fatalf("enable an ineffective rule: %s", r.raw)
	}
	e.mustOK(e.do("DELETE", U+"/solo", root, nil))
	// removing the last resource of a rule removes the rule
	e.mustOK(e.do("DELETE", "/cluster/ha/resources/ct:203", root, nil))
	e.mustOK(e.do("DELETE", "/cluster/ha/resources/vm:105", root, nil))
	if r := e.do("GET", U+"/pin", aud, nil); r.code != 500 {
		t.Fatalf("pin should be gone: %s", r.raw)
	}
}

func TestHAStatusAndArm(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	aud := e.login("auditor@pve", AuditorPassword)
	fencing := func() map[string]any {
		for _, x := range e.mustOK(e.do("GET", "/cluster/ha/status/current", aud, nil)).dataList(t) {
			if x["type"] == "fencing" {
				return x
			}
		}
		t.Fatal("no fencing entry")
		return nil
	}
	if f := fencing(); f["armed-state"] != "armed" || f["status"] != "armed (CRM watchdog active)" {
		t.Fatalf("fencing: %v", f)
	}
	if r := e.do("POST", "/cluster/ha/status/disarm-ha", root, nil); r.code != 400 || r.errors()["resource-mode"] == nil {
		t.Fatalf("disarm without mode: %s", r.raw)
	}
	if r := e.do("POST", "/cluster/ha/status/disarm-ha", aud, form("resource-mode", "freeze")); r.code != 403 {
		t.Fatalf("auditor disarm: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/cluster/ha/status/disarm-ha", root, form("resource-mode", "freeze")))
	if f := fencing(); f["armed-state"] != "disarming" {
		t.Fatalf("disarming: %v", f)
	}
	e.clock.Advance(4 * time.Second)
	if f := fencing(); f["armed-state"] != "disarmed" || f["resource_mode"] != "freeze" {
		t.Fatalf("disarmed: %v", f)
	}
	if svc := haService(t, e, aud, "vm:101"); svc["state"] != "freeze" {
		t.Fatalf("frozen service: %v", svc)
	}
	e.mustOK(e.do("POST", "/cluster/ha/status/disarm-ha", root, form("resource-mode", "ignore"))) // twice: 200
	e.mustOK(e.do("POST", "/cluster/ha/status/arm-ha", root, nil))
	e.mustOK(e.do("POST", "/cluster/ha/status/arm-ha", root, nil))
	if f := fencing(); f["armed-state"] != "armed" {
		t.Fatalf("armed again: %v", f)
	}
	ms := e.mustOK(e.do("GET", "/cluster/ha/status/manager_status", aud, nil)).dataMap(t)
	if ms["manager_status"].(map[string]any)["master_node"] != "pve1" {
		t.Fatalf("manager status: %v", ms)
	}

	// 9.x: groups are gone
	if r := e.do("GET", "/cluster/ha/groups", aud, nil); r.code != 500 || !strings.Contains(r.raw, "cannot index groups: ha groups have been migrated to rules") {
		t.Fatalf("9.x groups: %s", r.raw)
	}
}

func TestHAGroups84(t *testing.T) {
	e := newEnv(t, Options{Version: "8.4"})
	root := e.login("root@pam", RootPassword)
	const G = "/cluster/ha/groups"
	e.mustOK(e.do("POST", G, root, form("group", "edge", "nodes", "pve3:1,pve2:2", "restricted", "1", "comment", "c")))
	g := e.mustOK(e.do("GET", G+"/edge", root, nil)).dataMap(t)
	if g["nodes"] != "pve2:2,pve3:1" || g["restricted"] != float64(1) || g["nofailback"] != nil {
		t.Fatalf("group: %v", g)
	}
	e.mustOK(e.do("PUT", G+"/edge", root, form("delete", "restricted,comment", "nofailback", "1", "digest", g["digest"].(string))))
	g = e.mustOK(e.do("GET", G+"/edge", root, nil)).dataMap(t)
	if g["restricted"] != nil || g["comment"] != nil || g["nofailback"] != float64(1) {
		t.Fatalf("group after edit: %v", g)
	}
	e.mustOK(e.do("POST", "/cluster/ha/resources", root, form("sid", "vm:105", "group", "edge")))
	if r := e.do("DELETE", G+"/edge", root, nil); r.code != 500 {
		t.Fatalf("delete used group: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/cluster/ha/resources/vm:105", root, form("delete", "group")))
	e.mustOK(e.do("DELETE", G+"/edge", root, nil))
	if r := e.do("POST", "/cluster/ha/status/arm-ha", root, nil); r.code != 501 {
		t.Fatalf("8.4 arm: %s", r.raw)
	}
	for _, x := range e.mustOK(e.do("GET", "/cluster/ha/status/current", root, nil)).dataList(t) {
		if x["type"] == "fencing" || x["failback"] != nil {
			t.Fatalf("8.4 status entry: %v", x)
		}
	}
}
