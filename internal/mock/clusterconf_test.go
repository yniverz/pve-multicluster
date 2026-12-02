package mock

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestClusterConfig(t *testing.T) {
	e := newEnv(t, Options{})
	aud := e.login("auditor@pve", AuditorPassword)
	l := e.mustOK(e.do("GET", "/cluster/config/nodes", aud, nil)).dataList(t)
	if len(l) != 3 || l[0]["name"] != "pve1" || l[0]["nodeid"] != "1" || l[0]["quorum_votes"] != "1" || l[0]["ring0_addr"] != "10.10.0.11" {
		t.Fatalf("nodes: %v", l)
	}
	j := e.mustOK(e.do("GET", "/cluster/config/join?node=pve2", aud, nil)).dataMap(t)
	tot := j["totem"].(map[string]any)
	nl := j["nodelist"].([]any)
	if j["preferred_node"] != "pve2" || tot["cluster_name"] != "lab" || len(nl) != 3 || nl[1].(map[string]any)["pve_addr"] != "10.10.0.12" || j["pve-version"] == nil {
		t.Fatalf("join info: %v", j)
	}
	root := e.login("root@pam", RootPassword)
	if r := e.do("POST", "/cluster/config", root, form("clustername", "x")); !strings.Contains(r.raw, "already exists") {
		t.Fatalf("create on a cluster: %s", r.raw)
	}
}

func TestClusterCreateJoin(t *testing.T) {
	e := newEnv(t, Options{Scenario: "fresh"})
	root := e.login("root@pam", RootPassword)
	if r := e.do("GET", "/cluster/config/nodes", root, nil); !strings.Contains(r.raw, "is this node part of a cluster?") {
		t.Fatalf("standalone nodes: %s", r.raw)
	}
	if tot := e.mustOK(e.do("GET", "/cluster/config/totem", root, nil)).dataMap(t); len(tot) != 0 {
		t.Fatalf("standalone totem: %v", tot)
	}
	alice := e.loginAlice()
	if r := e.do("POST", "/cluster/config", alice, form("clustername", "c1")); r.code != 403 {
		t.Fatalf("non-root create: %s", r.raw)
	}
	if r := e.do("POST", "/cluster/config", root, form("clustername", "c1", "link0", "10.10.0.21,priority=300")); r.code != 400 {
		t.Fatalf("bad priority: %s", r.raw)
	}
	upid := e.mustOK(e.do("POST", "/cluster/config", root, form("clustername", "c1", "link0", "10.10.0.21", "link1", "address=10.20.0.21,priority=10"))).data().(string)
	if !strings.Contains(upid, ":clustercreate:c1:") {
		t.Fatalf("upid: %s", upid)
	}
	e.clock.Advance(2 * time.Second)
	if st, exit := e.taskStatus(root, upid); st != "stopped" || exit != "OK" {
		t.Fatalf("create task: %s %s", st, exit)
	}
	n := e.mustOK(e.do("GET", "/cluster/config/nodes", root, nil)).dataList(t)
	if len(n) != 1 || n[0]["ring1_addr"] != "10.20.0.21" {
		t.Fatalf("after create: %v", n)
	}
	if tot := e.mustOK(e.do("GET", "/cluster/config/totem", root, nil)).dataMap(t); tot["cluster_name"] != "c1" || len(tot["interface"].(map[string]any)) != 2 {
		t.Fatalf("totem: %v", tot)
	}

	// back to standalone; join: bad fingerprint, wrong password (task error), success
	reset := func() {
		r, err := http.Post(e.hs.URL+"/mock/reset-cluster", "", nil)
		if err != nil || r.StatusCode != 204 {
			t.Fatalf("reset: %v %v", err, r)
		}
	}
	reset()
	fp := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	if r := e.do("POST", "/cluster/config/join", root, form("hostname", "10.10.0.11", "fingerprint", "AB:CD", "password", "x")); r.code != 400 || r.errors()["fingerprint"] == nil {
		t.Fatalf("bad fingerprint: %s", r.raw)
	}
	upid = e.mustOK(e.do("POST", "/cluster/config/join", root, form("hostname", "10.10.0.11", "fingerprint", fp, "password", "wrong"))).data().(string)
	e.clock.Advance(2 * time.Second)
	if _, exit := e.taskStatus(root, upid); exit != "401 authentication failure" {
		t.Fatalf("wrong password: %s", exit)
	}
	upid = e.mustOK(e.do("POST", "/cluster/config/join", root, form("hostname", "10.10.0.11", "fingerprint", fp, "password", RootPassword, "link0", "10.10.0.21"))).data().(string)
	if !strings.Contains(upid, ":clusterjoin:") {
		t.Fatalf("join upid: %s", upid)
	}
	e.clock.Advance(2 * time.Second)
	// the node now has the cluster's key: the old ticket is gone
	if r := e.do("GET", "/cluster/status", root, nil); r.code != 401 {
		t.Fatalf("old ticket after join: %s", r.raw)
	}
	root = e.login("root@pam", RootPassword)
	n = e.mustOK(e.do("GET", "/cluster/config/nodes", root, nil)).dataList(t)
	if len(n) != 2 || n[0]["name"] != "peer-10-10-0-11" || n[1]["nodeid"] != "2" {
		t.Fatalf("after join: %v", n)
	}
	reset()

	// a node with guests cannot join
	s := newEnv(t, Options{Scenario: "single"})
	sr := s.login("root@pam", RootPassword)
	if r := s.do("POST", "/cluster/config/join", sr, form("hostname", "10.10.0.11", "fingerprint", fp, "password", RootPassword)); !strings.Contains(r.raw, "this host already contains virtual guests") {
		t.Fatalf("join with guests: %s", r.raw)
	}
}
