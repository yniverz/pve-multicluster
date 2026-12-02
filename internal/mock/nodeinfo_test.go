package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNodeInfoEndpoints(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	cfg := e.mustOK(e.do("GET", "/nodes/pve1/config", a, nil)).dataMap(t)
	if cfg["location"] != "latitude=50.1109,longitude=8.6821,name=Frankfurt Rack A3" || cfg["digest"] == nil {
		t.Fatalf("config %v", cfg)
	}
	e.mustOK(e.do("PUT", "/nodes/pve1/config", a, url.Values{"location": {"latitude=52.52,longitude=13.40,name=Berlin"}, "digest": {cfg["digest"].(string)}}))
	if r := e.do("PUT", "/nodes/pve1/config", a, url.Values{"location": {"x"}, "digest": {cfg["digest"].(string)}}); r.code != 500 {
		t.Fatalf("stale digest: %d", r.code)
	}
	if r := e.do("PUT", "/nodes/pve1/config", a, url.Values{"location": {"Berlin"}}); r.code != 400 {
		t.Fatalf("location without coordinates: %d", r.code)
	}
	if r := e.do("PUT", "/nodes/pve1/config", a, url.Values{"bogus": {"1"}}); r.code != 400 {
		t.Fatalf("unknown key: %d", r.code)
	}
	if s := e.mustOK(e.do("GET", "/nodes/pve1/subscription", a, nil)).dataMap(t); s["status"] != "active" {
		t.Fatalf("pve1 subscription %v", s)
	}
	if s := e.mustOK(e.do("GET", "/nodes/pve2/subscription", a, nil)).dataMap(t); s["status"] != "notfound" {
		t.Fatalf("pve2 subscription %v", s)
	}
	repos := e.mustOK(e.do("GET", "/nodes/pve1/apt/repositories", a, nil)).dataMap(t)
	// 9.x: PVE and Ceph Squid/Tentacle standard repositories; ceph.sources because Ceph is installed
	if len(repos["standard-repos"].([]any)) != 9 || len(repos["files"].([]any)) != 4 {
		t.Fatalf("repos %v", repos)
	}
	if v := e.mustOK(e.do("GET", "/nodes/pve1/apt/versions", a, nil)).dataList(t); v[1]["Package"] != "pve-manager" {
		t.Fatalf("versions %v", v[1])
	}
	if r := e.mustOK(e.do("GET", "/nodes/pve1/report", a, nil)); !strings.Contains(r.data().(string), "# hostname\npve1") {
		t.Fatalf("report %v", r.data())
	}
	st := e.mustOK(e.do("GET", "/cluster/ceph/status", a, nil)).dataMap(t)
	if st["health"].(map[string]any)["status"] != "HEALTH_WARN" {
		t.Fatalf("ceph %v", st)
	}
	os := e.mustOK(e.do("GET", "/nodes/pve3/qemu/104/agent/get-osinfo", a, nil)).dataMap(t)
	if os["result"].(map[string]any)["id"] != "mswindows" {
		t.Fatalf("osinfo %v", os)
	}
	if r := e.do("GET", "/nodes/pve1/qemu/105/agent/get-osinfo", a, nil); r.code != 500 {
		t.Fatalf("stopped VM osinfo %d", r.code)
	}
	cs := e.mustOK(e.do("GET", "/cluster/status", a, nil)).dataList(t)
	if cs[0]["cluster-id"] == nil {
		t.Fatalf("cluster-id missing: %v", cs[0])
	}
}

func TestWakeOnLAN(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	e.mustOK(e.do("PUT", "/nodes/pve3/config", a, url.Values{"delete": {"wakeonlan"}}))
	if r := e.do("POST", "/nodes/pve3/wakeonlan", a, url.Values{}); r.code != 500 || !strings.Contains(r.status, "No wake on LAN") {
		t.Fatalf("without MAC: %d %s", r.code, r.status)
	}
	e.mustOK(e.do("PUT", "/nodes/pve3/config", a, url.Values{"wakeonlan": {"mac=aa:bb:cc:dd:ee:03"}}))
	if mac := e.mustOK(e.do("POST", "/nodes/pve3/wakeonlan", a, url.Values{})).data(); mac != "aa:bb:cc:dd:ee:03" {
		t.Fatalf("mac %v", mac)
	}
}

func TestNodePowerAndWake(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	e.mustOK(e.do("POST", "/nodes/pve3/status", root, url.Values{"command": {"shutdown"}}))
	e.clock.Advance(3 * time.Second)
	res := e.mustOK(e.do("GET", "/cluster/resources", root, nil)).dataList(t)
	for _, m := range res {
		if m["id"] == "node/pve3" && m["status"] != "offline" {
			t.Fatalf("pve3 after shutdown: %v", m["status"])
		}
		if m["id"] == "qemu/104" && m["status"] != "unknown" {
			t.Fatalf("guest on a down node: %v", m["status"])
		}
	}
	if r := e.do("GET", "/nodes/pve3/status", root, nil); r.code != 595 {
		t.Fatalf("call to a down node: %d %s", r.code, r.status)
	}
	// Wake-on-LAN brings it back after a few seconds; onboot guests start, the others stay stopped
	e.mustOK(e.do("POST", "/nodes/pve3/wakeonlan", root, url.Values{}))
	e.clock.Advance(6 * time.Second)
	st := e.mustOK(e.do("GET", "/nodes/pve3/qemu/104/status/current", root, nil)).dataMap(t)
	if st["status"] != "running" {
		t.Fatalf("onboot guest after wake: %v", st["status"])
	}
	st = e.mustOK(e.do("GET", "/nodes/pve3/qemu/106/status/current", root, nil)).dataMap(t)
	if st["status"] != "stopped" {
		t.Fatalf("guest without onboot after wake: %v", st["status"])
	}
	if r := e.do("POST", "/nodes/pve3/status", root, url.Values{"command": {"halt"}}); r.code != 400 {
		t.Fatalf("bad command: %d", r.code)
	}
}

func TestNodeMaintenance(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	e.mustOK(e.do("PUT", "/nodes/pve3/maintenance", root, url.Values{"maintenance-mode": {"enable"}}))
	lrm := func() map[string]any {
		for _, m := range e.mustOK(e.do("GET", "/cluster/ha/status/current", root, nil)).dataList(t) {
			if m["id"] == "lrm:pve3" {
				return m
			}
		}
		t.Fatal("no lrm:pve3")
		return nil
	}
	if l := lrm(); l["maintenance-request-queued"] != float64(1) || l["maintenance-requested"] != float64(0) {
		t.Fatalf("right after enable: %v", l)
	}
	e.clock.Advance(4 * time.Second)
	if lrm()["maintenance-requested"] != float64(1) {
		t.Fatalf("after enable: %v", lrm())
	}
	e.mustOK(e.do("PUT", "/nodes/pve3/maintenance", root, url.Values{"maintenance-mode": {"disable"}}))
	if lrm()["maintenance-requested"] != float64(0) {
		t.Fatalf("after disable: %v", lrm())
	}
	aud := e.login("auditor@pve", AuditorPassword)
	if r := e.do("PUT", "/nodes/pve3/maintenance", aud, url.Values{"maintenance-mode": {"enable"}}); r.code != 403 {
		t.Fatalf("auditor: %d", r.code)
	}
}
