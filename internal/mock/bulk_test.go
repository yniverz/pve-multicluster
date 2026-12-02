package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNodeBulkActions(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)

	upid := e.mustOK(e.do("POST", "/nodes/pve1/startall", a, url.Values{"vms": {"105,203"}, "force": {"1"}})).data().(string)
	if m := upidRe.FindStringSubmatch(upid); m == nil || m[5] != "startall" || m[6] != "" {
		t.Fatalf("UPID %q", upid)
	}
	e.clock.Advance(5 * time.Second)
	if st, exit := e.taskStatus(a, upid); st != "stopped" || exit != "OK" {
		t.Fatalf("startall: %s %s", st, exit)
	}
	for _, p := range []string{"/nodes/pve1/qemu/105", "/nodes/pve1/lxc/203"} {
		if s := guestStatus(t, e, a, p); s["status"] != "running" {
			t.Fatalf("%s: %v", p, s["status"])
		}
	}
	log := strings.Join(e.taskLogLines(a, upid), "\n")
	if !strings.Contains(log, "Starting VM 105") || !strings.Contains(log, "Starting CT 203") {
		t.Fatalf("log:\n%s", log)
	}

	upid = e.mustOK(e.do("POST", "/nodes/pve1/stopall", a, url.Values{"vms": {"105,203"}, "timeout": {"30"}})).data().(string)
	e.clock.Advance(5 * time.Second)
	if log := strings.Join(e.taskLogLines(a, upid), "\n"); !strings.Contains(log, "Stopping CT 203 (timeout = 30 seconds)") {
		t.Fatalf("stopall log:\n%s", log)
	}
	if _, exit := e.taskStatus(a, upid); exit != "OK" {
		t.Fatalf("stopall: %s", exit)
	}
	if s := guestStatus(t, e, a, "/nodes/pve1/qemu/105"); s["status"] != "stopped" {
		t.Fatalf("105 after stopall: %v", s["status"])
	}

	// migrateall moves the listed guests; the target must not be the node itself
	if r := e.do("POST", "/nodes/pve1/migrateall", a, url.Values{"target": {"pve1"}}); r.code != 500 {
		t.Fatalf("migrate to self: %d", r.code)
	}
	upid = e.mustOK(e.do("POST", "/nodes/pve1/migrateall", a, url.Values{"target": {"pve2"}, "vms": {"203"}})).data().(string)
	e.clock.Advance(5 * time.Second)
	if _, exit := e.taskStatus(a, upid); exit != "OK" {
		t.Fatalf("migrateall: %s", exit)
	}
	if e.srv.st.guests[203].Node != "pve2" {
		t.Fatalf("203 on %s", e.srv.st.guests[203].Node)
	}
}

func TestClusterBulkActions(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)

	// repeated keys carry the array; 106 is already running (and not HA managed), so the task fails for it
	upid := e.mustOK(e.do("POST", "/cluster/bulk-action/guest/start", a, url.Values{"vms": {"106", "105"}})).data().(string)
	if m := upidRe.FindStringSubmatch(upid); m == nil || m[5] != "bulk-start" {
		t.Fatalf("UPID %q", upid)
	}
	e.clock.Advance(5 * time.Second)
	if _, exit := e.taskStatus(a, upid); exit != "Some guests failed to start: 106" {
		t.Fatalf("exit %q", exit)
	}
	if s := guestStatus(t, e, a, "/nodes/pve1/qemu/105"); s["status"] != "running" {
		t.Fatalf("105: %v", s["status"])
	}

	upid = e.mustOK(e.do("POST", "/cluster/bulk-action/guest/shutdown", a, url.Values{"vms": {"105"}, "force-stop": {"1"}})).data().(string)
	e.clock.Advance(6 * time.Second)
	if _, exit := e.taskStatus(a, upid); exit != "OK" {
		t.Fatalf("shutdown: %s", exit)
	}

	e.mustOK(e.do("GET", "/cluster/bulk-action/guest", a, nil))
	v8 := newEnv(t, Options{Version: "8.4"})
	a8 := v8.login("root@pam", RootPassword)
	if r := v8.do("POST", "/cluster/bulk-action/guest/start", a8, url.Values{"vms": {"105"}}); r.code != 501 {
		t.Fatalf("8.4 bulk-action: %d", r.code)
	}
}
