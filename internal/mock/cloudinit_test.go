package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCloudInit(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/105"
	list := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, x := range e.mustOK(e.do("GET", vm+"/cloudinit", a, nil)).dataList(t) {
			out[x["key"].(string)] = x
		}
		return out
	}
	// stopped: the image is built at the next start, nothing is pending
	if l := list(); l["ciuser"]["value"] != "ci" || l["ciuser"]["pending"] != nil || l["cipassword"]["value"] != "**********" {
		t.Fatalf("stopped list: %v", l)
	}
	if cfg := e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t); cfg["cipassword"] != "**********" {
		t.Fatalf("password not masked: %v", cfg["cipassword"])
	}
	e.mustOK(e.do("POST", vm+"/status/start", a, nil))
	e.clock.Advance(3 * time.Second)

	// running: keys apply at once, the image is out of date until regenerated
	e.mustOK(e.do("PUT", vm+"/config", a, url.Values{"ciuser": {"bob"}, "cipassword": {"secret1"}, "delete": {"searchdomain"}}))
	if p := e.mustOK(e.do("GET", vm+"/pending", a, nil)).dataList(t); func() bool {
		for _, x := range p {
			if x["pending"] != nil {
				return true
			}
		}
		return false
	}() {
		t.Fatalf("cloud-init keys went to pending: %v", p)
	}
	l := list()
	if l["ciuser"]["value"] != "ci" || l["ciuser"]["pending"] != "bob" {
		t.Fatalf("ciuser: %v", l["ciuser"])
	}
	if l["cipassword"]["pending"] != "**********" || l["searchdomain"]["delete"] != float64(1) {
		t.Fatalf("password/searchdomain: %v %v", l["cipassword"], l["searchdomain"])
	}
	e.mustOK(e.do("PUT", vm+"/cloudinit", a, nil))
	for k, x := range list() {
		if x["pending"] != nil || x["delete"] != nil {
			t.Fatalf("still pending after regenerate: %s %v", k, x)
		}
	}
	if r := e.do("PUT", "/nodes/pve1/qemu/101/cloudinit", a, nil); r.code != 500 {
		t.Fatalf("regenerate without drive: %d", r.code)
	}
}

func TestMonitor(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/105"
	run := func(cmd string) resp { return e.do("POST", vm+"/monitor", a, url.Values{"command": {cmd}}) }
	if r := run("info status"); r.code != 500 || !strings.Contains(r.status, "not running") {
		t.Fatalf("stopped VM: %d %s", r.code, r.status)
	}
	e.mustOK(e.do("POST", vm+"/status/start", a, nil))
	e.clock.Advance(3 * time.Second)
	if out := e.mustOK(run("info status")).data().(string); out != "VM status: running\r\n" {
		t.Fatalf("info status: %q", out)
	}
	if out := e.mustOK(run("help")).data().(string); !strings.Contains(out, "info [subcommand]") {
		t.Fatalf("help: %q", out)
	}
	e.mustOK(run("stop"))
	if out := e.mustOK(run("info status")).data().(string); !strings.Contains(out, "paused") {
		t.Fatalf("after stop: %q", out)
	}
	e.mustOK(run("cont"))
	if r := run("bogus"); r.code != 500 || !strings.Contains(r.status, "limiting to root user") {
		t.Fatalf("unknown command: %d %s", r.code, r.status)
	}
}
