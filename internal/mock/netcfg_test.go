package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func ifaceMap(l []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, x := range l {
		out[x["iface"].(string)] = x
	}
	return out
}

func TestNodeNetworkPendingApplyRevert(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve1/network"
	r := e.mustOK(e.do("GET", N, a, nil))
	if r.body["changes"] != nil {
		t.Fatalf("changes without pending: %v", r.body["changes"])
	}
	// create a VLAN-aware bridge: pending, with a diff
	e.mustOK(e.do("POST", N, a, url.Values{"iface": {"vmbr9"}, "type": {"bridge"}, "cidr": {"10.99.0.1/24"},
		"autostart": {"1"}, "bridge_vlan_aware": {"1"}, "comments": {"lab"}}))
	r = e.mustOK(e.do("GET", N, a, nil))
	l := ifaceMap(r.dataList(t))
	b := l["vmbr9"]
	if b == nil || b["method"] != "static" || b["bridge_vids"] != "2-4094" || b["comments"] != "lab\n" || b["active"] != nil {
		t.Fatalf("new bridge %v", b)
	}
	d, _ := r.body["changes"].(string)
	if !strings.Contains(d, "+++ /etc/network/interfaces.new") || !strings.Contains(d, "+iface vmbr9 inet static") || !strings.Contains(d, "+\tbridge-vlan-aware yes") {
		t.Fatalf("diff %s", d)
	}
	// validation as PVE: duplicate name, second gateway, port in use, named VLAN without device, OVS
	for _, c := range []struct {
		form url.Values
		code int
		want string
	}{
		{url.Values{"iface": {"vmbr9"}, "type": {"bridge"}}, 400, "interface already exists"},
		{url.Values{"iface": {"vmbr8"}, "type": {"bridge"}, "cidr": {"10.98.0.1/24"}, "gateway": {"10.98.0.254"}}, 400, "Default gateway already exists on interface 'vmbr0'."},
		{url.Values{"iface": {"vmbr7"}, "type": {"bridge"}, "bridge_ports": {"eno1"}}, 400, "eno1 is already used on interface 'vmbr0'."},
		{url.Values{"iface": {"vlan61"}, "type": {"vlan"}}, 500, "missing vlan-raw-device option"},
		{url.Values{"iface": {"vmbr6"}, "type": {"OVSBridge"}}, 500, "Open VSwitch is not installed"},
	} {
		if r := e.do("POST", N, a, c.form); r.code != c.code || !strings.Contains(r.raw, c.want) {
			t.Fatalf("%v: %d %s", c.form, r.code, r.raw)
		}
	}
	// VLAN by name derives device and tag; a bond with LACP
	e.mustOK(e.do("POST", N, a, url.Values{"iface": {"vmbr9.50"}, "type": {"vlan"}}))
	e.mustOK(e.do("POST", N, a, url.Values{"iface": {"bond0"}, "type": {"bond"}, "slaves": {"enp65s0f0"}, "bond_mode": {"802.3ad"}, "bond_xmit_hash_policy": {"layer3+4"}}))
	l = ifaceMap(e.mustOK(e.do("GET", N, a, nil)).dataList(t))
	if l["vmbr9.50"]["vlan-raw-device"] != "vmbr9" || l["vmbr9.50"]["vlan-id"] != "50" || l["bond0"]["bond_mode"] != "802.3ad" {
		t.Fatalf("vlan/bond %v %v", l["vmbr9.50"], l["bond0"])
	}
	// a parent of a VLAN cannot go
	if r := e.do("DELETE", N+"/vmbr9", a, nil); r.code != 500 || !strings.Contains(r.raw, "unable to find parent 'vmbr9'") {
		t.Fatalf("parent: %d %s", r.code, r.raw)
	}
	// PUT needs type and recomputes the method from the request
	if r := e.do("PUT", N+"/vmbr9", a, url.Values{"comments": {"x"}}); r.code != 400 || r.errors()["type"] == nil {
		t.Fatalf("no type: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", N+"/vmbr9", a, url.Values{"type": {"bridge"}, "mtu": {"9000"}}))
	g := e.mustOK(e.do("GET", N+"/vmbr9", a, nil)).dataMap(t)
	if g["method"] != "manual" || g["mtu"] != "9000" || g["comments"] != "lab\n" {
		t.Fatalf("put %v", g)
	}
	// revert drops everything
	e.mustOK(e.do("DELETE", N, a, nil))
	r = e.mustOK(e.do("GET", N, a, nil))
	if ifaceMap(r.dataList(t))["vmbr9"] != nil || r.body["changes"] != nil {
		t.Fatalf("after revert %v", r.body)
	}
	// apply: a task that moves pending to applied
	e.mustOK(e.do("POST", N, a, url.Values{"iface": {"vmbr5"}, "type": {"bridge"}, "autostart": {"1"}}))
	upid := e.mustOK(e.do("PUT", N, a, nil)).data().(string)
	if !strings.Contains(upid, ":srvreload:networking:") {
		t.Fatalf("upid %s", upid)
	}
	e.clock.Advance(3 * time.Second)
	if st, ex := e.taskStatus(a, upid); st != "stopped" || ex != "OK" {
		t.Fatalf("apply %s %s", st, ex)
	}
	r = e.mustOK(e.do("GET", N, a, nil))
	if v := ifaceMap(r.dataList(t))["vmbr5"]; v == nil || num64(v["active"]) != 1 || r.body["changes"] != nil {
		t.Fatalf("applied %v", r.body)
	}
	// OVS on the node that has it; physical NICs edit IP settings
	e.mustOK(e.do("POST", "/nodes/pve2/network", a, url.Values{"iface": {"vmbr6"}, "type": {"OVSBridge"}}))
	e.mustOK(e.do("POST", "/nodes/pve2/network", a, url.Values{"iface": {"mgmt0"}, "type": {"OVSIntPort"}, "ovs_bridge": {"vmbr6"}, "ovs_tag": {"20"}}))
	if l := ifaceMap(e.mustOK(e.do("GET", "/nodes/pve2/network", a, nil)).dataList(t)); l["vmbr6"]["ovs_ports"] != "mgmt0" {
		t.Fatalf("ovs %v", l["vmbr6"])
	}
	e.mustOK(e.do("PUT", "/nodes/pve2/network/eno2", a, url.Values{"type": {"eth"}, "mtu": {"9000"}}))
	au := e.login("auditor@pve", AuditorPassword)
	if r := e.do("POST", N, au, url.Values{"iface": {"vmbr4"}, "type": {"bridge"}}); r.code != 403 {
		t.Fatalf("auditor: %d", r.code)
	}
}
