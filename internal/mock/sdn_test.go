package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func sdnByID(l []map[string]any, key string) map[string]map[string]any {
	m := map[string]map[string]any{}
	for _, x := range l {
		m[x[key].(string)] = x
	}
	return m
}

func TestSDNPendingStates(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	S := "/cluster/sdn"
	// seeded objects are applied: no state in the pending view
	p := sdnByID(e.mustOK(e.do("GET", S+"/zones?pending=1", a, nil)).dataList(t), "zone")
	if p["dmz"]["state"] != nil || p["dmz"]["digest"] != nil || p["vlans"]["bridge"] != "vmbr1" {
		t.Fatalf("seed %v", p)
	}
	e.mustOK(e.do("POST", S+"/zones", a, url.Values{"type": {"simple"}, "zone": {"lab1"}, "mtu": {"1450"}}))
	if r := e.do("POST", S+"/zones", a, url.Values{"type": {"simple"}, "zone": {"lab1"}}); r.code != 500 || !strings.Contains(r.raw, "sdn zone object ID 'lab1' already defined") {
		t.Fatalf("dup %d %s", r.code, r.raw)
	}
	z := e.mustOK(e.do("GET", S+"/zones/lab1?pending=1", a, nil)).dataMap(t)
	if z["state"] != "new" || z["pending"].(map[string]any)["mtu"] != float64(1450) || z["mtu"] != nil {
		t.Fatalf("new %v", z)
	}
	// default view: current values with digest; running view: without the new zone
	d := e.mustOK(e.do("GET", S+"/zones/lab1", a, nil)).dataMap(t)
	if d["mtu"] != float64(1450) || len(d["digest"].(string)) != 40 {
		t.Fatalf("default %v", d)
	}
	if r := sdnByID(e.mustOK(e.do("GET", S+"/zones?running=1", a, nil)).dataList(t), "zone"); r["lab1"] != nil || r["dmz"] == nil {
		t.Fatalf("running %v", r)
	}
	// change and delete keys on the applied VNet
	e.mustOK(e.do("PUT", S+"/vnets/dmznet", a, url.Values{"delete": {"alias"}, "isolate-ports": {"1"}}))
	v := sdnByID(e.mustOK(e.do("GET", S+"/vnets?pending=1", a, nil)).dataList(t), "vnet")["dmznet"]
	pend := v["pending"].(map[string]any)
	if v["state"] != "changed" || pend["alias"] != "deleted" || pend["isolate-ports"] != float64(1) || v["alias"] == nil {
		t.Fatalf("changed %v", v)
	}
	// digest and unknown delete keys
	if r := e.do("PUT", S+"/zones/lab1", a, url.Values{"mtu": {"1400"}, "digest": {strings.Repeat("0", 40)}}); r.code != 500 || !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("digest %d %s", r.code, r.raw)
	}
	if r := e.do("PUT", S+"/zones/lab1", a, url.Values{"delete": {"bogus"}}); r.code != 500 || !strings.Contains(r.raw, "no such option 'bogus'") {
		t.Fatalf("delete bogus %d %s", r.code, r.raw)
	}
	if r := e.do("PUT", S+"/zones/lab1", a, url.Values{"type": {"vlan"}}); r.code != 400 {
		t.Fatalf("type %d", r.code)
	}
	// removing the applied VLAN VNet shows it as deleted
	e.mustOK(e.do("DELETE", S+"/vnets/vlan30", a, nil))
	v = sdnByID(e.mustOK(e.do("GET", S+"/vnets?pending=1", a, nil)).dataList(t), "vnet")["vlan30"]
	if v["state"] != "deleted" || len(v["pending"].(map[string]any)) != 0 || v["tag"] != float64(30) {
		t.Fatalf("deleted %v", v)
	}
	// apply: a task on the API node; afterwards nothing is pending
	upid := e.mustOK(e.do("PUT", S, a, nil)).data().(string)
	if !strings.Contains(upid, ":reloadnetworkall:") {
		t.Fatal(upid)
	}
	e.clock.Advance(3 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "OK" {
		t.Fatal(ex)
	}
	if l := strings.Join(e.taskLogLines(a, upid), "\n"); !strings.Contains(l, "pve1: reloading network config") {
		t.Fatal(l)
	}
	for _, x := range e.mustOK(e.do("GET", S+"/zones?pending=1", a, nil)).dataList(t) {
		if x["state"] != nil {
			t.Fatalf("after apply %v", x)
		}
	}
	if r := sdnByID(e.mustOK(e.do("GET", S+"/vnets?pending=1", a, nil)).dataList(t), "vnet"); r["vlan30"] != nil {
		t.Fatal(r)
	}
	// rollback drops a pending change
	e.mustOK(e.do("PUT", S+"/zones/lab1", a, url.Values{"mtu": {"1300"}}))
	e.mustOK(e.do("POST", S+"/rollback", a, nil))
	if z := e.mustOK(e.do("GET", S+"/zones/lab1", a, nil)).dataMap(t); z["mtu"] != float64(1450) {
		t.Fatalf("rollback %v", z)
	}
}

func TestSDNValidation(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	S := "/cluster/sdn"
	bad := func(method, path string, form url.Values, code int, want string) {
		t.Helper()
		r := e.do(method, path, a, form)
		if r.code != code || !strings.Contains(r.raw, want) {
			t.Fatalf("%s %s %v: %d %s", method, path, form, r.code, r.raw)
		}
	}
	bad("POST", S+"/zones", url.Values{"type": {"vlan"}, "zone": {"v1"}}, 500, "missing value for required option 'bridge'")
	bad("POST", S+"/zones", url.Values{"type": {"qinq"}, "zone": {"q1"}, "bridge": {"vmbr0"}}, 500, "missing value for required option 'tag'")
	bad("POST", S+"/zones", url.Values{"type": {"vxlan"}, "zone": {"x1"}}, 500, "must have exactly one of peers / fabric defined")
	bad("POST", S+"/zones", url.Values{"type": {"evpn"}, "zone": {"e1"}}, 500, "missing value for required option 'vrf-vxlan'")
	bad("POST", S+"/zones", url.Values{"type": {"evpn"}, "zone": {"e1"}, "vrf-vxlan": {"100"}, "controller": {"nope"}}, 500, "controller: could not find controller nope")
	bad("POST", S+"/zones", url.Values{"type": {"simple"}, "zone": {"s1"}, "dns": {"pdns"}}, 500, "dns: could not find dns plugin pdns")
	bad("POST", S+"/zones", url.Values{"type": {"simple"}, "zone": {"s1"}, "ct-zone": {"16400"}}, 400, "is assigned automatically")
	bad("POST", S+"/zones", url.Values{"type": {"simple"}, "zone": {"s1"}, "route": {"prefix=10.9.0.0/16"}}, 400, "requires a gateway (via) or an outgoing interface (iface)")
	bad("POST", S+"/zones", url.Values{"type": {"simple"}, "zone": {"s1"}, "route": {"prefix=10.9.0.0/16,via=10.0.0.1"}}, 500, "static routes require a dedicated VRF")
	// dedicated VRF: conntrack zone assigned from 16384, routes kept as strings
	e.mustOK(e.do("POST", S+"/zones", a, url.Values{"type": {"simple"}, "zone": {"s1"}, "dedicated-vrf": {"1"},
		"route": {"prefix=10.9.0.0/16,via=10.0.0.1", "prefix=10.8.0.0/16,iface=vmbr0"}}))
	z := e.mustOK(e.do("GET", S+"/zones/s1", a, nil)).dataMap(t)
	if z["ct-zone"] != float64(16384) || len(z["route"].([]any)) != 2 || z["dedicated-vrf"] != float64(1) {
		t.Fatalf("vrf %v", z)
	}
	bad("PUT", S+"/zones/s1", url.Values{"dedicated-vrf": {"0"}}, 500, "zone still has static routes")

	// controllers
	bad("POST", S+"/controllers", url.Values{"type": {"evpn"}, "controller": {"ctl1"}}, 500, "missing value for required option 'asn'")
	bad("POST", S+"/controllers", url.Values{"type": {"bgp"}, "controller": {"bgp1"}, "asn": {"65001"}}, 500, "missing value for required option 'node'")
	e.mustOK(e.do("POST", S+"/controllers", a, url.Values{"type": {"evpn"}, "controller": {"ctl1"}, "asn": {"65000"}, "peers": {"10.0.0.1,10.0.0.2"}}))
	e.mustOK(e.do("POST", S+"/controllers", a, url.Values{"type": {"bgp"}, "controller": {"bgp1"}, "asn": {"65001"}, "node": {"pve1"}, "peers": {"10.0.0.9"}}))
	bad("POST", S+"/zones", url.Values{"type": {"evpn"}, "zone": {"e1"}, "vrf-vxlan": {"100"}, "controller": {"bgp1"}}, 500, "bgp1 is not a evpn controller type")
	e.mustOK(e.do("POST", S+"/zones", a, url.Values{"type": {"evpn"}, "zone": {"e1"}, "vrf-vxlan": {"100"}, "controller": {"ctl1"}}))
	bad("DELETE", S+"/controllers/ctl1", nil, 500, "controller ctl1 is used by e1")

	// vnets
	bad("POST", S+"/vnets", url.Values{"vnet": {"n1"}, "zone": {"dmz"}, "tag": {"5"}}, 500, "tag: vlan tag is not allowed on simple zone")
	bad("POST", S+"/vnets", url.Values{"vnet": {"n1"}, "zone": {"vlans"}}, 500, "tag: missing vlan tag")
	bad("POST", S+"/vnets", url.Values{"vnet": {"n1"}, "zone": {"nope"}}, 500, "sdn zone 'nope' does not exist")
	e.mustOK(e.do("POST", S+"/vnets", a, url.Values{"vnet": {"ev1"}, "zone": {"e1"}, "tag": {"20000"}}))
	bad("POST", S+"/vnets", url.Values{"vnet": {"ev2"}, "zone": {"e1"}, "tag": {"20000"}}, 500, "vxlan tag 20000 already exist in vnet ev1 in zone e1")

	// subnets: the ID keeps the given address, checks run against the network
	e.mustOK(e.do("POST", S+"/vnets", a, url.Values{"vnet": {"n1"}, "zone": {"s1"}}))
	bad("POST", S+"/vnets/n1/subnets", url.Values{"type": {"subnet"}, "subnet": {"10.70.0.0/24"}, "gateway": {"10.9.9.9"}}, 500, "gateway: 10.9.9.9 is not in subnet 10.70.0.0/24")
	bad("POST", S+"/vnets/n1/subnets", url.Values{"type": {"subnet"}, "subnet": {"10.70.0.0/24"}, "dhcp-range": {"start-address=10.70.0.10"}}, 400, "end-address: property is missing")
	bad("POST", S+"/vnets/n1/subnets", url.Values{"type": {"subnet"}, "subnet": {"10.70.0.0/24"}, "dhcp-range": {"start-address=10.71.0.10,end-address=10.71.0.20"}}, 500, "start-address 10.71.0.10 is not in subnet 10.70.0.0/24")
	bad("POST", S+"/vnets/n1/subnets", url.Values{"type": {"subnet"}, "subnet": {"10.70.0.0/24"}, "dhcp-dns-server": {"fd00::1"}}, 500, "must use the same address family")
	e.mustOK(e.do("POST", S+"/vnets/n1/subnets", a, url.Values{"type": {"subnet"}, "subnet": {"10.70.0.0/24"}, "gateway": {"10.70.0.1"},
		"dhcp-range": {"start-address=10.70.0.10,end-address=10.70.0.20"}}))
	e.mustOK(e.do("POST", S+"/vnets/n1/subnets", a, url.Values{"type": {"subnet"}, "subnet": {"fd00:70::/64"}}))
	subs := sdnByID(e.mustOK(e.do("GET", S+"/vnets/n1/subnets", a, nil)).dataList(t), "id")
	s4 := subs["s1-10.70.0.0-24"]
	if s4 == nil || subs["s1-fd00:70::-64"] == nil || s4["cidr"] != "10.70.0.0/24" || s4["mask"] != "24" {
		t.Fatalf("subnets %v", subs)
	}
	if r := s4["dhcp-range"].([]any); len(r) != 1 || r[0].(map[string]any)["end-address"] != "10.70.0.20" {
		t.Fatalf("ranges %v", s4)
	}
	bad("POST", S+"/vnets/n1/subnets", url.Values{"type": {"subnet"}, "subnet": {"10.70.0.0/24"}}, 500, "sdn subnet object ID 's1-10.70.0.0-24' already defined")
	bad("DELETE", S+"/vnets/n1", nil, 500, "Can't delete vnet if subnets exists")
	bad("DELETE", S+"/zones/s1", nil, 500, "zone s1 is used by vnet n1")

	// IP mappings: inside a subnet of the VNet, unique, block the subnet's removal
	bad("POST", S+"/vnets/n1/ips", url.Values{"ip": {"10.99.0.5"}}, 500, "can't find any subnet for ip 10.99.0.5")
	e.mustOK(e.do("POST", S+"/vnets/n1/ips", a, url.Values{"ip": {"10.70.0.50"}, "mac": {"BC:24:11:00:00:01"}}))
	bad("POST", S+"/vnets/n1/ips", url.Values{"ip": {"10.70.0.50"}}, 500, "IP '10.70.0.50' already exist")
	bad("DELETE", S+"/vnets/n1/subnets/s1-10.70.0.0-24", nil, 500, "cannot delete subnet '10.70.0.0/24', not empty")
	e.mustOK(e.do("PUT", S+"/vnets/n1/ips", a, url.Values{"ip": {"10.70.0.50"}, "mac": {"BC:24:11:00:00:02"}, "vmid": {"101"}}))
	e.mustOK(e.do("DELETE", S+"/vnets/n1/ips?ip=10.70.0.50", a, nil))
	bad("DELETE", S+"/vnets/n1/ips?ip=10.70.0.50", nil, 500, "does not exist in IPAM DB")
	e.mustOK(e.do("DELETE", S+"/vnets/n1/subnets/s1-10.70.0.0-24", a, nil))
}

func TestSDNLockAndPlugins(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	S := "/cluster/sdn"
	tok := e.mustOK(e.do("POST", S+"/lock", a, nil)).data().(string)
	if r := e.do("PUT", S+"/zones/dmz", a, url.Values{"mtu": {"1400"}}); r.code != 500 || !strings.Contains(r.raw, "invalid lock token provided!") {
		t.Fatalf("locked %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", S+"/zones/dmz", a, url.Values{"mtu": {"1400"}, "lock-token": {tok}}))
	if r := e.do("POST", S+"/lock", a, nil); r.code != 500 {
		t.Fatalf("second lock %d", r.code)
	}
	if r := e.do("DELETE", S+"/lock", a, nil); r.code != 500 || !strings.Contains(r.raw, "could not release lock") {
		t.Fatalf("unlock %d", r.code)
	}
	if r := e.do("PUT", S, a, nil); r.code != 500 || !strings.Contains(r.raw, "could not commit SDN config") {
		t.Fatalf("apply locked %d", r.code)
	}
	e.mustOK(e.do("DELETE", S+"/lock?lock-token="+tok, a, nil))
	if r := e.do("POST", S+"/lock", a, nil); r.code != 500 || !strings.Contains(r.raw, "configuration has pending changes") {
		t.Fatalf("lock pending %d %s", r.code, r.raw)
	}
	tok = e.mustOK(e.do("POST", S+"/lock", a, url.Values{"allow-pending": {"1"}})).data().(string)
	e.mustOK(e.do("DELETE", S+"/lock?force=1", a, nil))
	// dry run shows the pending MTU
	dr := e.mustOK(e.do("GET", S+"/dry-run?node=pve1", a, nil)).dataMap(t)
	if !strings.Contains(dr["interfaces-diff"].(string), "+\tmtu 1400") {
		t.Fatalf("dry run %v", dr)
	}
	_ = tok

	// IPAM: pve is always listed; plugins write directly, secrets never come back
	l := sdnByID(e.mustOK(e.do("GET", S+"/ipams", a, nil)).dataList(t), "ipam")
	if l["pve"]["type"] != "pve" {
		t.Fatal(l)
	}
	e.mustOK(e.do("DELETE", S+"/ipams/pve", a, nil))
	if l := sdnByID(e.mustOK(e.do("GET", S+"/ipams", a, nil)).dataList(t), "ipam"); l["pve"] == nil {
		t.Fatal("pve gone")
	}
	if r := e.do("POST", S+"/ipams", a, url.Values{"type": {"netbox"}, "ipam": {"nb"}}); r.code != 500 || !strings.Contains(r.raw, "required option 'url'") {
		t.Fatalf("netbox %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("POST", S+"/ipams", a, url.Values{"type": {"netbox"}, "ipam": {"nb"}, "url": {"https://nb/api"}, "token": {"t0k"}}))
	if g := e.mustOK(e.do("GET", S+"/ipams/nb", a, nil)).dataMap(t); g["url"] != "https://nb/api" || g["token"] != nil {
		t.Fatalf("netbox get %v", g)
	}
	e.mustOK(e.do("POST", S+"/dns", a, url.Values{"type": {"powerdns"}, "dns": {"pdns"}, "url": {"https://dns/api"}, "key": {"k"}, "ttl": {"300"}}))
	if g := e.mustOK(e.do("GET", S+"/dns/pdns", a, nil)).dataMap(t); g["ttl"] != float64(300) || g["key"] != nil {
		t.Fatalf("dns get %v", g)
	}
	e.mustOK(e.do("POST", S+"/zones", a, url.Values{"type": {"simple"}, "zone": {"z2"}, "dns": {"pdns"}, "ipam": {"nb"}, "dnszone": {"lab.example"}}))
	// status of the built-in IPAM: gateway and mappings of applied subnets
	st := e.mustOK(e.do("GET", S+"/ipams/pve/status", a, nil)).dataList(t)
	ips := map[string]map[string]any{}
	for _, x := range st {
		ips[x["ip"].(string)] = x
	}
	if ips["10.60.0.1"]["gateway"] != float64(1) || ips["10.60.0.10"]["vmid"] != float64(104) || ips["10.60.0.10"]["vnet"] != "dmznet" {
		t.Fatalf("status %v", st)
	}
	if r := e.do("DELETE", S+"/ipams/nope", a, nil); r.code != 500 || !strings.Contains(r.raw, "sdn ipam 'nope' does not exist") {
		t.Fatalf("ipam nope %d", r.code)
	}
}

func TestSDNNodeViews(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	zones := sdnByID(e.mustOK(e.do("GET", "/nodes/pve1/sdn/zones", a, nil)).dataList(t), "zone")
	if zones["dmz"]["status"] != "available" {
		t.Fatalf("zones %v", zones)
	}
	c := e.mustOK(e.do("GET", "/nodes/pve1/sdn/zones/dmz/content", a, nil)).dataList(t)
	if len(c) != 1 || c[0]["vnet"] != "dmznet" || c[0]["status"] != "available" {
		t.Fatalf("content %v", c)
	}
	if r := e.do("GET", "/nodes/pve1/sdn/zones/localnetwork/content", a, nil); r.code != 400 {
		t.Fatalf("local content %d", r.code)
	}
	br := e.mustOK(e.do("GET", "/nodes/pve1/sdn/zones/localnetwork/bridges", a, nil)).dataList(t)
	if len(br) == 0 || br[0]["name"] == nil {
		t.Fatalf("bridges %v", br)
	}
	if r := e.do("GET", "/nodes/pve1/sdn/zones/dmz/ip-vrf", a, nil); r.code != 400 || !strings.Contains(r.raw, "zone is not an EVPN zone") {
		t.Fatalf("ip-vrf %d", r.code)
	}
	// resources list the applied zones per node next to localnetwork
	res := e.mustOK(e.do("GET", "/cluster/resources", a, nil)).dataList(t)
	seen := map[string]bool{}
	for _, x := range res {
		if x["type"] == "network" {
			seen[x["id"].(string)] = true
		}
	}
	if !seen["network/pve1/zone/localnetwork"] || !seen["network/pve1/zone/dmz"] {
		t.Fatalf("resources %v", seen)
	}
}
