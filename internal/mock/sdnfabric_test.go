package mock

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func wantErr(t *testing.T, r resp, code int, text string) {
	t.Helper()
	if r.code != code || !strings.Contains(r.raw, text) {
		t.Fatalf("want %d %q, got %d %s", code, text, r.code, r.raw)
	}
}

func TestSDNFabrics(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	F := "/cluster/sdn/fabrics"
	all := e.mustOK(e.do("GET", F+"/all", a, nil)).dataMap(t)
	if len(all["fabrics"].([]any)) != 1 || len(all["nodes"].([]any)) != 2 {
		t.Fatalf("seed %v", all)
	}
	// create: data is "" and the object is pending with everything inside `pending`
	r := e.mustOK(e.do("POST", F+"/fabric", a, url.Values{"id": {"of1"}, "protocol": {"openfabric"}, "ip_prefix": {"10.200.0.0/24"}, "area": {"0"}}))
	if r.data() != "" {
		t.Fatalf("data %v", r.data())
	}
	var nw map[string]any
	for _, x := range e.mustOK(e.do("GET", F+"/fabric?pending=1", a, nil)).dataList(t) {
		if p, ok := x["pending"].(map[string]any); ok && p["id"] == "of1" {
			nw = x
		}
	}
	if nw == nil || nw["state"] != "new" || nw["id"] != nil || len(nw["digest"].(string)) != 64 || nw["pending"].(map[string]any)["area"] != nil {
		t.Fatalf("pending %v", nw)
	}
	wantErr(t, e.do("POST", F+"/fabric", a, url.Values{"id": {"of2"}, "protocol": {"openfabric"}}), 500, "adding fabric failed: fabric 'of2' does not have an IP prefix configured")
	wantErr(t, e.do("POST", F+"/fabric", a, url.Values{"id": {"os2"}, "protocol": {"ospf"}, "ip_prefix": {"10.204.0.0/24"}}), 500, "missing field `area`")
	wantErr(t, e.do("POST", F+"/fabric", a, url.Values{"id": {"of3"}, "protocol": {"openfabric"}, "ip_prefix": {"10.200.0.128/25"}}), 500, "overlaps with IPv4 prefix 10.200.0.0/24 in fabric 'of1'")
	wantErr(t, e.do("POST", F+"/fabric", a, url.Values{"id": {"of1"}, "protocol": {"openfabric"}, "ip_prefix": {"10.205.0.0/24"}}), 500, "fabric 'of1' already exists in config")
	wantErr(t, e.do("POST", F+"/fabric", a, url.Values{"id": {"of5"}, "protocol": {"openfabric"}, "ip_prefix": {"10.207.0.0/24"}, "route_filter": {"nope"}}), 500, "route_filter: could not find prefix list nope")
	wantErr(t, e.do("POST", F+"/fabric", a, url.Values{"id": {"os3"}, "protocol": {"ospf"}, "area": {"0"}, "ip_prefix": {"10.208.0.0/24"}, "zone": {"dmz"}}), 500, "zone 'dmz' is configured to use the default VRF")

	// nodes: address checks, interface ownership
	N := F + "/node/of1"
	e.mustOK(e.do("POST", N, a, url.Values{"node_id": {"pve1"}, "protocol": {"openfabric"}, "ip": {"10.200.0.1"}, "interfaces": {"name=eno1", "name=eno2,hello_multiplier=5"}}))
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve2"}, "protocol": {"openfabric"}, "ip": {"10.99.0.2"}}), 500, "node IP 10.99.0.2 is outside the IP prefix 10.200.0.0/24 of the fabric")
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve2"}, "protocol": {"openfabric"}, "ip": {"10.200.0.1"}}), 500, "fabric of1 contains nodes with duplicated IPs")
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve2"}, "protocol": {"ospf"}, "ip": {"10.200.0.2"}}), 500, "node has a different protocol than the referenced fabric")
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve2"}, "protocol": {"openfabric"}}), 500, "node 'of1_pve2' does not have an IP configured")
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve1"}, "protocol": {"openfabric"}, "ip": {"10.200.0.4"}}), 500, "node 'pve1' already exists in config for fabric of1")
	wantErr(t, e.do("POST", F+"/node/core", a, url.Values{"node_id": {"pve3"}, "protocol": {"openfabric"}, "ip": {"10.250.0.3"}, "interfaces": {"name=enp65s0f0"}}), 200, "")
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve3"}, "protocol": {"openfabric"}, "ip": {"10.200.0.3"}, "interfaces": {"name=enp65s0f0"}}), 500, "interface is already in use by another fabric")
	// fabric edits keep node addresses valid; protocol is required
	wantErr(t, e.do("PUT", F+"/fabric/of1", a, url.Values{"csnp_interval": {"11"}}), 400, "protocol")
	wantErr(t, e.do("PUT", F+"/fabric/of1", a, url.Values{"protocol": {"openfabric"}, "ip_prefix": {"10.211.0.0/24"}}), 500, "node IP 10.200.0.1 is outside the IP prefix 10.211.0.0/24 of the fabric")
	wantErr(t, e.do("PUT", F+"/fabric/of1", a, url.Values{"protocol": {"openfabric"}, "delete": {"bogus"}}), 400, "does not have a value in the enumeration")
	wantErr(t, e.do("PUT", F+"/fabric/of1", a, url.Values{"protocol": {"openfabric"}, "csnp_interval": {"5"}, "digest": {"abc"}}), 500, "updating fabric failed: detected modified configuration")
	e.mustOK(e.do("PUT", F+"/fabric/of1", a, url.Values{"protocol": {"openfabric"}, "csnp_interval": {"10"}}))
	if f := e.mustOK(e.do("GET", F+"/fabric/of1", a, nil)).dataMap(t); f["csnp_interval"] != float64(10) {
		t.Fatalf("fabric %v", f)
	}
	e.mustOK(e.do("PUT", N+"/pve1", a, url.Values{"protocol": {"openfabric"}, "delete": {"interfaces"}}))
	if n := e.mustOK(e.do("GET", N+"/pve1", a, nil)).dataMap(t); len(n["interfaces"].([]any)) != 0 {
		t.Fatalf("node %v", n)
	}

	// a VXLAN zone using the fabric blocks its removal; removing a fabric removes its nodes
	e.mustOK(e.do("POST", "/cluster/sdn/zones", a, url.Values{"zone": {"zx1"}, "type": {"vxlan"}, "fabric": {"of1"}}))
	wantErr(t, e.do("DELETE", F+"/fabric/of1", a, nil), 500, "this fabric is still used in the VXLAN zone")
	e.mustOK(e.do("DELETE", "/cluster/sdn/zones/zx1", a, nil))
	e.mustOK(e.do("DELETE", F+"/fabric/of1", a, nil))
	if l := e.mustOK(e.do("GET", F+"/node", a, nil)).dataList(t); len(l) != 3 {
		t.Fatalf("nodes %v", l)
	}

	// VRF zone: OSPF fabric in a Simple zone with a dedicated VRF
	e.mustOK(e.do("POST", "/cluster/sdn/zones", a, url.Values{"zone": {"zs3"}, "type": {"simple"}, "dedicated-vrf": {"1"}}))
	e.mustOK(e.do("POST", F+"/fabric", a, url.Values{"id": {"os5"}, "protocol": {"ospf"}, "area": {"0"}, "ip_prefix": {"10.215.0.0/24"}, "zone": {"zs3"},
		"redistribute": {"source=connected", "source=static,route-map=import"}}))
	wantErr(t, e.do("PUT", F+"/fabric/os5", a, url.Values{"protocol": {"ospf"}, "zone": {"dmz"}}), 500, "cannot change the VRF zone of an existing fabric")
	wantErr(t, e.do("DELETE", "/cluster/sdn/zones/zs3", a, nil), 500, "zone is still used as VRF by fabric 'os5'")
	wantErr(t, e.do("PUT", "/cluster/sdn/zones/zs3", a, url.Values{"dedicated-vrf": {"0"}}), 500, "dedicated-vrf: zone is still used as VRF by fabric 'os5'")
	wantErr(t, e.do("POST", F+"/fabric", a, url.Values{"id": {"of6"}, "protocol": {"openfabric"}, "ip_prefix": {"10.216.0.0/24"}, "zone": {"zs3"}}), 500, "VRF zones are only supported for BGP and OSPF fabrics")
	// the route map is in use by the fabric's redistribution
	wantErr(t, e.do("DELETE", "/cluster/sdn/route-maps/entries/import/entry/10", a, nil), 500, "route map import still referenced by fabric os5")
	e.mustOK(e.do("POST", "/cluster/sdn/rollback", a, nil))
}

func TestSDNWireGuardAndStatus(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	F := "/cluster/sdn/fabrics"
	e.mustOK(e.do("POST", F+"/fabric", a, url.Values{"id": {"wg1"}, "protocol": {"wireguard"}, "persistent_keepalive": {"25"}}))
	N := F + "/node/wg1"
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve1"}, "protocol": {"wireguard"}, "interfaces": {"name=wg0,listen_port=51820"}}), 500, "missing field `role`")
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve1"}, "protocol": {"wireguard"}, "role": {"internal"}, "interfaces": {"name=wg0"}}), 500, "missing field `listen_port`")
	e.mustOK(e.do("POST", N, a, url.Values{"node_id": {"pve1"}, "protocol": {"wireguard"}, "role": {"internal"}, "endpoint": {"10.10.0.11"},
		"interfaces": {"name=wg0,listen_port=51820,ip=10.230.0.1/24"}}))
	n := e.mustOK(e.do("GET", N+"/pve1", a, nil)).dataMap(t)
	if s := n["interfaces"].([]any)[0].(string); !strings.HasPrefix(s, "name=wg0,listen_port=51820,public_key=") || !strings.HasSuffix(s, ",ip=10.230.0.1/24") {
		t.Fatalf("iface %v", s)
	}
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve2"}, "protocol": {"wireguard"}, "role": {"internal"}, "interfaces": {"name=wg0,listen_port=51820"},
		"peers": {"type=internal,node=pve1,iface=wg0"}}), 500, "missing field `node_iface`")
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"pve2"}, "protocol": {"wireguard"}, "peers": {"type=internal,node=pve1"}}), 400, "peers[0].iface")
	e.mustOK(e.do("POST", N, a, url.Values{"node_id": {"pve2"}, "protocol": {"wireguard"}, "role": {"internal"}, "endpoint": {"10.10.0.12"},
		"interfaces": {"name=wg0,listen_port=51820,ip=10.230.0.2/24"}, "peers": {"type=internal,node=pve1,iface=wg0,node_iface=wg0"}}))
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"ext1"}, "protocol": {"wireguard"}, "role": {"external"}, "public_key": {"abc"}}), 400, "invalid wireguard key format")
	wantErr(t, e.do("POST", N, a, url.Values{"node_id": {"ext1"}, "protocol": {"wireguard"}, "role": {"external"}}), 500, "missing field `public_key`")
	e.mustOK(e.do("POST", N, a, url.Values{"node_id": {"ext1"}, "protocol": {"wireguard"}, "role": {"external"}, "endpoint": {"vpn.example.com:51820"},
		"public_key": {wgKey("x")}, "allowed_ips": {"10.250.9.0/24"}}))

	// status endpoints read the running configuration
	wantErr(t, e.do("GET", "/nodes/pve1/sdn/fabrics/wg1/neighbors", a, nil), 500, "No such file or directory (os error 2)")
	upid := e.mustOK(e.do("PUT", "/cluster/sdn", a, nil)).data().(string)
	e.clock.Advance(3 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "OK" {
		t.Fatal(ex)
	}
	// only the node's own peers (pve1 lists none)
	if nb := e.mustOK(e.do("GET", "/nodes/pve1/sdn/fabrics/wg1/neighbors", a, nil)).dataList(t); len(nb) != 0 {
		t.Fatalf("pve1 neighbors %v", nb)
	}
	nb := e.mustOK(e.do("GET", "/nodes/pve2/sdn/fabrics/wg1/neighbors", a, nil)).dataList(t)
	if len(nb) != 1 || nb[0]["name"] != "pve1 (wg0)" || nb[0]["allowed-ips"] != "10.230.0.1/32" || nb[0]["persistent-keepalive"] != float64(25) {
		t.Fatalf("neighbors %v", nb)
	}
	ifs := e.mustOK(e.do("GET", "/nodes/pve1/sdn/fabrics/wg1/interfaces", a, nil)).dataList(t)
	if len(ifs) != 1 || ifs[0]["listen-port"] != float64(51820) || ifs[0]["public-key"] == nil {
		t.Fatalf("interfaces %v", ifs)
	}
	rt := e.mustOK(e.do("GET", "/nodes/pve2/sdn/fabrics/core/routes", a, nil)).dataList(t)
	if len(rt) != 1 || rt[0]["route"] != "10.250.0.1/32" {
		t.Fatalf("routes %v", rt)
	}
	// resources: one entry per member node
	var fab []string
	for _, x := range e.mustOK(e.do("GET", "/cluster/resources", a, nil)).dataList(t) {
		if x["network-type"] == "fabric" {
			fab = append(fab, x["id"].(string))
		}
	}
	if strings.Join(fab, " ") != "network/pve1/fabric/core network/pve2/fabric/core network/pve1/fabric/wg1 network/pve2/fabric/wg1" {
		t.Fatalf("resources %v", fab)
	}
}

func TestSDNPrefixListsAndRouteMaps(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	P := "/cluster/sdn/prefix-lists"
	e.mustOK(e.do("POST", P, a, url.Values{"id": {"pl1"}, "entries": {"action=permit,prefix=10.0.0.0/8,le=24", "action=deny,prefix=0.0.0.0/0,seq=50"}}))
	if l := e.mustOK(e.do("GET", P, a, nil)).dataList(t); len(l) != 2 || len(l[0]) != 1 {
		t.Fatalf("ids %v", l)
	}
	v := sdnByID(e.mustOK(e.do("GET", P+"?verbose=1", a, nil)).dataList(t), "id")["pl1"]
	if strings.Join(toStrings(v["entries"]), " ") != "action=permit,prefix=10.0.0.0/8,le=24,seq=5 action=deny,prefix=0.0.0.0/0,seq=50" {
		t.Fatalf("verbose %v", v)
	}
	e.mustOK(e.do("POST", P+"/pl1/entries", a, url.Values{"action": {"permit"}, "prefix": {"192.168.0.0/16"}, "ge": {"20"}, "le": {"24"}}))
	en := e.mustOK(e.do("GET", P+"/pl1/entries/55", a, nil)).dataMap(t)
	if en["ge"] != float64(20) || en["seq"] != float64(55) {
		t.Fatalf("entry %v", en)
	}
	wantErr(t, e.do("POST", P+"/pl1/entries", a, url.Values{"action": {"permit"}, "prefix": {"10.1.0.0/16"}, "seq": {"50"}}), 500, "entry with sequence number 50 already exists!")
	wantErr(t, e.do("POST", P+"/pl1/entries", a, url.Values{"action": {"permit"}, "prefix": {"192.168.0.0/16"}, "ge": {"12"}}), 500, "Prefix >= must not be less than 16")
	wantErr(t, e.do("POST", P+"/pl1/entries", a, url.Values{"action": {"permit"}, "prefix": {"10.1.0.0/16"}, "ge": {"24"}, "le": {"20"}}), 500, "Prefix >= (24) must not be greater than Prefix <= (20)")
	wantErr(t, e.do("POST", P, a, url.Values{"id": {"pl1"}}), 500, "prefix list already exists in configuration: pl1")
	// removing seq renumbers the entry and moves it to the end
	e.mustOK(e.do("PUT", P+"/pl1/entries/5", a, url.Values{"delete": {"seq"}}))
	var seqs []string
	for _, x := range e.mustOK(e.do("GET", P+"/pl1/entries", a, nil)).dataList(t) {
		seqs = append(seqs, toString(x["seq"]))
	}
	if strings.Join(seqs, ",") != "50,55,60" {
		t.Fatalf("seqs %v", seqs)
	}
	wantErr(t, e.do("GET", P+"/pl1/entries/99", a, nil), 400, "entry 99 in prefix list pl1 doesn't exist")
	wantErr(t, e.do("DELETE", P+"/pl1/entries/99", a, nil), 500, "could not find prefix list entry with seq 99")
	wantErr(t, e.do("PUT", P+"/pl1", a, url.Values{"entries": {"prefix=10.7.0.0/16"}}), 500, "updating prefix list failed: error: missing field `action`")

	// route maps
	R := "/cluster/sdn/route-maps/entries"
	e.mustOK(e.do("POST", R, a, url.Values{"route-map-id": {"rm1"}, "order": {"10"}, "action": {"permit"},
		"match": {"key=ip-address-prefix-list,value=pl1", "key=metric,value=100"}, "set": {"key=local-preference,value=200", "key=ip-next-hop-unchanged"}}))
	wantErr(t, e.do("POST", R, a, url.Values{"route-map-id": {"rm1"}, "order": {"10"}, "action": {"deny"}}), 500, "route map entry already exists in configuration: rm1_10")
	bad := map[string]string{
		"key=vni,value=abc":                     "expected a u32-ish",
		"key=ip-next-hop-address,value=fd00::1": "invalid IPv4 address syntax",
		"key=route-type,value=foo":              "unknown variant `foo`",
		"key=ip-address-prefix-list,value=nope": "match: could not find prefix list nope",
	}
	for m, msg := range bad {
		wantErr(t, e.do("POST", R, a, url.Values{"route-map-id": {"rm1"}, "order": {"30"}, "action": {"permit"}, "match": {m}}), 500, msg)
	}
	wantErr(t, e.do("POST", R, a, url.Values{"route-map-id": {"rm1"}, "order": {"30"}, "action": {"permit"}, "set": {"key=weight"}}), 500, "missing field `value`")
	wantErr(t, e.do("POST", R, a, url.Values{"route-map-id": {"rm1"}, "order": {"30"}, "action": {"permit"}, "set": {"key=ip-next-hop-unchanged,value=1"}}), 500, "SetAction::IpNextHopUnchanged")
	wantErr(t, e.do("POST", R, a, url.Values{"route-map-id": {"rm1"}, "order": {"30"}, "action": {"permit"}, "exit-action": {"key=on-match-goto"}}), 500, "missing field `value`")
	e.mustOK(e.do("POST", R, a, url.Values{"route-map-id": {"rm1"}, "order": {"20"}, "action": {"deny"}, "call": {"rm2"}, "exit-action": {"key=on-match-goto,value=30"}}))
	l := e.mustOK(e.do("GET", R+"/rm1", a, nil)).dataList(t)
	if len(l) != 2 || l[0]["order"] != float64(10) || len(l[1]["match"].([]any)) != 0 || l[1]["exit-action"] != "key=on-match-goto,value=30" {
		t.Fatalf("entries %v", l)
	}
	e.mustOK(e.do("PUT", R+"/rm1/entry/20", a, url.Values{"action": {"permit"}, "delete": {"call", "exit-action"}}))
	if x := e.mustOK(e.do("GET", R+"/rm1/entry/20", a, nil)).dataMap(t); x["call"] != nil || x["action"] != "permit" {
		t.Fatalf("entry %v", x)
	}
	wantErr(t, e.do("PUT", R+"/rm1/entry/99", a, url.Values{"action": {"deny"}}), 500, "Could not find route map with id: rm1_99")
	wantErr(t, e.do("DELETE", P+"/pl1", a, nil), 500, "prefix list pl1 is still referenced by route map entry rm1 #10")
	// controllers check route maps
	wantErr(t, e.do("POST", "/cluster/sdn/controllers", a, url.Values{"controller": {"bgpx"}, "type": {"bgp"}, "asn": {"65001"}, "peers": {"10.0.0.2"}, "node": {"pve1"}, "route-map-in": {"nope"}}),
		500, "route map nope does not exist!")
	e.mustOK(e.do("POST", "/cluster/sdn/controllers", a, url.Values{"controller": {"bgpx"}, "type": {"bgp"}, "asn": {"65001"}, "peers": {"10.0.0.2"}, "node": {"pve1"}, "route-map-out": {"rm1"}}))
	e.mustOK(e.do("DELETE", R+"/rm1/entry/20", a, nil))
	wantErr(t, e.do("DELETE", R+"/rm1/entry/10", a, nil), 500, "route map rm1 still referenced by controller bgpx")
	// a BGP fabric cannot coexist with a BGP controller
	wantErr(t, e.do("POST", "/cluster/sdn/fabrics/fabric", a, url.Values{"id": {"bg1"}, "protocol": {"bgp"}, "ip_prefix": {"10.203.0.0/24"}}), 500, "while BGP controller 'bgpx' exists")
	// pending view of a new route map entry
	var nw map[string]any
	for _, x := range e.mustOK(e.do("GET", R+"?pending=1", a, nil)).dataList(t) {
		if x["state"] == "new" {
			nw = x
		}
	}
	if nw == nil || nw["route-map-id"] != nil || nw["pending"].(map[string]any)["route-map-id"] != "rm1" {
		t.Fatalf("pending %v", nw)
	}
}

func TestVnetFirewall(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	B := "/cluster/sdn/vnets/dmznet/firewall"
	e.mustOK(e.do("POST", "/cluster/sdn/vnets", a, url.Values{"vnet": {"vn1"}, "zone": {"dmz"}}))
	wantErr(t, e.do("GET", "/cluster/sdn/vnets/vn1/firewall/rules", a, nil), 400, "could not find vnet 'vn1'")
	e.mustOK(e.do("PUT", B+"/options", a, url.Values{"enable": {"1"}, "policy_forward": {"DROP"}, "log_level_forward": {"info"}}))
	o := e.mustOK(e.do("GET", B+"/options", a, nil)).dataMap(t)
	if o["enable"] != float64(1) || o["policy_forward"] != "DROP" {
		t.Fatalf("options %v", o)
	}
	wantErr(t, e.do("PUT", B+"/options", a, url.Values{"policy_in": {"DROP"}}), 400, "policy_in")
	wantErr(t, e.do("POST", B+"/rules", a, url.Values{"type": {"in"}, "action": {"ACCEPT"}}), 400, "invalid rule type 'in'")
	wantErr(t, e.do("POST", B+"/rules", a, url.Values{"type": {"forward"}, "action": {"DROP"}, "iface": {"net0"}}), 400, "parameter -i not allowed for this rule type")
	wantErr(t, e.do("PUT", B+"/options", a, url.Values{"delete": {"bogus"}}), 400, "no such option 'bogus'")
	e.mustOK(e.do("POST", B+"/rules", a, url.Values{"type": {"forward"}, "action": {"ACCEPT"}, "proto": {"tcp"}, "dport": {"22"}, "enable": {"1"}}))
	l := e.mustOK(e.do("GET", B+"/rules", a, nil)).dataList(t)
	if len(l) != 1 || l[0]["dport"] != "22" {
		t.Fatalf("rules %v", l)
	}
	e.mustOK(e.do("DELETE", B+"/rules/0", a, nil))
	e.mustOK(e.do("POST", "/cluster/sdn/rollback", a, nil))
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func toString(v any) string { return fmt.Sprint(v) }
