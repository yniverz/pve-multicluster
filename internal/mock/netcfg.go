package mock

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Node network configuration with the behaviour of PVE 9.3.1. Changes go to a pending copy
// (/etc/network/interfaces.new) until applied (PUT /nodes/{node}/network runs task
// srvreload:networking) or reverted (DELETE). While changes are pending the list shows the pending
// interfaces and carries the unified diff as top-level `changes`.
//
// Observed: lists come back in no fixed order; `comments` end with "\n"; numbers such as `vlan-id`
// and `mtu` come back as strings. One default gateway per family ("Default gateway already exists
// on interface 'vmbr0'."); a port used elsewhere is refused ("ens18 is already used on interface
// 'vmbr0'."). PUT needs `type` and keeps keys it does not mention, but the address method is
// recomputed from the request: without `cidr` the interface becomes `inet manual`, so clients send
// the address with every edit. A named VLAN (vlanN) needs vlan-raw-device (500 "missing
// vlan-raw-device option"); iface.tag names derive both. OVS types fail with 500 "Open VSwitch is
// not installed" unless openvswitch-switch is (the mock: on the second node). Removing the parent
// of a VLAN fails with 500 "vlan 'x' - unable to find parent 'y'".

var ifaceNameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]*$`)

func cloneIfaces(l []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(l))
	for _, x := range l {
		m := map[string]any{}
		for k, v := range x {
			m[k] = v
		}
		out = append(out, m)
	}
	return out
}

// netCfg returns the configuration to change: the pending one, created from the applied one.
func (n *node) netCfg() []map[string]any {
	if n.NetPending == nil {
		n.NetPending = cloneIfaces(n.Network)
		for _, x := range n.NetPending {
			delete(x, "active")
		}
	}
	return n.NetPending
}

func findIface(l []map[string]any, name string) (int, map[string]any) {
	for i, x := range l {
		if x["iface"] == name {
			return i, x
		}
	}
	return -1, nil
}

func ovsInstalled(n *node) bool { return n.ID == 2 }

func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// listed adds the live state (active, exists) from the applied configuration.
func (n *node) listed(x map[string]any) map[string]any {
	e := map[string]any{"method": "manual", "method6": "manual"}
	for k, v := range x {
		e[k] = v
	}
	if _, a := findIface(n.Network, str(x["iface"])); a != nil {
		if v, ok := a["active"]; ok {
			e["active"] = v
		}
		if v, ok := a["exists"]; ok {
			e["exists"] = v
		}
	}
	return e
}

func handleNodeNetwork(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	typ := c.str("type")
	src := n.Network
	if n.NetPending != nil {
		src = n.NetPending
	}
	out := []map[string]any{}
	for _, iface := range src {
		t := str(iface["type"])
		switch typ {
		case "", "include_sdn":
		case "any_bridge", "any_local_bridge":
			if t != "bridge" && t != "OVSBridge" {
				continue
			}
		default:
			if t != typ {
				continue
			}
		}
		out = append(out, n.listed(iface))
	}
	// PVE answers in no fixed order; the mock rotates by the clock so clients must sort
	if k := len(out); k > 1 {
		r := int(c.s.clock.Now().Unix()) % k
		out = append(out[r:], out[:r]...)
	}
	if n.NetPending != nil {
		if d := netDiff(n.Network, n.NetPending); d != "" {
			return &withExtra{Data: out, Extra: map[string]any{"changes": d}}, nil
		}
	}
	return out, nil
}

func handleNodeNetworkIface(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Audit"); err != nil {
		return nil, err
	}
	src := n.Network
	if n.NetPending != nil {
		src = n.NetPending
	}
	if _, x := findIface(src, c.vars["iface"]); x != nil {
		e := n.listed(x)
		delete(e, "iface")
		delete(e, "active")
		delete(e, "exists")
		return e, nil
	}
	return nil, internalErr("network interface '%s' does not exist", c.vars["iface"])
}

var netKeys = map[string]bool{
	"autostart": true, "bond-primary": true, "bond_mode": true, "bond_xmit_hash_policy": true, "bridge_ports": true,
	"bridge_vids": true, "bridge_vlan_aware": true, "cidr": true, "cidr6": true, "comments": true, "comments6": true,
	"gateway": true, "gateway6": true, "ip-forward": true, "mtu": true, "ovs_bonds": true, "ovs_bridge": true,
	"ovs_options": true, "ovs_ports": true, "ovs_tag": true, "slaves": true, "vlan-id": true, "vlan-raw-device": true,
	"vrf": true, "address": true, "netmask": true, "address6": true, "netmask6": true,
}

var netTypes = map[string]bool{"bridge": true, "bond": true, "eth": true, "alias": true, "vlan": true, "fabric": true,
	"OVSBridge": true, "OVSBond": true, "OVSPort": true, "OVSIntPort": true, "vnet": true, "unknown": true}

// applyNetParams writes the request's settings into x and checks them against the others.
func (c *ctx) applyNetParams(n *node, cfg []map[string]any, x map[string]any, create bool) *apiError {
	name := str(x["iface"])
	errs := map[string]string{}
	for _, k := range splitList(c.str("delete")) {
		switch k {
		case "cidr", "address", "netmask":
			delete(x, "cidr")
			delete(x, "address")
			delete(x, "netmask")
		case "cidr6", "address6", "netmask6":
			delete(x, "cidr6")
			delete(x, "address6")
			delete(x, "netmask6")
		default:
			delete(x, k)
		}
	}
	for k, v := range c.params {
		if !netKeys[k] {
			continue
		}
		switch k {
		case "cidr", "cidr6":
			ip, ipn, e := net.ParseCIDR(v)
			if e != nil || (k == "cidr") != (ip.To4() != nil) {
				errs[k] = "invalid format - value does not look like a valid CIDR network\n"
				continue
			}
			ones, _ := ipn.Mask.Size()
			sfx := ""
			if k == "cidr6" {
				sfx = "6"
			}
			x["cidr"+sfx], x["address"+sfx], x["netmask"+sfx] = v, ip.String(), strconv.Itoa(ones)
		case "gateway", "gateway6":
			ip := net.ParseIP(v)
			if ip == nil || (k == "gateway") != (ip.To4() != nil) {
				errs[k] = "invalid format - value does not look like a valid IP address\n"
				continue
			}
			x[k] = v
		case "autostart", "bridge_vlan_aware", "ip-forward":
			b, e := c.boolParam(k)
			if e != nil {
				return e
			}
			if b {
				x[k] = 1
			} else if k == "ip-forward" {
				x[k] = 0
			} else {
				delete(x, k)
			}
		case "mtu":
			m, e := strconv.Atoi(v)
			if e != nil || m < 1280 || m > 65520 {
				errs[k] = "value must have a minimum value of 1280"
				continue
			}
			x[k] = v
		case "vlan-id", "ovs_tag":
			m, e := strconv.Atoi(v)
			if e != nil || m < 1 || m > 4094 {
				errs[k] = "value must have a maximum value of 4094"
				continue
			}
			x[k] = v
		case "comments", "comments6":
			if v == "" {
				delete(x, k)
			} else {
				x[k] = strings.TrimRight(v, "\n") + "\n"
			}
		case "bond_mode":
			ok := false
			for _, m := range []string{"balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb", "balance-slb", "lacp-balance-slb", "lacp-balance-tcp"} {
				ok = ok || m == v
			}
			if !ok {
				errs[k] = fmt.Sprintf("value '%s' does not have a value in the enumeration", v)
				continue
			}
			x[k] = v
		case "bond_xmit_hash_policy":
			if v != "layer2" && v != "layer2+3" && v != "layer3+4" {
				errs[k] = fmt.Sprintf("value '%s' does not have a value in the enumeration 'layer2, layer2+3, layer3+4'", v)
				continue
			}
			x[k] = v
		default:
			x[k] = v
		}
	}
	// the address method follows the request
	if !create || c.has("cidr") || c.has("address") {
		if x["cidr"] != nil && (c.has("cidr") || c.has("address")) {
			x["method"] = "static"
		} else {
			x["method"] = "manual"
		}
	}
	if c.has("cidr6") || c.has("address6") {
		x["method6"] = "static"
	} else {
		x["method6"] = "manual"
	}
	fam := []string{"inet"}
	if x["cidr6"] != nil && x["method6"] == "static" {
		fam = append(fam, "inet6")
	}
	x["families"] = fam
	// one default gateway per family
	for _, g := range []string{"gateway", "gateway6"} {
		if c.str(g) == "" {
			continue
		}
		for _, o := range cfg {
			if o["iface"] != name && str(o[g]) != "" {
				errs[g] = fmt.Sprintf("Default gateway already exists on interface '%s'.", o["iface"])
			}
		}
	}
	// ports may belong to one interface only
	for _, pk := range []string{"bridge_ports", "slaves", "ovs_ports", "ovs_bonds"} {
		for _, p := range strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(c.str(pk))) {
			for _, o := range cfg {
				if o["iface"] == name {
					continue
				}
				for _, ok := range []string{"bridge_ports", "slaves", "ovs_ports", "ovs_bonds"} {
					for _, q := range strings.Fields(str(o[ok])) {
						if q == p {
							errs[pk] = fmt.Sprintf("%s is already used on interface '%s'.", p, o["iface"])
						}
					}
				}
			}
		}
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	return nil
}

func handleNodeNetworkCreate(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	name, typ := c.str("iface"), c.str("type")
	if !ifaceNameRe.MatchString(name) || len(name) > 20 {
		return nil, paramErr1("iface", "invalid format - interface name must start with a letter")
	}
	if !netTypes[typ] {
		return nil, paramErr1("type", fmt.Sprintf("value '%s' does not have a value in the enumeration", typ))
	}
	if strings.HasPrefix(typ, "OVS") && !ovsInstalled(n) {
		return nil, internalErr("Open VSwitch is not installed (need package 'openvswitch-switch')")
	}
	saved := n.NetPending
	cfg := n.netCfg()
	if _, x := findIface(cfg, name); x != nil {
		n.NetPending = saved
		return nil, paramErr1("iface", "interface already exists")
	}
	x := map[string]any{"iface": name, "type": typ}
	switch typ {
	case "bridge":
		x["bridge_ports"], x["bridge_stp"], x["bridge_fd"] = "", "off", "0"
	case "bond":
		x["slaves"], x["bond_miimon"], x["bond_mode"] = "", "100", "balance-rr"
	case "vlan":
		if raw, tag, ok := strings.Cut(name, "."); ok && !c.has("vlan-raw-device") {
			x["vlan-raw-device"], x["vlan-id"] = raw, tag
		} else if c.str("vlan-raw-device") == "" {
			n.NetPending = saved
			return nil, internalErr("missing vlan-raw-device option at /usr/share/perl5/PVE/Network/Interfaces.pm line 1009.")
		}
	case "OVSBridge":
		x["ovs_ports"] = ""
	case "OVSBond", "OVSIntPort", "OVSPort":
		if c.str("ovs_bridge") == "" {
			n.NetPending = saved
			return nil, paramErr1("ovs_bridge", "property is missing and it is not optional")
		}
	}
	if aerr := c.applyNetParams(n, cfg, x, true); aerr != nil {
		n.NetPending = saved
		return nil, aerr
	}
	if typ == "bridge" && x["bridge_vlan_aware"] != nil && x["bridge_vids"] == nil {
		x["bridge_vids"] = "2-4094"
	}
	if br := str(x["ovs_bridge"]); br != "" {
		if _, b := findIface(cfg, br); b != nil {
			b["ovs_ports"] = strings.TrimSpace(str(b["ovs_ports"]) + " " + name)
		}
	}
	maxPrio := 0
	for _, o := range cfg {
		if p, _ := strconv.Atoi(str(o["priority"])); p > maxPrio {
			maxPrio = p
		}
	}
	x["priority"] = maxPrio + 1
	n.NetPending = append(cfg, x)
	return nil, nil
}

func handleNodeNetworkUpdate(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	if c.str("type") == "" {
		return nil, paramErr1("type", "property is missing and it is not optional")
	}
	saved := n.NetPending
	cfg := n.netCfg()
	_, x := findIface(cfg, c.vars["iface"])
	if x == nil {
		n.NetPending = saved
		return nil, paramErr1("iface", "interface does not exist")
	}
	before := cloneIfaces([]map[string]any{x})[0]
	if aerr := c.applyNetParams(n, cfg, x, false); aerr != nil {
		for k := range x {
			delete(x, k)
		}
		for k, v := range before {
			x[k] = v
		}
		n.NetPending = saved
		return nil, aerr
	}
	if x["type"] == "bridge" && x["bridge_vlan_aware"] != nil && x["bridge_vids"] == nil {
		x["bridge_vids"] = "2-4094"
	}
	if saved == nil && netDiff(n.Network, n.NetPending) == "" {
		n.NetPending = nil
	}
	return nil, nil
}

func handleNodeNetworkDelete(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	name := c.vars["iface"]
	saved := n.NetPending
	cfg := n.netCfg()
	i, x := findIface(cfg, name)
	if x == nil {
		n.NetPending = saved
		return nil, paramErr1("iface", "interface does not exist")
	}
	for _, o := range cfg {
		if o["type"] == "vlan" && o["vlan-raw-device"] == name {
			n.NetPending = saved
			return nil, internalErr("vlan '%s' - unable to find parent '%s'", o["iface"], name)
		}
	}
	n.NetPending = append(cfg[:i:i], cfg[i+1:]...)
	return nil, nil
}

func handleNodeNetworkRevert(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	n.NetPending = nil
	return nil, nil
}

func handleNodeNetworkApply(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	t := c.s.startTask(n.Name, "srvreload", "networking", c.who.authID(), 2*time.Second, nil, func() string {
		if n.NetPending == nil {
			return "OK"
		}
		next := cloneIfaces(n.NetPending)
		for _, x := range next {
			if x["type"] == "eth" {
				if _, old := findIface(n.Network, str(x["iface"])); old != nil {
					x["exists"] = old["exists"]
					if old["active"] != nil {
						x["active"] = old["active"]
					}
				}
				continue
			}
			if x["autostart"] != nil {
				x["active"] = 1
			}
		}
		n.Network = next
		n.NetPending = nil
		return "OK"
	})
	return t.UPID, nil
}

// --- /etc/network/interfaces rendering and diff ---

func renderInterfaces(cfg []map[string]any) []string {
	l := append([]map[string]any(nil), cfg...)
	sort.SliceStable(l, func(i, j int) bool {
		pi, _ := strconv.Atoi(str(l[i]["priority"]))
		pj, _ := strconv.Atoi(str(l[j]["priority"]))
		if pi != pj {
			return pi < pj
		}
		return str(l[i]["iface"]) < str(l[j]["iface"])
	})
	out := []string{"auto lo", "iface lo inet loopback", ""}
	for _, x := range l {
		name := str(x["iface"])
		if x["autostart"] != nil {
			out = append(out, "auto "+name)
		}
		method := str(x["method"])
		if method == "" {
			method = "manual"
		}
		out = append(out, fmt.Sprintf("iface %s inet %s", name, method))
		add := func(k, v string) {
			if v != "" {
				out = append(out, "\t"+k+" "+v)
			}
		}
		if method == "static" {
			add("address", str(x["cidr"]))
			add("gateway", str(x["gateway"]))
		}
		switch x["type"] {
		case "bridge":
			ports := str(x["bridge_ports"])
			if ports == "" {
				ports = "none"
			}
			add("bridge-ports", ports)
			add("bridge-stp", str(x["bridge_stp"]))
			add("bridge-fd", str(x["bridge_fd"]))
			if x["bridge_vlan_aware"] != nil {
				add("bridge-vlan-aware", "yes")
				add("bridge-vids", str(x["bridge_vids"]))
			}
		case "bond":
			slaves := str(x["slaves"])
			if slaves == "" {
				slaves = "none"
			}
			add("bond-slaves", slaves)
			add("bond-miimon", str(x["bond_miimon"]))
			add("bond-mode", str(x["bond_mode"]))
			add("bond-xmit-hash-policy", str(x["bond_xmit_hash_policy"]))
			add("bond-primary", str(x["bond-primary"]))
		case "vlan":
			if !strings.Contains(name, ".") {
				add("vlan-raw-device", str(x["vlan-raw-device"]))
				add("vlan-id", str(x["vlan-id"]))
			}
		case "OVSBridge":
			out = append(out, "\tovs_type OVSBridge")
			add("ovs_ports", str(x["ovs_ports"]))
		case "OVSBond":
			out = append(out, "\tovs_type OVSBond")
			add("ovs_bridge", str(x["ovs_bridge"]))
			add("ovs_bonds", str(x["ovs_bonds"]))
		case "OVSIntPort":
			out = append(out, "\tovs_type OVSIntPort")
			add("ovs_bridge", str(x["ovs_bridge"]))
		}
		if strings.HasPrefix(str(x["type"]), "OVS") {
			add("ovs_options", str(x["ovs_options"]))
			if t := str(x["ovs_tag"]); t != "" {
				add("ovs_options", "tag="+t)
			}
		}
		add("mtu", str(x["mtu"]))
		add("vrf", str(x["vrf"]))
		switch str(x["ip-forward"]) {
		case "1":
			add("ip-forward", "on")
		case "0":
			add("ip-forward", "off")
		}
		for _, cl := range strings.Split(strings.TrimRight(str(x["comments"]), "\n"), "\n") {
			if cl != "" {
				out = append(out, "#"+cl)
			}
		}
		if x["method6"] == "static" {
			out = append(out, "", fmt.Sprintf("iface %s inet6 static", name))
			add("address", str(x["cidr6"]))
			add("gateway", str(x["gateway6"]))
		}
		out = append(out, "")
	}
	return append(out, "source /etc/network/interfaces.d/*")
}

// netDiff is a unified diff (one hunk) of the applied and the pending file, "" when equal.
func netDiff(cur, next []map[string]any) string {
	return unifiedDiff(renderInterfaces(cur), renderInterfaces(next), "/etc/network/interfaces", "/etc/network/interfaces.new")
}

// unifiedDiff renders a one-hunk unified diff of two line lists ("" when they are equal).
func unifiedDiff(a, b []string, from, to string) string {
	// longest common subsequence
	m, k := len(a), len(b)
	lcs := make([][]int, m+1)
	for i := range lcs {
		lcs[i] = make([]int, k+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := k - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var body []string
	changed := false
	i, j := 0, 0
	for i < m || j < k {
		switch {
		case i < m && j < k && a[i] == b[j]:
			body = append(body, " "+a[i])
			i++
			j++
		case j < k && (i == m || lcs[i][j+1] >= lcs[i+1][j]):
			body = append(body, "+"+b[j])
			j++
			changed = true
		default:
			body = append(body, "-"+a[i])
			i++
			changed = true
		}
	}
	if !changed {
		return ""
	}
	start := func(n int) int {
		if n == 0 {
			return 0
		}
		return 1
	}
	head := fmt.Sprintf("--- %s\n+++ %s\n@@ -%d,%d +%d,%d @@\n", from, to, start(m), m, start(k), k)
	return head + strings.Join(body, "\n") + "\n"
}

func (s *Server) netRoutes(r *router) {
	r.add("GET", "/nodes/{node}/network", handleNodeNetwork)
	r.add("POST", "/nodes/{node}/network", handleNodeNetworkCreate)
	r.add("PUT", "/nodes/{node}/network", handleNodeNetworkApply)
	r.add("DELETE", "/nodes/{node}/network", handleNodeNetworkRevert)
	r.add("GET", "/nodes/{node}/network/{iface}", handleNodeNetworkIface)
	r.add("PUT", "/nodes/{node}/network/{iface}", handleNodeNetworkUpdate)
	r.add("DELETE", "/nodes/{node}/network/{iface}", handleNodeNetworkDelete)
}
