package mock

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// SDN fabrics, prefix lists and route maps as PVE 9.3.1 behaves (probed on the demo cluster).
// These live in the Rust-backed part of SDN and differ from zones and VNets:
//
//   - Fabrics and their nodes share one file and one digest (SHA-256); prefix lists and route
//     maps have one each. Every list carries the digest, the pending view too.
//   - The pending view of an object that is new puts everything (the ID included) inside
//     `pending`; nothing but `state` and `digest` is at the top.
//   - Errors are serde/Rust texts ("error: missing field `value`") wrapped in the Perl handler's
//     "creating … failed: " prefix.
//
// Kinds in sdnState: "fabrics" (id), "fabric-nodes" (<fabric>_<node>), "prefix-lists" (id),
// "route-maps" (<map>_<order>).

const (
	fabricKind  = "fabrics"
	fnodeKind   = "fabric-nodes"
	plistKind   = "prefix-lists"
	routeMapKnd = "route-maps"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// rsDigest is the digest of the file a kind lives in.
func (s *Server) rsDigest(kind string) string {
	cfg := s.st.sdn.cfg
	if kind == fabricKind || kind == fnodeKind {
		return sha256Hex("fabrics\n" + sdnFile(cfg[fabricKind]) + sdnFile(cfg[fnodeKind]))
	}
	return sha256Hex(kind + "\n" + sdnFile(cfg[kind]))
}

// rsPendingView is the `pending=1` form of one object.
func (s *Server) rsPendingView(kind, id string, view func(sdnObj) map[string]any, top map[string]any) map[string]any {
	sd := s.st.sdn
	run, inRun := sd.run[kind][id]
	cur, inCur := sd.cfg[kind][id]
	out := map[string]any{}
	for k, v := range top {
		out[k] = v
	}
	if inRun {
		for k, v := range view(run) {
			out[k] = v
		}
	}
	out["digest"] = s.rsDigest(kind)
	switch {
	case !inCur:
		out["state"] = "deleted"
	case !inRun:
		out["state"] = "new"
		out["pending"] = view(cur)
	case sdnFile(map[string]sdnObj{id: run}) != sdnFile(map[string]sdnObj{id: cur}):
		out["state"] = "changed"
		out["pending"] = view(cur)
	}
	if p, ok := out["pending"].(map[string]any); ok {
		delete(p, "type")
	}
	return out
}

// rsList lists a kind in the default, running or pending view.
func (c *ctx) rsList(kind string, keep func(id string, o sdnObj) bool, view func(sdnObj) map[string]any, top map[string]any) ([]map[string]any, *apiError) {
	sd := c.s.st.sdn
	pending, err := c.boolParam("pending")
	if err != nil {
		return nil, err
	}
	running, err := c.boolParam("running")
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	d := c.s.rsDigest(kind)
	switch {
	case pending:
		ids := map[string]bool{}
		for id := range sd.run[kind] {
			ids[id] = true
		}
		for id := range sd.cfg[kind] {
			ids[id] = true
		}
		for _, id := range sortedKeys(ids) {
			o := sd.cfg[kind][id]
			if o == nil {
				o = sd.run[kind][id]
			}
			if keep(id, o) {
				out = append(out, c.s.rsPendingView(kind, id, view, top))
			}
		}
	case running:
		for _, id := range sortedKeys(sd.run[kind]) {
			if o := sd.run[kind][id]; keep(id, o) {
				out = append(out, view(o))
			}
		}
	default:
		for _, id := range sortedKeys(sd.cfg[kind]) {
			if o := sd.cfg[kind][id]; keep(id, o) {
				v := view(o)
				v["digest"] = d
				out = append(out, v)
			}
		}
	}
	return out, nil
}

func objView(o sdnObj) map[string]any {
	out := map[string]any{}
	for k, v := range o {
		if k != "type" {
			out[k] = v
		}
	}
	return out
}

// rustErr is a failure inside the Rust part: "<op> failed: <msg>".
func rustErr(op, format string, args ...any) *apiError {
	return internalErr("%s failed: %s\n", op, fmt.Sprintf(format, args...))
}

func (c *ctx) rsDigestCheck(kind, op string) *apiError {
	if d := c.str("digest"); d != "" && d != c.s.rsDigest(kind) {
		return rustErr(op, "detected modified configuration - file changed by other user? Try again.")
	}
	return nil
}

// ===================== fabrics =====================

var fabricIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,6}[a-zA-Z0-9]$`)

var fabricProtocols = []string{"openfabric", "ospf", "wireguard", "bgp"}

// fabricKeys are the options each protocol keeps (others are dropped silently, as on PVE).
var fabricKeys = map[string][]string{
	"openfabric": {"ip_prefix", "ip6_prefix", "hello_interval", "csnp_interval", "route_filter"},
	"ospf":       {"ip_prefix", "ip6_prefix", "area", "redistribute", "route_filter", "zone"},
	"wireguard":  {"ip_prefix", "ip6_prefix", "persistent_keepalive"},
	"bgp":        {"ip_prefix", "ip6_prefix", "redistribute", "zone"},
}

// fabricDeletable is the `delete` enumeration per protocol.
var fabricDeletable = map[string][]string{
	"openfabric": {"ip_prefix", "ip6_prefix", "hello_interval", "csnp_interval", "route_filter"},
	"ospf":       {"ip_prefix", "ip6_prefix", "redistribute", "route_filter"},
	"wireguard":  {"ip_prefix", "ip6_prefix", "persistent_keepalive"},
	"bgp":        {"ip_prefix", "ip6_prefix", "redistribute"},
}

var fabricNumKeys = map[string]bool{"hello_interval": true, "csnp_interval": true, "persistent_keepalive": true}

func fabricView(o sdnObj) map[string]any { return objView(o) }

func (c *ctx) setFabricParams(o sdnObj, proto string) *apiError {
	for _, k := range fabricKeys[proto] {
		if !c.has(k) {
			continue
		}
		switch {
		case k == "redistribute":
			o[k] = append([]string{}, c.list(k)...)
		case fabricNumKeys[k]:
			n, err := strconv.ParseFloat(c.str(k), 64)
			if err != nil {
				return paramErr1(k, fmt.Sprintf("type check ('number') failed - got '%s'", c.str(k)))
			}
			o[k] = n
		default:
			o[k] = c.str(k)
		}
	}
	return nil
}

func prefixOf(o sdnObj, k string) (netip.Prefix, bool) {
	v := objStr(o, k)
	if v == "" {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(v)
	return p.Masked(), err == nil
}

// vrfFabric names the fabric that uses a Simple zone as its VRF.
func (s *Server) vrfFabric(zone string) string {
	for _, id := range sortedKeys(s.st.sdn.cfg[fabricKind]) {
		if objStr(s.st.sdn.cfg[fabricKind][id], "zone") == zone {
			return id
		}
	}
	return ""
}

func (s *Server) fabricNodes(fabric string) []string {
	var out []string
	for _, key := range sortedKeys(s.st.sdn.cfg[fnodeKind]) {
		if objStr(s.st.sdn.cfg[fnodeKind][key], "fabric_id") == fabric {
			out = append(out, key)
		}
	}
	return out
}

// checkFabric validates a fabric object (create and update).
func (c *ctx) checkFabric(op, id string, o sdnObj) *apiError {
	sd := c.s.st.sdn
	proto := objStr(o, "protocol")
	_, has4 := prefixOf(o, "ip_prefix")
	_, has6 := prefixOf(o, "ip6_prefix")
	if proto == "ospf" && objStr(o, "area") == "" {
		return rustErr(op, "error: missing field `area`")
	}
	if (proto == "openfabric" || proto == "ospf" || proto == "bgp") && !has4 && !has6 {
		return rustErr(op, "fabric '%s' does not have an IP prefix configured", id)
	}
	if f := objStr(o, "route_filter"); f != "" && sd.cfg[plistKind][f] == nil {
		return sdnVerify(op, map[string]string{"route_filter": "could not find prefix list " + f})
	}
	for _, other := range sortedKeys(sd.cfg[fabricKind]) {
		if other == id {
			continue
		}
		for _, k := range []string{"ip_prefix", "ip6_prefix"} {
			a, ok1 := prefixOf(o, k)
			b, ok2 := prefixOf(sd.cfg[fabricKind][other], k)
			if ok1 && ok2 && a.Overlaps(b) {
				fam := "IPv4"
				if k == "ip6_prefix" {
					fam = "IPv6"
				}
				return rustErr(op, "IP prefix %s in fabric '%s' overlaps with %s prefix %s in fabric '%s'", a, id, fam, b, other)
			}
		}
	}
	// node addresses must stay inside the prefixes
	for _, key := range c.s.fabricNodes(id) {
		n := sd.cfg[fnodeKind][key]
		if objStr(n, "protocol") != proto {
			return rustErr(op, "node has a different protocol than the referenced fabric")
		}
		if msg := nodeAddrError(o, n, id); msg != "" {
			return rustErr(op, "%s", msg)
		}
	}
	return nil
}

// nodeAddrError checks a node's IPs against the fabric prefixes.
func nodeAddrError(f, n sdnObj, fabric string) string {
	for _, pair := range [][2]string{{"ip", "ip_prefix"}, {"ip6", "ip6_prefix"}} {
		v := objStr(n, pair[0])
		if v == "" {
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			continue
		}
		p, ok := prefixOf(f, pair[1])
		if !ok {
			return fmt.Sprintf("fabric '%s' does not have an IP prefix configured for the node IP %s", fabric, v)
		}
		if !p.Contains(a) {
			return fmt.Sprintf("node IP %s is outside the IP prefix %s of the fabric", v, p)
		}
	}
	return ""
}

func (c *ctx) checkFabricZone(op, proto, zone string) *apiError {
	sd := c.s.st.sdn
	z := sd.cfg["zones"][zone]
	switch {
	case z == nil:
		return sdnVerify(op, map[string]string{"zone": "could not find zone '" + zone + "'"})
	case proto != "ospf" && proto != "bgp":
		return sdnVerify(op, map[string]string{"zone": "VRF zones are only supported for BGP and OSPF fabrics"})
	case objStr(z, "type") != "simple":
		return sdnVerify(op, map[string]string{"zone": "zone '" + zone + "' is not a simple zone"})
	case !objOn(z, "dedicated-vrf"):
		return sdnVerify(op, map[string]string{"zone": "zone '" + zone + "' is configured to use the default VRF"})
	}
	return nil
}

func handleFabricIndex(c *ctx) (any, *apiError) {
	if err := c.require("/sdn/fabrics", "SDN.Audit"); err != nil {
		return nil, err
	}
	return index("subdir", "fabric", "node", "all"), nil
}

func (c *ctx) canFabric(id string) bool {
	return c.s.canAny(c.who, "/sdn/fabrics/"+id, "SDN.Audit", "SDN.Allocate")
}

func (c *ctx) canFabricNode(o sdnObj) bool {
	return c.canFabric(objStr(o, "fabric_id")) && c.s.canAny(c.who, "/nodes/"+objStr(o, "node_id"), "Sys.Audit", "Sys.Modify")
}

func handleFabricList(c *ctx) (any, *apiError) {
	return c.rsList(fabricKind, func(id string, o sdnObj) bool { return c.canFabric(id) }, fabricView, nil)
}

func handleFabricNodeList(c *ctx) (any, *apiError) {
	fid := c.vars["fabric_id"]
	if fid != "" {
		if err := c.require("/sdn/fabrics/"+fid, "SDN.Audit"); err != nil {
			return nil, err
		}
		if p, _ := c.boolParam("pending"); p && c.s.st.sdn.run[fabricKind][fid] == nil {
			return nil, internalErr("fabric '%s' does not exist in configuration\n", fid)
		}
	}
	return c.rsList(fnodeKind, func(_ string, o sdnObj) bool {
		return (fid == "" || objStr(o, "fabric_id") == fid) && c.canFabricNode(o)
	}, objView, nil)
}

func handleFabricAll(c *ctx) (any, *apiError) {
	f, err := handleFabricList(c)
	if err != nil {
		return nil, err
	}
	n, err := handleFabricNodeList(c)
	if err != nil {
		return nil, err
	}
	return map[string]any{"fabrics": f, "nodes": n}, nil
}

func handleFabricGet(c *ctx) (any, *apiError) {
	id := c.vars["id"]
	if err := c.requireAny("/sdn/fabrics/"+id, "SDN.Audit", "SDN.Allocate"); err != nil {
		return nil, err
	}
	o := c.s.st.sdn.cfg[fabricKind][id]
	if o == nil {
		return nil, internalErr("fabric '%s' does not exist in configuration\n", id)
	}
	v := fabricView(o)
	v["digest"] = c.s.rsDigest(fabricKind)
	return v, nil
}

func (c *ctx) fabricProtocol() (string, *apiError) {
	if !c.has("protocol") {
		return "", paramErr1("protocol", "property is missing and it is not optional")
	}
	p := c.str("protocol")
	if !slices.Contains(fabricProtocols, p) {
		return "", paramErr1("protocol", fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", p, strings.Join(fabricProtocols, ", ")))
	}
	return p, nil
}

func handleFabricCreate(c *ctx) (any, *apiError) {
	const op = "adding fabric"
	if err := c.require("/sdn/fabrics", "SDN.Allocate"); err != nil {
		return nil, err
	}
	id := c.str("id")
	if !fabricIDRe.MatchString(id) {
		return nil, paramErr1("id", "value does not match the regex pattern")
	}
	proto, err := c.fabricProtocol()
	if err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if err := c.rsDigestCheck(fabricKind, op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg[fabricKind][id] != nil {
		return nil, rustErr(op, "fabric '%s' already exists in config", id)
	}
	o := sdnObj{"id": id, "protocol": proto}
	if err := c.setFabricParams(o, proto); err != nil {
		return nil, err
	}
	if proto == "bgp" {
		for _, cid := range sortedKeys(sd.cfg["controllers"]) {
			if objStr(sd.cfg["controllers"][cid], "type") == "bgp" {
				return nil, rustErr(op, "cannot configure a BGP fabric while BGP controller '%s' exists: both target the default-VRF BGP router", cid)
			}
		}
	}
	if z := c.str("zone"); z != "" {
		if err := c.checkFabricZone(op, proto, z); err != nil {
			return nil, err
		}
	}
	if err := c.checkFabric(op, id, o); err != nil {
		return nil, err
	}
	sd.cfg[fabricKind][id] = o
	return "", nil
}

func handleFabricUpdate(c *ctx) (any, *apiError) {
	const op = "updating fabric"
	id := c.vars["id"]
	if err := c.require("/sdn/fabrics/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	proto, err := c.fabricProtocol()
	if err != nil {
		return nil, err
	}
	for i, k := range c.list("delete") {
		if !slices.Contains(fabricDeletable[proto], k) {
			return nil, paramErr1(fmt.Sprintf("delete[%d]", i), fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", k, strings.Join(fabricDeletable[proto], ", ")))
		}
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if err := c.rsDigestCheck(fabricKind, op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	o := sd.cfg[fabricKind][id]
	if o == nil {
		return nil, rustErr(op, "fabric '%s' does not exist in configuration", id)
	}
	if c.has("zone") && c.str("zone") != objStr(o, "zone") {
		return nil, sdnVerify(op, map[string]string{"zone": "cannot change the VRF zone of an existing fabric"})
	}
	next := o.clone()
	next["protocol"] = proto
	for _, k := range c.list("delete") {
		delete(next, k)
	}
	if err := c.setFabricParams(next, proto); err != nil {
		return nil, err
	}
	if err := c.checkFabric(op, id, next); err != nil {
		return nil, err
	}
	sd.cfg[fabricKind][id] = next
	return "", nil
}

func handleFabricDelete(c *ctx) (any, *apiError) {
	const op = "deleting fabric"
	id := c.vars["id"]
	if err := c.require("/sdn/fabrics/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg[fabricKind][id] == nil {
		return nil, rustErr(op, "fabric '%s' does not exist in configuration", id)
	}
	for _, zid := range sortedKeys(sd.cfg["zones"]) {
		if objStr(sd.cfg["zones"][zid], "fabric") == id {
			return nil, rustErr(op, "this fabric is still used in the VXLAN zone \"%s\" at /usr/share/perl5/PVE/API2/Network/SDN/Fabrics/Fabric.pm line 306.", zid)
		}
	}
	for _, cid := range sortedKeys(sd.cfg["controllers"]) {
		if objStr(sd.cfg["controllers"][cid], "fabric") == id {
			return nil, rustErr(op, "this fabric is still used in the EVPN controller \"%s\" at /usr/share/perl5/PVE/API2/Network/SDN/Fabrics/Fabric.pm line 314.", cid)
		}
	}
	for _, key := range c.s.fabricNodes(id) {
		delete(sd.cfg[fnodeKind], key)
	}
	delete(sd.cfg[fabricKind], id)
	return "", nil
}

// --- fabric nodes ---

var fnodeKeys = map[string][]string{
	"openfabric": {"ip", "ip6", "interfaces"},
	"ospf":       {"ip", "interfaces"},
	"bgp":        {"ip", "ip6", "interfaces"},
	"wireguard":  {"role", "interfaces", "endpoint", "allowed_ips", "peers", "public_key"},
}

var fnodeListKeys = map[string]bool{"interfaces": true, "allowed_ips": true, "peers": true}

// wgKey derives a stable fake WireGuard public key.
func wgKey(seed string) string {
	sum := sha256.Sum256([]byte("wg:" + seed))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func validWgKey(k string) bool {
	b, err := base64.StdEncoding.DecodeString(k)
	return err == nil && len(b) == 32
}

func (c *ctx) setNodeParams(o sdnObj, proto string) {
	for _, k := range fnodeKeys[proto] {
		if !c.has(k) {
			continue
		}
		if fnodeListKeys[k] {
			o[k] = append([]string{}, c.list(k)...)
		} else {
			o[k] = c.str(k)
		}
	}
}

// fixWgInterfaces checks WireGuard interface strings and adds a generated public key.
func fixWgInterfaces(op, node string, o sdnObj) *apiError {
	l, _ := o["interfaces"].([]string)
	for i, s := range l {
		p := parseProps(s)
		if p["listen_port"] == "" {
			return rustErr(op, "error: missing field `listen_port`")
		}
		if p["public_key"] != "" {
			continue
		}
		parts := []string{"name=" + p["name"], "listen_port=" + p["listen_port"], "public_key=" + wgKey(node+"/"+p["name"])}
		for _, k := range []string{"ip", "ip6"} {
			if p[k] != "" {
				parts = append(parts, k+"="+p[k])
			}
		}
		l[i] = strings.Join(parts, ",")
	}
	return nil
}

func (c *ctx) checkFabricNode(op, fid, nid string, f, o sdnObj) *apiError {
	sd := c.s.st.sdn
	proto := objStr(o, "protocol")
	if proto != objStr(f, "protocol") {
		return rustErr(op, "node has a different protocol than the referenced fabric")
	}
	if proto == "wireguard" {
		if objStr(o, "role") == "" {
			return rustErr(op, "error: missing field `role`")
		}
		if objStr(o, "role") == "external" {
			if objStr(o, "public_key") == "" {
				return rustErr(op, "error: missing field `public_key`")
			}
			return nil
		}
		for _, pr := range o["peers"].([]string) {
			p := parseProps(pr)
			if p["type"] == "internal" && p["node_iface"] == "" {
				return rustErr(op, "error: missing field `node_iface`")
			}
		}
		return fixWgInterfaces(op, nid, o)
	}
	if objStr(o, "ip") == "" && objStr(o, "ip6") == "" {
		return rustErr(op, "node '%s_%s' does not have an IP configured", fid, nid)
	}
	if msg := nodeAddrError(f, o, fid); msg != "" {
		return rustErr(op, "%s", msg)
	}
	for _, key := range c.s.fabricNodes(fid) {
		n := sd.cfg[fnodeKind][key]
		if objStr(n, "node_id") == nid {
			continue
		}
		for _, k := range []string{"ip", "ip6"} {
			if v := objStr(o, k); v != "" && objStr(n, k) == v {
				return rustErr(op, "fabric %s contains nodes with duplicated IPs", fid)
			}
		}
	}
	// an interface belongs to one fabric per node
	mine := map[string]bool{}
	ifs, _ := o["interfaces"].([]string)
	for _, s := range ifs {
		mine[parseProps(s)["name"]] = true
	}
	for _, key := range sortedKeys(sd.cfg[fnodeKind]) {
		n := sd.cfg[fnodeKind][key]
		if objStr(n, "node_id") != nid || objStr(n, "fabric_id") == fid {
			continue
		}
		other, _ := n["interfaces"].([]string)
		for _, s := range other {
			if mine[parseProps(s)["name"]] {
				return rustErr(op, "interface is already in use by another fabric")
			}
		}
	}
	return nil
}

func (c *ctx) checkNodeParams() *apiError {
	if k := c.str("public_key"); k != "" && !validWgKey(k) {
		return paramErr1("public_key", "invalid format - invalid wireguard key format\n")
	}
	for i, s := range c.list("peers") {
		if parseProps(s)["iface"] == "" {
			return paramErr1(fmt.Sprintf("peers[%d]", i), fmt.Sprintf("invalid format - format error\npeers[%d].iface: property is missing and it is not optional\n", i))
		}
	}
	for i, s := range c.list("interfaces") {
		if !strings.Contains(s, "=") {
			return paramErr1(fmt.Sprintf("interfaces[%d]", i), "invalid format - value without key, but schema does not define a default key\n")
		}
	}
	return nil
}

func handleFabricNodeGet(c *ctx) (any, *apiError) {
	fid, nid := c.vars["fabric_id"], c.vars["node_id"]
	if err := c.requireAny("/sdn/fabrics/"+fid, "SDN.Audit", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.requireAny("/nodes/"+nid, "Sys.Audit", "Sys.Modify"); err != nil {
		return nil, err
	}
	o := c.s.st.sdn.cfg[fnodeKind][fid+"_"+nid]
	if o == nil {
		return nil, internalErr("node '%s' does not exist in fabric '%s'\n", nid, fid)
	}
	v := objView(o)
	v["digest"] = c.s.rsDigest(fnodeKind)
	return v, nil
}

func handleFabricNodeCreate(c *ctx) (any, *apiError) {
	const op = "adding node"
	fid, nid := c.vars["fabric_id"], c.str("node_id")
	if err := c.require("/sdn/fabrics/"+fid, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+nid, "Sys.Modify"); err != nil {
		return nil, err
	}
	proto, err := c.fabricProtocol()
	if err != nil {
		return nil, err
	}
	if err := c.checkNodeParams(); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if err := c.rsDigestCheck(fnodeKind, op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	f := sd.cfg[fabricKind][fid]
	if f == nil {
		return nil, rustErr(op, "fabric '%s' does not exist in configuration", fid)
	}
	o := sdnObj{"fabric_id": fid, "node_id": nid, "protocol": proto}
	if proto == "wireguard" {
		o["peers"] = []string{}
	}
	c.setNodeParams(o, proto)
	if err := c.checkFabricNode(op, fid, nid, f, o); err != nil {
		return nil, err
	}
	if sd.cfg[fnodeKind][fid+"_"+nid] != nil {
		return nil, rustErr(op, "node '%s' already exists in config for fabric %s", nid, fid)
	}
	if proto == "wireguard" && len(o["peers"].([]string)) == 0 {
		delete(o, "peers")
	}
	sd.cfg[fnodeKind][fid+"_"+nid] = o
	return "", nil
}

func handleFabricNodeUpdate(c *ctx) (any, *apiError) {
	const op = "updating node"
	fid, nid := c.vars["fabric_id"], c.vars["node_id"]
	if err := c.require("/sdn/fabrics/"+fid, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+nid, "Sys.Modify"); err != nil {
		return nil, err
	}
	proto, err := c.fabricProtocol()
	if err != nil {
		return nil, err
	}
	if err := c.checkNodeParams(); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if err := c.rsDigestCheck(fnodeKind, op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	o := sd.cfg[fnodeKind][fid+"_"+nid]
	if o == nil {
		return nil, rustErr(op, "node '%s' does not exist in fabric '%s'", nid, fid)
	}
	next := o.clone()
	for _, k := range c.list("delete") {
		if fnodeListKeys[k] {
			next[k] = []string{}
		} else {
			delete(next, k)
		}
	}
	c.setNodeParams(next, proto)
	if proto == "wireguard" && next["peers"] == nil {
		next["peers"] = []string{}
	}
	if err := c.checkFabricNode(op, fid, nid, sd.cfg[fabricKind][fid], next); err != nil {
		return nil, err
	}
	if l, ok := next["peers"].([]string); ok && len(l) == 0 && o["peers"] == nil {
		delete(next, "peers")
	}
	sd.cfg[fnodeKind][fid+"_"+nid] = next
	return "", nil
}

func handleFabricNodeDelete(c *ctx) (any, *apiError) {
	const op = "deleting node"
	fid, nid := c.vars["fabric_id"], c.vars["node_id"]
	if err := c.require("/sdn/fabrics/"+fid, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+nid, "Sys.Modify"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg[fnodeKind][fid+"_"+nid] == nil {
		return nil, rustErr(op, "node '%s' does not exist in fabric '%s'", nid, fid)
	}
	delete(sd.cfg[fnodeKind], fid+"_"+nid)
	return "", nil
}

// --- node status (running configuration) ---

func (c *ctx) runningFabricNode() (sdnObj, sdnObj, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, nil, err
	}
	fid := c.vars["fabric"]
	if err := c.require("/sdn/fabrics/"+fid, "SDN.Audit"); err != nil {
		return nil, nil, err
	}
	sd := c.s.st.sdn
	f := sd.run[fabricKind][fid]
	me := sd.run[fnodeKind][fid+"_"+n.Name]
	if f == nil || me == nil {
		return nil, nil, internalErr("No such file or directory (os error 2)\n")
	}
	return f, me, nil
}

func handleNodeFabricIndex(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if err := c.require("/sdn/fabrics/"+c.vars["fabric"], "SDN.Audit"); err != nil {
		return nil, err
	}
	return index("subdir", "interfaces", "neighbors", "routes"), nil
}

func (s *Server) runPeers(f sdnObj, me sdnObj) []sdnObj {
	var out []sdnObj
	for _, key := range sortedKeys(s.st.sdn.run[fnodeKind]) {
		n := s.st.sdn.run[fnodeKind][key]
		if objStr(n, "fabric_id") == objStr(me, "fabric_id") && objStr(n, "node_id") != objStr(me, "node_id") {
			out = append(out, n)
		}
	}
	return out
}

func handleNodeFabricInterfaces(c *ctx) (any, *apiError) {
	f, me, err := c.runningFabricNode()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	if objStr(f, "protocol") != "wireguard" {
		out = append(out, map[string]any{"name": "dummy_" + objStr(f, "id"), "type": "Loopback", "state": "Up"})
	}
	l, _ := me["interfaces"].([]string)
	for _, s := range l {
		p := parseProps(s)
		e := map[string]any{"name": p["name"], "state": "Up"}
		switch objStr(f, "protocol") {
		case "wireguard":
			port, _ := strconv.Atoi(p["listen_port"])
			e["state"] = "up"
			e["type"] = "wireguard"
			e["listen-port"] = port
			e["public-key"] = p["public_key"]
		case "ospf":
			t := p["network_type"]
			if t == "" {
				t = "broadcast"
			}
			e["type"] = t
		default:
			e["type"] = "Point-to-Point"
		}
		out = append(out, e)
	}
	return out, nil
}

func handleNodeFabricNeighbors(c *ctx) (any, *apiError) {
	f, me, err := c.runningFabricNode()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	peers := c.s.runPeers(f, me)
	if objStr(f, "protocol") == "wireguard" {
		// only the peers this node lists (PVE 9.3.1); internal peers by their interface
		now := c.s.clock.Now().Unix()
		run := c.s.st.sdn.run[fnodeKind]
		pl, _ := me["peers"].([]string)
		for i, ps := range pl {
			pp := parseProps(ps)
			n := run[objStr(f, "id")+"_"+pp["node"]]
			if n == nil {
				continue
			}
			e := map[string]any{"interface": pp["iface"], "status": "active", "latest-handshake": now - int64(20+i*7),
				"bytes-rx": 18234 + i*1000, "bytes-tx": 20412 + i*900}
			var allowed []string
			if objStr(n, "role") == "external" {
				e["name"] = objStr(n, "node_id")
				e["public-key"] = objStr(n, "public_key")
				e["neighbor"] = objStr(n, "endpoint")
			} else {
				ifs, _ := n["interfaces"].([]string)
				p := map[string]string{}
				for _, x := range ifs {
					if q := parseProps(x); q["name"] == pp["node_iface"] {
						p = q
					}
				}
				e["name"] = fmt.Sprintf("%s (%s)", objStr(n, "node_id"), p["name"])
				e["public-key"] = p["public_key"]
				if ep := objStr(n, "endpoint"); ep != "" {
					e["neighbor"] = ep + ":" + p["listen_port"]
				}
				if ip := p["ip"]; ip != "" {
					a, _, _ := strings.Cut(ip, "/")
					allowed = append(allowed, a+"/32")
				}
			}
			if l, ok := n["allowed_ips"].([]string); ok {
				allowed = append(allowed, l...)
			}
			if len(allowed) > 0 {
				e["allowed-ips"] = strings.Join(allowed, ",")
			}
			if ka := objStr(f, "persistent_keepalive"); ka != "" {
				k, _ := strconv.ParseFloat(ka, 64)
				e["persistent-keepalive"] = k
			}
			out = append(out, e)
		}
		return out, nil
	}
	for _, n := range peers {
		status := "Up"
		if objStr(f, "protocol") == "ospf" {
			status = "Full/DROther"
		}
		out = append(out, map[string]any{"neighbor": objStr(n, "node_id"), "status": status, "uptime": "8h24m12s"})
	}
	return out, nil
}

func handleNodeFabricRoutes(c *ctx) (any, *apiError) {
	f, me, err := c.runningFabricNode()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, n := range c.s.runPeers(f, me) {
		if ip := objStr(n, "ip"); ip != "" {
			out = append(out, map[string]any{"route": ip + "/32", "via": []string{ip}})
		}
		if ip := objStr(n, "ip6"); ip != "" {
			out = append(out, map[string]any{"route": ip + "/128", "via": []string{"fe80::1"}})
		}
		if l, ok := n["allowed_ips"].([]string); ok {
			for _, a := range l {
				out = append(out, map[string]any{"route": a, "via": []string{objStr(n, "node_id")}})
			}
		}
	}
	return out, nil
}

// fabricResources are the resource-list entries of applied fabrics (one per member node).
func (s *Server) fabricResources(c *ctx) []map[string]any {
	var out []map[string]any
	sd := s.st.sdn
	for _, key := range sortedKeys(sd.run[fnodeKind]) {
		n := sd.run[fnodeKind][key]
		fid, nid := objStr(n, "fabric_id"), objStr(n, "node_id")
		f := sd.run[fabricKind][fid]
		if f == nil || s.st.nodeByName[nid] == nil || !s.canAny(c.who, "/sdn/fabrics/"+fid, "SDN.Audit", "SDN.Allocate") {
			continue
		}
		status := "ok"
		ifs, _ := n["interfaces"].([]string)
		switch {
		case !s.st.nodeByName[nid].Online:
			status = "unknown"
		case objStr(f, "protocol") != "wireguard" && len(ifs) == 0:
			// a fabric node without interfaces has no neighbours: PVE reports "not ok"
			status = "not ok"
		}
		out = append(out, map[string]any{"id": "network/" + nid + "/fabric/" + fid, "type": "network", "network": fid,
			"network-type": "fabric", "protocol": objStr(f, "protocol"), "node": nid, "status": status})
	}
	return out
}

// ===================== prefix lists =====================

var plEntryOrder = []string{"action", "prefix", "le", "ge", "seq"}

func plEntryString(p map[string]string) string {
	var parts []string
	for _, k := range plEntryOrder {
		if p[k] != "" {
			parts = append(parts, k+"="+p[k])
		}
	}
	return strings.Join(parts, ",")
}

func plEntryObject(s string) map[string]any {
	p := parseProps(s)
	out := map[string]any{"action": p["action"], "prefix": p["prefix"]}
	for _, k := range []string{"seq", "le", "ge"} {
		if p[k] != "" {
			n, _ := strconv.Atoi(p[k])
			out[k] = n
		}
	}
	return out
}

func plView(o sdnObj) map[string]any {
	out := map[string]any{"id": o["id"], "type": "prefix-list"}
	if l, ok := o["entries"].([]string); ok && len(l) > 0 {
		out["entries"] = l
	}
	return out
}

func plNextSeq(l []string, skip int) int {
	max := 0
	for i, s := range l {
		if i == skip {
			continue
		}
		if n, _ := strconv.Atoi(parseProps(s)["seq"]); n > max {
			max = n
		}
	}
	return max + 5
}

// checkPlEntry validates one entry (prefix length bounds) and returns the canonical string.
func checkPlEntry(op string, p map[string]string) (map[string]string, *apiError) {
	if p["action"] == "" {
		return nil, rustErr(op, "error: missing field `action`")
	}
	if p["prefix"] == "" {
		return nil, rustErr(op, "error: missing field `prefix`")
	}
	pre, err := netip.ParsePrefix(p["prefix"])
	if err != nil {
		return nil, rustErr(op, "invalid CIDR '%s'", p["prefix"])
	}
	ge, _ := strconv.Atoi(p["ge"])
	le, _ := strconv.Atoi(p["le"])
	if p["ge"] != "" && ge < pre.Bits() {
		return nil, rustErr(op, "Prefix >= must not be less than %d", pre.Bits())
	}
	if p["ge"] != "" && p["le"] != "" && ge > le {
		return nil, rustErr(op, "Prefix >= (%d) must not be greater than Prefix <= (%d)", ge, le)
	}
	return p, nil
}

func handlePrefixLists(c *ctx) (any, *apiError) {
	verbose, _ := c.boolParam("verbose")
	pending, _ := c.boolParam("pending")
	keep := func(id string, _ sdnObj) bool {
		return c.s.canAny(c.who, "/sdn/prefix-lists/"+id, "SDN.Audit", "SDN.Allocate")
	}
	if !verbose && !pending {
		out := []map[string]any{}
		for _, id := range sortedKeys(c.s.st.sdn.cfg[plistKind]) {
			if keep(id, nil) {
				out = append(out, map[string]any{"id": id})
			}
		}
		return out, nil
	}
	return c.rsList(plistKind, keep, plView, map[string]any{"type": "prefix-list"})
}

func (c *ctx) prefixList(id string) (sdnObj, *apiError) {
	o := c.s.st.sdn.cfg[plistKind][id]
	if o == nil {
		return nil, paramErr1("id", id+" doesn't exist")
	}
	return o, nil
}

func handlePrefixListGet(c *ctx) (any, *apiError) {
	id := c.vars["id"]
	if err := c.require("/sdn/prefix-lists/"+id, "SDN.Audit"); err != nil {
		return nil, err
	}
	o, err := c.prefixList(id)
	if err != nil {
		return nil, err
	}
	return plView(o), nil
}

// plEntries canonicalizes a request's entries and numbers the ones without seq.
func plEntries(op string, items []string, base []string) ([]string, *apiError) {
	out := append([]string{}, base...)
	for _, s := range items {
		p, err := checkPlEntry(op, parseProps(s))
		if err != nil {
			return nil, err
		}
		if p["seq"] == "" {
			p["seq"] = strconv.Itoa(plNextSeq(out, -1))
		} else {
			for _, x := range out {
				if parseProps(x)["seq"] == p["seq"] {
					return nil, rustErr(op, "entry with sequence number %s already exists!", p["seq"])
				}
			}
		}
		out = append(out, plEntryString(p))
	}
	return out, nil
}

func handlePrefixListCreate(c *ctx) (any, *apiError) {
	const op = "creating prefix list"
	id := c.str("id")
	if err := c.require("/sdn/prefix-lists", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if err := c.rsDigestCheck(plistKind, op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg[plistKind][id] != nil {
		return nil, rustErr(op, "prefix list already exists in configuration: %s", id)
	}
	entries, err := plEntries(op, c.list("entries"), nil)
	if err != nil {
		return nil, err
	}
	o := sdnObj{"id": id}
	if len(entries) > 0 {
		o["entries"] = entries
	}
	sd.cfg[plistKind][id] = o
	return nil, nil
}

func handlePrefixListUpdate(c *ctx) (any, *apiError) {
	const op = "updating prefix list"
	id := c.vars["id"]
	if err := c.require("/sdn/prefix-lists/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	o, aerr := c.prefixList(id)
	if aerr != nil {
		return nil, aerr
	}
	if err := c.rsDigestCheck(plistKind, op); err != nil {
		return nil, err
	}
	next := o.clone()
	if slices.Contains(c.list("delete"), "entries") {
		delete(next, "entries")
	}
	if c.has("entries") {
		entries, err := plEntries(op, c.list("entries"), nil)
		if err != nil {
			return nil, err
		}
		next["entries"] = entries
	}
	c.s.st.sdn.cfg[plistKind][id] = next
	return nil, nil
}

func (s *Server) plReferences(id string) string {
	for _, key := range sortedKeys(s.st.sdn.cfg[routeMapKnd]) {
		e := s.st.sdn.cfg[routeMapKnd][key]
		for _, m := range e["match"].([]string) {
			p := parseProps(m)
			if strings.HasSuffix(p["key"], "-prefix-list") && p["value"] == id {
				return fmt.Sprintf("route map entry %s #%s", objStr(e, "route-map-id"), objStr(e, "order"))
			}
		}
	}
	for _, fid := range sortedKeys(s.st.sdn.cfg[fabricKind]) {
		if objStr(s.st.sdn.cfg[fabricKind][fid], "route_filter") == id {
			return "fabric " + fid
		}
	}
	return ""
}

func handlePrefixListDelete(c *ctx) (any, *apiError) {
	const op = "deleting prefix list"
	id := c.vars["id"]
	if err := c.require("/sdn/prefix-lists/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg[plistKind][id] == nil {
		return nil, rustErr(op, "could not find prefix list with id: %s", id)
	}
	if ref := c.s.plReferences(id); ref != "" {
		return nil, rustErr(op, "prefix list %s is still referenced by %s at /usr/share/perl5/PVE/Network/SDN/PrefixLists.pm line 105.", id, ref)
	}
	delete(sd.cfg[plistKind], id)
	return nil, nil
}

func handlePrefixListEntries(c *ctx) (any, *apiError) {
	id := c.vars["id"]
	if err := c.require("/sdn/prefix-lists/"+id, "SDN.Audit"); err != nil {
		return nil, err
	}
	o, err := c.prefixList(id)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	l, _ := o["entries"].([]string)
	for _, s := range l {
		out = append(out, plEntryObject(s))
	}
	return out, nil
}

func plFind(l []string, seq string) int {
	for i, s := range l {
		if parseProps(s)["seq"] == seq {
			return i
		}
	}
	return -1
}

func handlePrefixListEntryGet(c *ctx) (any, *apiError) {
	id, seq := c.vars["id"], c.vars["url_seq"]
	if err := c.require("/sdn/prefix-lists/"+id, "SDN.Audit"); err != nil {
		return nil, err
	}
	o, err := c.prefixList(id)
	if err != nil {
		return nil, err
	}
	l, _ := o["entries"].([]string)
	i := plFind(l, seq)
	if i < 0 {
		return nil, paramErr1("id", fmt.Sprintf("entry %s in prefix list %s doesn't exist", seq, id))
	}
	return plEntryObject(l[i]), nil
}

func handlePrefixListEntryCreate(c *ctx) (any, *apiError) {
	const op = "creating prefix list entry"
	id := c.vars["id"]
	if err := c.require("/sdn/prefix-lists/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	o, aerr := c.prefixList(id)
	if aerr != nil {
		return nil, aerr
	}
	p := map[string]string{}
	for _, k := range plEntryOrder {
		p[k] = c.str(k)
	}
	l, _ := o["entries"].([]string)
	entries, err := plEntries(op, []string{plEntryString(p)}, l)
	if err != nil {
		return nil, err
	}
	next := o.clone()
	next["entries"] = entries
	c.s.st.sdn.cfg[plistKind][id] = next
	return nil, nil
}

func handlePrefixListEntryUpdate(c *ctx) (any, *apiError) {
	const op = "updating prefix list entry"
	id, seq := c.vars["id"], c.vars["url_seq"]
	if err := c.require("/sdn/prefix-lists/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	o, aerr := c.prefixList(id)
	if aerr != nil {
		return nil, aerr
	}
	if err := c.rsDigestCheck(plistKind, op); err != nil {
		return nil, err
	}
	l0, _ := o["entries"].([]string)
	l := append([]string{}, l0...)
	i := plFind(l, seq)
	if i < 0 {
		return nil, rustErr(op, "could not find prefix list entry with seq %s", seq)
	}
	p := parseProps(l[i])
	for _, k := range c.list("delete") {
		delete(p, k)
	}
	for _, k := range plEntryOrder {
		if c.has(k) {
			p[k] = c.str(k)
		}
	}
	if _, err := checkPlEntry(op, p); err != nil {
		return nil, err
	}
	if p["seq"] == "" {
		p["seq"] = strconv.Itoa(plNextSeq(l, i))
		l = append(append(l[:i:i], l[i+1:]...), plEntryString(p))
	} else {
		for j, x := range l {
			if j != i && parseProps(x)["seq"] == p["seq"] {
				return nil, rustErr(op, "entry with sequence number %s already exists!", p["seq"])
			}
		}
		l[i] = plEntryString(p)
	}
	next := o.clone()
	next["entries"] = l
	c.s.st.sdn.cfg[plistKind][id] = next
	return nil, nil
}

func handlePrefixListEntryDelete(c *ctx) (any, *apiError) {
	const op = "deleting prefix list entry"
	id, seq := c.vars["id"], c.vars["url_seq"]
	if err := c.require("/sdn/prefix-lists/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	o, aerr := c.prefixList(id)
	if aerr != nil {
		return nil, aerr
	}
	l, _ := o["entries"].([]string)
	i := plFind(l, seq)
	if i < 0 {
		return nil, rustErr(op, "could not find prefix list entry with seq %s", seq)
	}
	next := o.clone()
	rest := append(append([]string{}, l[:i]...), l[i+1:]...)
	if len(rest) == 0 {
		delete(next, "entries")
	} else {
		next["entries"] = rest
	}
	c.s.st.sdn.cfg[plistKind][id] = next
	return nil, nil
}

// ===================== route maps =====================

var rmMatchKeys = []string{"route-type", "vni", "ip-address-prefix-list", "ip6-address-prefix-list", "ip-next-hop-prefix-list",
	"ip6-next-hop-prefix-list", "ip-next-hop-address", "ip6-next-hop-address", "metric", "local-preference", "peer", "tag"}
var rmSetKeys = []string{"ip-next-hop-peer-address", "ip-next-hop", "ip-next-hop-unchanged", "ip6-next-hop-peer-address",
	"ip6-next-hop-prefer-global", "ip6-next-hop", "local-preference", "tag", "weight", "metric", "src"}
var rmUnitSet = map[string]string{"ip-next-hop-peer-address": "IpNextHopPeerAddress", "ip-next-hop-unchanged": "IpNextHopUnchanged",
	"ip6-next-hop-peer-address": "Ip6NextHopPeerAddress", "ip6-next-hop-prefer-global": "Ip6NextHopPreferGlobal"}
var rmRouteTypes = []string{"ead", "macip", "multicast", "es", "prefix"}

func (s *Server) routeMapExists(id string) bool {
	for _, key := range sortedKeys(s.st.sdn.cfg[routeMapKnd]) {
		if objStr(s.st.sdn.cfg[routeMapKnd][key], "route-map-id") == id {
			return true
		}
	}
	return false
}

func rmView(o sdnObj) map[string]any { return objView(o) }

func (c *ctx) checkRmClauses(op string, o sdnObj) *apiError {
	sd := c.s.st.sdn
	for i, m := range o["match"].([]string) {
		p := parseProps(m)
		k, v := p["key"], p["value"]
		if !slices.Contains(rmMatchKeys, k) {
			return paramErr1(fmt.Sprintf("match[%d]", i), "invalid format - format error")
		}
		if v == "" {
			return rustErr(op, "error: missing field `value`")
		}
		switch k {
		case "route-type":
			if !slices.Contains(rmRouteTypes, v) {
				return rustErr(op, "unknown variant `%s`, expected one of `ead`, `macip`, `multicast`, `es`, `prefix`", v)
			}
		case "vni", "metric", "local-preference", "tag":
			if _, err := strconv.ParseUint(v, 10, 32); err != nil {
				return rustErr(op, "invalid value: string \"%s\", expected a u32-ish...", v)
			}
		case "ip-next-hop-address":
			if a, err := netip.ParseAddr(v); err != nil || !a.Is4() {
				return rustErr(op, "invalid IPv4 address syntax")
			}
		case "ip6-next-hop-address":
			if a, err := netip.ParseAddr(v); err != nil || !a.Is6() {
				return rustErr(op, "invalid IPv6 address syntax")
			}
		case "ip-address-prefix-list", "ip6-address-prefix-list", "ip-next-hop-prefix-list", "ip6-next-hop-prefix-list":
			if sd.cfg[plistKind][v] == nil {
				return sdnVerify(op, map[string]string{"match": "could not find prefix list " + v})
			}
		}
	}
	for i, m := range o["set"].([]string) {
		p := parseProps(m)
		k, v := p["key"], p["value"]
		if !slices.Contains(rmSetKeys, k) {
			return paramErr1(fmt.Sprintf("set[%d]", i), "invalid format - format error")
		}
		if unit, ok := rmUnitSet[k]; ok {
			if v != "" {
				return rustErr(op, "error: invalid type: string \"%s\", expected unit variant SetAction::%s", v, unit)
			}
			continue
		}
		if v == "" {
			return rustErr(op, "error: missing field `value`")
		}
	}
	if ea := objStr(o, "exit-action"); ea != "" {
		p := parseProps(ea)
		switch p["key"] {
		case "on-match-next":
			if p["value"] != "" {
				return rustErr(op, "error: invalid type: string \"%s\", expected unit variant ExitAction::OnMatchNext", p["value"])
			}
		case "on-match-goto", "continue":
			if p["value"] == "" {
				return rustErr(op, "error: missing field `value`")
			}
		}
	}
	return nil
}

func (c *ctx) setRmParams(o sdnObj) {
	for _, k := range []string{"match", "set"} {
		if c.has(k) {
			o[k] = append([]string{}, c.list(k)...)
		}
	}
	for _, k := range []string{"action", "call", "exit-action"} {
		if c.has(k) {
			o[k] = c.str(k)
		}
	}
}

func handleRouteMaps(c *ctx) (any, *apiError) {
	running, _ := c.boolParam("running")
	src := c.s.st.sdn.cfg[routeMapKnd]
	if running {
		src = c.s.st.sdn.run[routeMapKnd]
	}
	seen := map[string]bool{}
	out := []map[string]any{}
	for _, key := range sortedKeys(src) {
		id := objStr(src[key], "route-map-id")
		if !seen[id] && c.s.canAny(c.who, "/sdn/route-maps/"+id, "SDN.Audit", "SDN.Allocate") {
			seen[id] = true
			out = append(out, map[string]any{"id": id})
		}
	}
	// PVE answers in no fixed order
	if k := len(out); k > 1 {
		r := int(c.s.clock.Now().Unix()) % k
		out = append(out[r:], out[:r]...)
	}
	return out, nil
}

func rmKey(id string, order int) string { return fmt.Sprintf("%s_%d", id, order) }

func (c *ctx) rmEntries(filter string) (any, *apiError) {
	out, err := c.rsList(routeMapKnd, func(_ string, o sdnObj) bool {
		id := objStr(o, "route-map-id")
		return (filter == "" || id == filter) && c.s.canAny(c.who, "/sdn/route-maps/"+id, "SDN.Audit", "SDN.Allocate")
	}, rmView, nil)
	if err != nil {
		return nil, err
	}
	// sorted by map and order
	slices.SortStableFunc(out, func(a, b map[string]any) int {
		ka, kb := rmSortKey(a), rmSortKey(b)
		if ka.id != kb.id {
			return strings.Compare(ka.id, kb.id)
		}
		return ka.order - kb.order
	})
	return out, nil
}

type rmSort struct {
	id    string
	order int
}

func rmSortKey(m map[string]any) rmSort {
	src := m
	if p, ok := m["pending"].(map[string]any); ok {
		src = p
	}
	n, _ := strconv.Atoi(fmt.Sprint(src["order"]))
	return rmSort{fmt.Sprint(src["route-map-id"]), n}
}

func handleRouteMapEntries(c *ctx) (any, *apiError) { return c.rmEntries("") }

func handleRouteMapEntriesOf(c *ctx) (any, *apiError) {
	id := c.vars["route-map-id"]
	if err := c.requireAny("/sdn/route-maps/"+id, "SDN.Audit", "SDN.Allocate"); err != nil {
		return nil, err
	}
	return c.rmEntries(id)
}

func (c *ctx) rmOrder(name string) (int, *apiError) {
	v := c.str(name)
	if v == "" {
		v = c.vars[name]
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 {
		return 0, paramErr1(name, "value must have a maximum value of 65535")
	}
	return n, nil
}

func handleRouteMapEntryGet(c *ctx) (any, *apiError) {
	id := c.vars["route-map-id"]
	if err := c.requireAny("/sdn/route-maps/"+id, "SDN.Audit", "SDN.Allocate"); err != nil {
		return nil, err
	}
	order, err := c.rmOrder("order")
	if err != nil {
		return nil, err
	}
	o := c.s.st.sdn.cfg[routeMapKnd][rmKey(id, order)]
	if o == nil {
		return nil, paramErr1("route-map-id", rmKey(id, order)+" doesn't exist")
	}
	return rmView(o), nil
}

func handleRouteMapEntryCreate(c *ctx) (any, *apiError) {
	const op = "creating route map entry"
	if err := c.require("/sdn/route-maps", "SDN.Allocate"); err != nil {
		return nil, err
	}
	id := c.str("route-map-id")
	order, err := c.rmOrder("order")
	if err != nil {
		return nil, err
	}
	if !c.has("action") {
		return nil, paramErr1("action", "property is missing and it is not optional")
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if err := c.rsDigestCheck(routeMapKnd, op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	o := sdnObj{"route-map-id": id, "order": int64(order), "match": []string{}, "set": []string{}}
	c.setRmParams(o)
	if err := c.checkRmClauses(op, o); err != nil {
		return nil, err
	}
	if sd.cfg[routeMapKnd][rmKey(id, order)] != nil {
		return nil, rustErr(op, "route map entry already exists in configuration: %s", rmKey(id, order))
	}
	sd.cfg[routeMapKnd][rmKey(id, order)] = o
	return nil, nil
}

func handleRouteMapEntryUpdate(c *ctx) (any, *apiError) {
	const op = "updating route map entry"
	id := c.vars["route-map-id"]
	if err := c.require("/sdn/route-maps/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	order, err := c.rmOrder("order")
	if err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if err := c.rsDigestCheck(routeMapKnd, op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	o := sd.cfg[routeMapKnd][rmKey(id, order)]
	if o == nil {
		return nil, rustErr(op, "Could not find route map with id: %s", rmKey(id, order))
	}
	next := o.clone()
	for _, k := range c.list("delete") {
		if k == "match" || k == "set" {
			next[k] = []string{}
		} else {
			delete(next, k)
		}
	}
	c.setRmParams(next)
	if err := c.checkRmClauses(op, next); err != nil {
		return nil, err
	}
	sd.cfg[routeMapKnd][rmKey(id, order)] = next
	return nil, nil
}

func (s *Server) routeMapUser(id string) string {
	for _, cid := range sortedKeys(s.st.sdn.cfg["controllers"]) {
		o := s.st.sdn.cfg["controllers"][cid]
		if objStr(o, "route-map-in") == id || objStr(o, "route-map-out") == id {
			return "controller " + cid
		}
	}
	for _, fid := range sortedKeys(s.st.sdn.cfg[fabricKind]) {
		l, _ := s.st.sdn.cfg[fabricKind][fid]["redistribute"].([]string)
		for _, r := range l {
			if parseProps(r)["route-map"] == id {
				return "fabric " + fid
			}
		}
	}
	return ""
}

func handleRouteMapEntryDelete(c *ctx) (any, *apiError) {
	const op = "deleting route map entry"
	id := c.vars["route-map-id"]
	if err := c.require("/sdn/route-maps/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	order, err := c.rmOrder("order")
	if err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	key := rmKey(id, order)
	if sd.cfg[routeMapKnd][key] == nil {
		return nil, rustErr(op, "could not find route map entry with id: %s", key)
	}
	last := true
	for _, k := range sortedKeys(sd.cfg[routeMapKnd]) {
		if k != key && objStr(sd.cfg[routeMapKnd][k], "route-map-id") == id {
			last = false
		}
	}
	if user := c.s.routeMapUser(id); last && user != "" {
		return nil, rustErr(op, "route map %s still referenced by %s at /usr/share/perl5/PVE/Network/SDN/RouteMaps.pm line 129.", id, user)
	}
	delete(sd.cfg[routeMapKnd], key)
	return nil, nil
}

func (s *Server) sdnFabricRoutes(r *router) {
	add := func(m, p string, h handlerFunc) { r.add(m, p, h).minVer = 9 }
	add("GET", "/cluster/sdn/fabrics", handleFabricIndex)
	add("GET", "/cluster/sdn/fabrics/all", handleFabricAll)
	add("GET", "/cluster/sdn/fabrics/fabric", handleFabricList)
	add("POST", "/cluster/sdn/fabrics/fabric", handleFabricCreate)
	add("GET", "/cluster/sdn/fabrics/fabric/{id}", handleFabricGet)
	add("PUT", "/cluster/sdn/fabrics/fabric/{id}", handleFabricUpdate)
	add("DELETE", "/cluster/sdn/fabrics/fabric/{id}", handleFabricDelete)
	add("GET", "/cluster/sdn/fabrics/node", handleFabricNodeList)
	add("GET", "/cluster/sdn/fabrics/node/{fabric_id}", handleFabricNodeList)
	add("POST", "/cluster/sdn/fabrics/node/{fabric_id}", handleFabricNodeCreate)
	add("GET", "/cluster/sdn/fabrics/node/{fabric_id}/{node_id}", handleFabricNodeGet)
	add("PUT", "/cluster/sdn/fabrics/node/{fabric_id}/{node_id}", handleFabricNodeUpdate)
	add("DELETE", "/cluster/sdn/fabrics/node/{fabric_id}/{node_id}", handleFabricNodeDelete)
	add("GET", "/nodes/{node}/sdn/fabrics/{fabric}", handleNodeFabricIndex)
	add("GET", "/nodes/{node}/sdn/fabrics/{fabric}/interfaces", handleNodeFabricInterfaces)
	add("GET", "/nodes/{node}/sdn/fabrics/{fabric}/neighbors", handleNodeFabricNeighbors)
	add("GET", "/nodes/{node}/sdn/fabrics/{fabric}/routes", handleNodeFabricRoutes)
	add("GET", "/cluster/sdn/prefix-lists", handlePrefixLists)
	add("POST", "/cluster/sdn/prefix-lists", handlePrefixListCreate)
	add("GET", "/cluster/sdn/prefix-lists/{id}", handlePrefixListGet)
	add("PUT", "/cluster/sdn/prefix-lists/{id}", handlePrefixListUpdate)
	add("DELETE", "/cluster/sdn/prefix-lists/{id}", handlePrefixListDelete)
	add("GET", "/cluster/sdn/prefix-lists/{id}/entries", handlePrefixListEntries)
	add("POST", "/cluster/sdn/prefix-lists/{id}/entries", handlePrefixListEntryCreate)
	add("GET", "/cluster/sdn/prefix-lists/{id}/entries/{url_seq}", handlePrefixListEntryGet)
	add("PUT", "/cluster/sdn/prefix-lists/{id}/entries/{url_seq}", handlePrefixListEntryUpdate)
	add("DELETE", "/cluster/sdn/prefix-lists/{id}/entries/{url_seq}", handlePrefixListEntryDelete)
	add("GET", "/cluster/sdn/route-maps", handleRouteMaps)
	add("GET", "/cluster/sdn/route-maps/entries", handleRouteMapEntries)
	add("POST", "/cluster/sdn/route-maps/entries", handleRouteMapEntryCreate)
	add("GET", "/cluster/sdn/route-maps/entries/{route-map-id}", handleRouteMapEntriesOf)
	add("GET", "/cluster/sdn/route-maps/entries/{route-map-id}/entry/{order}", handleRouteMapEntryGet)
	add("PUT", "/cluster/sdn/route-maps/entries/{route-map-id}/entry/{order}", handleRouteMapEntryUpdate)
	add("DELETE", "/cluster/sdn/route-maps/entries/{route-map-id}/entry/{order}", handleRouteMapEntryDelete)
}

// seedFabrics: an applied OpenFabric fabric on pve1 and pve2, a prefix list and a route map.
func (b *builder) seedFabrics() {
	sd := b.st.sdn
	sd.seed(fabricKind, "core", sdnObj{"id": "core", "protocol": "openfabric", "ip_prefix": "10.250.0.0/24", "hello_interval": float64(3)})
	sd.seed(fnodeKind, "core_pve1", sdnObj{"fabric_id": "core", "node_id": "pve1", "protocol": "openfabric", "ip": "10.250.0.1",
		"interfaces": []string{"name=enp65s0f0"}})
	sd.seed(fnodeKind, "core_pve2", sdnObj{"fabric_id": "core", "node_id": "pve2", "protocol": "openfabric", "ip": "10.250.0.2",
		"interfaces": []string{"name=enp65s0f0,hello_multiplier=5"}})
	sd.seed(plistKind, "lan", sdnObj{"id": "lan", "entries": []string{"action=permit,prefix=10.0.0.0/8,le=24,seq=5",
		"action=deny,prefix=0.0.0.0/0,le=32,seq=10"}})
	sd.seed(routeMapKnd, "import_10", sdnObj{"route-map-id": "import", "order": int64(10), "action": "permit",
		"match": []string{"key=ip-address-prefix-list,value=lan"}, "set": []string{"key=local-preference,value=200"}})
}
