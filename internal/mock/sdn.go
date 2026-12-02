package mock

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SDN as PVE 9.3.1 behaves (probed on the demo cluster):
//
//   - zones, vnets, subnets and controllers live in config files that edits change at once (the
//     "pending" configuration); `PUT /cluster/sdn` (apply) copies them to the running
//     configuration and reloads the network on every node. `POST /cluster/sdn/rollback` copies the
//     running configuration back.
//   - Lists: by default the current (pending) values with the file's digest; `running=1` the
//     applied values (digest null); `pending=1` the running values plus `state` (new, changed,
//     deleted) and `pending` with the keys that differ ("deleted" for a removed key).
//   - IPAM and DNS plugins are written directly (no pending state). The built-in `pve` IPAM is
//     always listed, even after a DELETE.
//   - A global lock (`POST /cluster/sdn/lock`) makes every write need its `lock-token`.

type sdnObj map[string]any

var sdnKinds = []string{"zones", "vnets", "subnets", "controllers", "fabrics", "fabric-nodes", "prefix-lists", "route-maps"}

type sdnIP struct {
	Zone, Vnet, CIDR, IP string
	MAC                  string
	VMID                 int
	Hostname             string
}

type sdnState struct {
	cfg   map[string]map[string]sdnObj // kind → id → object (the files)
	run   map[string]map[string]sdnObj // applied snapshot
	ipams map[string]sdnObj
	dns   map[string]sdnObj
	lock  string
	ips   []*sdnIP
}

func newSDN() *sdnState {
	s := &sdnState{cfg: map[string]map[string]sdnObj{}, run: map[string]map[string]sdnObj{},
		ipams: map[string]sdnObj{}, dns: map[string]sdnObj{}}
	for _, k := range sdnKinds {
		s.cfg[k] = map[string]sdnObj{}
		s.run[k] = map[string]sdnObj{}
	}
	return s
}

func (o sdnObj) clone() sdnObj {
	c := sdnObj{}
	for k, v := range o {
		if l, ok := v.([]string); ok {
			v = append([]string{}, l...)
		}
		c[k] = v
	}
	return c
}

func cloneSection(m map[string]sdnObj) map[string]sdnObj {
	c := map[string]sdnObj{}
	for id, o := range m {
		c[id] = o.clone()
	}
	return c
}

// apply makes the current configuration the running one.
func (s *sdnState) apply() {
	for _, k := range sdnKinds {
		s.run[k] = cloneSection(s.cfg[k])
	}
}

func (s *sdnState) rollback() {
	for _, k := range sdnKinds {
		s.cfg[k] = cloneSection(s.run[k])
	}
}

func (s *sdnState) pending() bool {
	for _, k := range sdnKinds {
		if sdnFile(s.cfg[k]) != sdnFile(s.run[k]) {
			return true
		}
	}
	return false
}

// seed adds an object to both the files and the running configuration.
func (s *sdnState) seed(kind, id string, o sdnObj) {
	s.cfg[kind][id] = o
	s.run[kind][id] = o.clone()
}

// --- typing of values ---

var sdnIntKeys = map[string]bool{"mtu": true, "tag": true, "vrf-vxlan": true, "vxlan-port": true, "ct-zone": true,
	"dp-id": true, "asn": true, "ebgp-multihop": true, "section": true, "ttl": true, "reversemaskv6": true,
	"reversev6mask": true}
var sdnBoolKeys = map[string]bool{"advertise-subnets": true, "bridge-disable-mac-learning": true, "dedicated-vrf": true,
	"disable-arp-nd-suppression": true, "exitnodes-local-routing": true, "isolate-ports": true, "vlanaware": true,
	"snat": true, "ebgp": true, "bgp-multipath-as-path-relax": true}
var sdnListKeys = map[string]bool{"route": true, "secondary-controllers": true, "dhcp-range": true}

// sdnControl are parameters that are not stored.
var sdnControl = map[string]bool{"digest": true, "delete": true, "lock-token": true, "_dc": true}

// sdnKeys are the options a kind knows (the PUT parameters), for `delete` checks.
var sdnKeys = map[string][]string{
	"zones": {"advertise-subnets", "bridge", "bridge-disable-mac-learning", "controller", "dedicated-vrf", "dhcp",
		"disable-arp-nd-suppression", "dns", "dnszone", "dp-id", "exitnodes", "exitnodes-local-routing",
		"exitnodes-primary", "fabric", "ipam", "mac", "mtu", "nodes", "peers", "reversedns", "route", "rt-import",
		"secondary-controllers", "tag", "vlan-protocol", "vrf-vxlan", "vxlan-port"},
	"vnets":   {"alias", "isolate-ports", "tag", "vlanaware", "zone"},
	"subnets": {"dhcp-dns-server", "dhcp-range", "dnszoneprefix", "gateway", "snat"},
	"controllers": {"asn", "bgp-mode", "bgp-multipath-as-path-relax", "ebgp", "ebgp-multihop", "fabric",
		"isis-domain", "isis-ifaces", "isis-net", "loopback", "node", "nodes", "peer-group-name", "peers",
		"route-map-in", "route-map-out"},
}

var sdnIDKey = map[string]string{"zones": "zone", "vnets": "vnet", "subnets": "subnet", "controllers": "controller"}
var sdnNoun = map[string]string{"zones": "zone", "vnets": "vnet", "subnets": "subnet", "controllers": "controller"}

// setParams stores the request's options in o (typed like PVE returns them).
func (c *ctx) sdnSetParams(o sdnObj, skip ...string) {
	sk := map[string]bool{}
	for _, k := range skip {
		sk[k] = true
	}
	for k, v := range c.params {
		if sdnControl[k] || sk[k] {
			continue
		}
		switch {
		case sdnListKeys[k]:
			o[k] = append([]string(nil), c.list(k)...)
		case sdnBoolKeys[k]:
			if b, _ := c.boolParam(k); b {
				o[k] = 1
			} else {
				o[k] = 0
			}
		case sdnIntKeys[k]:
			n, _ := strconv.ParseInt(v, 10, 64)
			o[k] = n
		default:
			o[k] = v
		}
	}
}

// sdnFile serializes one section like the config file (sorted), for digests and pending checks.
func sdnFile(m map[string]sdnObj) string {
	var b strings.Builder
	for _, id := range sortedKeys(m) {
		o := m[id]
		fmt.Fprintf(&b, "%v: %s\n", o["type"], id)
		for _, k := range sortedKeys(o) {
			if k == "type" {
				continue
			}
			if l, ok := o[k].([]string); ok {
				for _, x := range l {
					fmt.Fprintf(&b, "\t%s %s\n", k, x)
				}
				continue
			}
			fmt.Fprintf(&b, "\t%s %v\n", k, o[k])
		}
		b.WriteString("\n")
	}
	return b.String()
}

func sdnDigest(m map[string]sdnObj) string {
	sum := sha1.Sum([]byte(sdnFile(m)))
	return hex.EncodeToString(sum[:])
}

func sameValue(a, b any) bool { return fmt.Sprint(a) == fmt.Sprint(b) }

// --- errors ---

func sdnFailed(op string, format string, args ...any) *apiError {
	return internalErr("%s failed: %s", op, fmt.Sprintf(format, args...))
}

// sdnVerify is a parameter error raised inside the plugin: HTTP 500 with the verification text.
func sdnVerify(op string, errs map[string]string) *apiError {
	var b strings.Builder
	b.WriteString("400 Parameter verification failed.")
	for _, k := range sortedKeys(errs) {
		fmt.Fprintf(&b, "\n%s: %s", k, errs[k])
	}
	return sdnFailed(op, "%s", b.String())
}

func missingOpt(name string) *apiError {
	return internalErr("missing value for required option '%s'", name)
}

func (c *ctx) sdnLocked(op string) *apiError {
	if l := c.s.st.sdn.lock; l != "" && c.str("lock-token") != l {
		return sdnFailed(op, "invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 438.")
	}
	return nil
}

// --- output ---

// subnetView adds the derived keys PVE returns with every subnet.
func subnetView(id string, o sdnObj, cfg map[string]map[string]sdnObj, objects bool) map[string]any {
	out := map[string]any{"id": id, "subnet": id}
	zone, rest, _ := strings.Cut(id, "-")
	network, mask, _ := cutLast(rest, "-")
	out["zone"] = zone
	out["network"] = network
	out["mask"] = mask
	out["cidr"] = network + "/" + mask
	for k, v := range o {
		out[k] = v
	}
	ranges := []any{}
	if l, ok := o["dhcp-range"].([]string); ok && objects {
		for _, r := range l {
			p := parseProps(r)
			ranges = append(ranges, map[string]any{"start-address": p["start-address"], "end-address": p["end-address"]})
		}
	}
	out["dhcp-range"] = ranges
	_ = cfg
	return out
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func (c *ctx) sdnView(kind, id string, o sdnObj, objects bool) map[string]any {
	if kind == "subnets" {
		return subnetView(id, o, nil, objects)
	}
	out := map[string]any{sdnIDKey[kind]: id}
	for k, v := range o {
		out[k] = v
	}
	return out
}

// sdnPendingView merges the running and the current object the way `pending=1` shows them.
func (c *ctx) sdnPendingView(kind, id string) map[string]any {
	sd := c.s.st.sdn
	run, inRun := sd.run[kind][id]
	cur, inCur := sd.cfg[kind][id]
	var out map[string]any
	if inRun {
		out = c.sdnView(kind, id, run, true)
	} else {
		base := sdnObj{"type": cur["type"]}
		if kind == "vnets" {
			base["type"] = "vnet"
		}
		if kind == "subnets" {
			base["vnet"] = cur["vnet"]
			base["type"] = "subnet"
		}
		out = c.sdnView(kind, id, base, true)
	}
	out["digest"] = nil
	switch {
	case !inCur:
		out["state"] = "deleted"
		out["pending"] = map[string]any{}
	case !inRun:
		out["state"] = "new"
		p := map[string]any{}
		for k, v := range cur {
			if k != "type" && !(kind == "subnets" && k == "vnet") {
				p[k] = v
			}
		}
		out["pending"] = p
	default:
		p := map[string]any{}
		for k, v := range cur {
			if rv, ok := run[k]; !ok || !sameValue(rv, v) {
				p[k] = v
			}
		}
		for k := range run {
			if _, ok := cur[k]; !ok {
				p[k] = "deleted"
			}
		}
		if len(p) > 0 {
			out["state"] = "changed"
			out["pending"] = p
		}
	}
	return out
}

func (c *ctx) sdnList(kind string, keep func(id string, o sdnObj) bool) ([]map[string]any, *apiError) {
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
				out = append(out, c.sdnPendingView(kind, id))
			}
		}
	case running:
		for _, id := range sortedKeys(sd.run[kind]) {
			if o := sd.run[kind][id]; keep(id, o) {
				v := c.sdnView(kind, id, o, true)
				v["digest"] = nil
				out = append(out, v)
			}
		}
	default:
		d := sdnDigest(sd.cfg[kind])
		for _, id := range sortedKeys(sd.cfg[kind]) {
			if o := sd.cfg[kind][id]; keep(id, o) {
				v := c.sdnView(kind, id, o, true)
				v["digest"] = d
				out = append(out, v)
			}
		}
	}
	// PVE answers in no fixed order
	if k := len(out); k > 1 {
		r := int(c.s.clock.Now().Unix()) % k
		out = append(out[r:], out[:r]...)
	}
	return out, nil
}

func (c *ctx) sdnGet(kind, id, notFound string) (any, *apiError) {
	sd := c.s.st.sdn
	pending, _ := c.boolParam("pending")
	running, _ := c.boolParam("running")
	switch {
	case pending:
		if sd.cfg[kind][id] == nil && sd.run[kind][id] == nil {
			return nil, internalErr("%s", notFound)
		}
		return c.sdnPendingView(kind, id), nil
	case running:
		o := sd.run[kind][id]
		if o == nil {
			return nil, internalErr("%s", notFound)
		}
		v := c.sdnView(kind, id, o, true)
		v["digest"] = nil
		return v, nil
	}
	o := sd.cfg[kind][id]
	if o == nil {
		return nil, internalErr("%s", notFound)
	}
	v := c.sdnView(kind, id, o, true)
	v["digest"] = sdnDigest(sd.cfg[kind])
	return v, nil
}

// --- shared write steps ---

// sdnUpdate applies digest, delete and the new options to a copy of o.
func (c *ctx) sdnUpdate(kind, op string, o sdnObj, skip ...string) (sdnObj, *apiError) {
	sd := c.s.st.sdn
	if c.has("type") {
		return nil, paramErr1("type", "property is not defined in schema and the schema does not allow additional properties")
	}
	if d := c.str("digest"); d != "" && d != sdnDigest(sd.cfg[kind]) {
		return nil, sdnFailed(op, "detected modified configuration - file changed by other user? Try again.")
	}
	next := o.clone()
	known := map[string]bool{}
	for _, k := range sdnKeys[kind] {
		known[k] = true
	}
	for _, k := range splitList(c.str("delete")) {
		if !known[k] {
			return nil, sdnFailed(op, "no such option '%s'", k)
		}
		delete(next, k)
	}
	c.sdnSetParams(next, skip...)
	return next, nil
}

func objStr(o sdnObj, k string) string {
	if o == nil || o[k] == nil {
		return ""
	}
	return fmt.Sprint(o[k])
}

func objOn(o sdnObj, k string) bool { return objStr(o, k) == "1" }

// --- index ---

func handleSDNIndex(c *ctx) (any, *apiError) {
	if err := c.require("/sdn", "SDN.Audit"); err != nil {
		return nil, err
	}
	ids := []string{"vnets", "zones", "controllers", "ipams", "dns"}
	if c.s.major >= 9 {
		ids = append(ids, "fabrics", "prefix-lists", "route-maps")
	}
	return index("id", ids...), nil
}

// --- zones ---

var zoneTypes = []string{"evpn", "faucet", "qinq", "simple", "vlan", "vxlan"}

func handleSDNZones(c *ctx) (any, *apiError) {
	typ := c.str("type")
	return c.sdnList("zones", func(id string, o sdnObj) bool {
		if typ != "" && objStr(o, "type") != typ {
			return false
		}
		return c.s.canAny(c.who, "/sdn/zones/"+id, "SDN.Audit", "SDN.Allocate")
	})
}

func handleSDNZoneGet(c *ctx) (any, *apiError) {
	id := c.vars["zone"]
	if err := c.require("/sdn/zones/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	return c.sdnGet("zones", id, fmt.Sprintf("sdn '%s' does not exist", id))
}

// checkZone validates a zone object as PVE does on create and update.
func (c *ctx) checkZone(op, id string, o sdnObj, prev sdnObj) *apiError {
	sd := c.s.st.sdn
	typ := objStr(o, "type")
	switch typ {
	case "vlan":
		if objStr(o, "bridge") == "" {
			return missingOpt("bridge")
		}
	case "qinq":
		if objStr(o, "bridge") == "" {
			return missingOpt("bridge")
		}
		if objStr(o, "tag") == "" {
			return missingOpt("tag")
		}
	case "vxlan":
		hasPeers, hasFabric := objStr(o, "peers") != "", objStr(o, "fabric") != ""
		if hasPeers == hasFabric {
			msg := "must have exactly one of peers / fabric defined"
			return sdnVerify(op, map[string]string{"peers": msg, "fabric": msg})
		}
	case "evpn":
		if objStr(o, "vrf-vxlan") == "" {
			return missingOpt("vrf-vxlan")
		}
		if objStr(o, "controller") == "" {
			return missingOpt("controller")
		}
	}
	if f := objStr(o, "fabric"); f != "" {
		if _, ok := sd.cfg["fabrics"][f]; !ok {
			return sdnFailed(op, "fabric '%s' does not exist in configuration", f)
		}
	}
	if fid := c.s.vrfFabric(id); fid != "" && prev != nil && objOn(prev, "dedicated-vrf") && !objOn(o, "dedicated-vrf") {
		return sdnVerify(op, map[string]string{"dedicated-vrf": "zone is still used as VRF by fabric '" + fid + "'"})
	}
	if ctl := objStr(o, "controller"); ctl != "" {
		x := sd.cfg["controllers"][ctl]
		if x == nil {
			return sdnVerify(op, map[string]string{"controller": "could not find controller " + ctl})
		}
		if typ == "evpn" && objStr(x, "type") != "evpn" {
			return sdnFailed(op, "%s is not a evpn controller type at /usr/share/perl5/PVE/Network/SDN/Zones/EvpnPlugin.pm line 401.", ctl)
		}
	}
	for _, k := range []string{"dns", "reversedns"} {
		if d := objStr(o, k); d != "" && sd.dns[d] == nil {
			return sdnVerify(op, map[string]string{k: "could not find dns plugin " + d})
		}
	}
	if ip := objStr(o, "ipam"); ip != "" && c.s.sdnIpam(ip) == nil {
		return sdnVerify(op, map[string]string{"ipam": "could not find ipam plugin " + ip})
	}
	routes, _ := o["route"].([]string)
	if len(routes) > 0 && !objOn(o, "dedicated-vrf") {
		if prev != nil && objOn(prev, "dedicated-vrf") {
			return sdnVerify(op, map[string]string{"dedicated-vrf": "zone still has static routes"})
		}
		return sdnVerify(op, map[string]string{"route": "static routes require a dedicated VRF"})
	}
	return nil
}

// checkRoutes checks the static route property strings (400 before the handler runs on PVE).
func (c *ctx) checkRoutes() *apiError {
	for i, r := range c.list("route") {
		p := parseProps(r)
		key := fmt.Sprintf("route[%d]", i)
		for k := range p {
			if k != "prefix" && k != "via" && k != "iface" {
				return paramErr1(key, fmt.Sprintf("invalid format - format error\n%s.%s: property is not defined in schema and the schema does not allow additional properties", key, k))
			}
		}
		if p["prefix"] == "" {
			return paramErr1(key, "invalid format - format error\n"+key+".prefix: property is missing and it is not optional")
		}
		if p["via"] == "" && p["iface"] == "" {
			return paramErr1(key, "invalid format - a static route requires a gateway (via) or an outgoing interface (iface)")
		}
	}
	return nil
}

func (s *Server) nextCtZone() int64 {
	used := map[int64]bool{}
	for _, m := range []map[string]sdnObj{s.st.sdn.cfg["zones"], s.st.sdn.run["zones"]} {
		for _, o := range m {
			if n, ok := o["ct-zone"].(int64); ok {
				used[n] = true
			}
		}
	}
	n := int64(16384)
	for used[n] {
		n++
	}
	return n
}

func handleSDNZoneCreate(c *ctx) (any, *apiError) {
	const op = "create sdn zone object"
	id := c.str("zone")
	if err := c.require("/sdn/zones", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if c.has("ct-zone") {
		return nil, paramErr1("ct-zone", "is assigned automatically")
	}
	if err := c.checkRoutes(); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg["zones"][id] != nil {
		return nil, sdnFailed(op, "sdn zone object ID '%s' already defined", id)
	}
	o := sdnObj{}
	c.sdnSetParams(o, "zone")
	if err := c.checkZone(op, id, o, nil); err != nil {
		return nil, err
	}
	if objOn(o, "dedicated-vrf") {
		o["ct-zone"] = c.s.nextCtZone()
	}
	sd.cfg["zones"][id] = o
	return nil, nil
}

func handleSDNZoneUpdate(c *ctx) (any, *apiError) {
	const op = "update sdn zone object"
	id := c.vars["zone"]
	if err := c.require("/sdn/zones/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	if c.has("ct-zone") {
		return nil, paramErr1("ct-zone", "is assigned automatically")
	}
	if err := c.checkRoutes(); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	o := sd.cfg["zones"][id]
	if o == nil {
		return nil, sdnFailed(op, "sdn zone '%s' does not exist", id)
	}
	next, err := c.sdnUpdate("zones", op, o, "zone")
	if err != nil {
		return nil, err
	}
	if err := c.checkZone(op, id, next, o); err != nil {
		return nil, err
	}
	switch {
	case objOn(next, "dedicated-vrf") && next["ct-zone"] == nil:
		next["ct-zone"] = c.s.nextCtZone()
	case !objOn(next, "dedicated-vrf"):
		delete(next, "ct-zone")
	}
	sd.cfg["zones"][id] = next
	return nil, nil
}

func handleSDNZoneDelete(c *ctx) (any, *apiError) {
	const op = "delete sdn zone object"
	id := c.vars["zone"]
	if err := c.require("/sdn/zones/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg["zones"][id] == nil {
		return nil, sdnFailed(op, "sdn zone object '%s' does not exist", id)
	}
	for _, vid := range sortedKeys(sd.cfg["vnets"]) {
		if objStr(sd.cfg["vnets"][vid], "zone") == id {
			return nil, sdnFailed(op, "zone %s is used by vnet %s at /usr/share/perl5/PVE/Network/SDN/Zones/Plugin.pm line 247.", id, vid)
		}
	}
	if fid := c.s.vrfFabric(id); fid != "" {
		return nil, sdnFailed(op, "zone is still used as VRF by fabric '%s'", fid)
	}
	delete(sd.cfg["zones"], id)
	return nil, nil
}

// --- vnets ---

func (s *Server) vnetPath(id string, o sdnObj) string {
	return "/sdn/zones/" + objStr(o, "zone") + "/" + id
}

func handleSDNVnets(c *ctx) (any, *apiError) {
	return c.sdnList("vnets", func(id string, o sdnObj) bool {
		return c.s.canAny(c.who, c.s.vnetPath(id, o), "SDN.Audit", "SDN.Allocate")
	})
}

func (c *ctx) vnetVar() (string, sdnObj, *apiError) {
	id := c.vars["vnet"]
	sd := c.s.st.sdn
	o := sd.cfg["vnets"][id]
	if o == nil {
		o = sd.run["vnets"][id]
	}
	if o == nil {
		return id, nil, paramErr1("vnet", fmt.Sprintf("could not find vnet '%s'", id))
	}
	return id, o, nil
}

func handleSDNVnetGet(c *ctx) (any, *apiError) {
	id, o, err := c.vnetVar()
	if err != nil {
		return nil, internalErr("sdn vnet '%s' does not exist", id)
	}
	if err := c.require(c.s.vnetPath(id, o), "SDN.Audit"); err != nil {
		return nil, err
	}
	return c.sdnGet("vnets", id, fmt.Sprintf("sdn vnet '%s' does not exist", id))
}

func (c *ctx) checkVnet(op, id string, o sdnObj) *apiError {
	sd := c.s.st.sdn
	zid := objStr(o, "zone")
	z := sd.cfg["zones"][zid]
	if z == nil {
		return sdnFailed(op, "sdn zone '%s' does not exist", zid)
	}
	typ := objStr(z, "type")
	tag := objStr(o, "tag")
	switch typ {
	case "simple":
		if tag != "" {
			return sdnVerify(op, map[string]string{"tag": "vlan tag is not allowed on simple zone"})
		}
	case "vlan", "qinq", "vxlan", "evpn":
		if tag == "" {
			return sdnVerify(op, map[string]string{"tag": "missing vlan tag"})
		}
	}
	if typ == "vxlan" || typ == "evpn" {
		for _, vid := range sortedKeys(sd.cfg["vnets"]) {
			x := sd.cfg["vnets"][vid]
			if vid != id && objStr(x, "zone") == zid && objStr(x, "tag") == tag {
				return sdnVerify(op, map[string]string{"tag": fmt.Sprintf("vxlan tag %s already exist in vnet %s in zone %s ", tag, vid, zid)})
			}
		}
	}
	return nil
}

func handleSDNVnetCreate(c *ctx) (any, *apiError) {
	const op = "create sdn vnet object"
	id, zid := c.str("vnet"), c.str("zone")
	if err := c.require("/sdn/zones/"+zid, "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg["vnets"][id] != nil {
		return nil, sdnFailed(op, "sdn vnet object ID '%s' already defined", id)
	}
	o := sdnObj{"type": "vnet"}
	c.sdnSetParams(o, "vnet")
	if err := c.checkVnet(op, id, o); err != nil {
		return nil, err
	}
	sd.cfg["vnets"][id] = o
	return nil, nil
}

func handleSDNVnetUpdate(c *ctx) (any, *apiError) {
	const op = "update sdn vnet object"
	id := c.vars["vnet"]
	sd := c.s.st.sdn
	o := sd.cfg["vnets"][id]
	if o == nil {
		return nil, sdnFailed(op, "sdn vnet '%s' does not exist", id)
	}
	if err := c.require(c.s.vnetPath(id, o), "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	next, err := c.sdnUpdate("vnets", op, o, "vnet")
	if err != nil {
		return nil, err
	}
	if err := c.checkVnet(op, id, next); err != nil {
		return nil, err
	}
	sd.cfg["vnets"][id] = next
	return nil, nil
}

func handleSDNVnetDelete(c *ctx) (any, *apiError) {
	const op = "delete sdn vnet object"
	id := c.vars["vnet"]
	sd := c.s.st.sdn
	o := sd.cfg["vnets"][id]
	if o == nil {
		return nil, sdnFailed(op, "sdn vnet object '%s' does not exist", id)
	}
	if err := c.require(c.s.vnetPath(id, o), "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	for _, so := range sd.cfg["subnets"] {
		if objStr(so, "vnet") == id {
			return nil, sdnVerify(op, map[string]string{"vnet": "Can't delete vnet if subnets exists"})
		}
	}
	delete(sd.cfg["vnets"], id)
	return nil, nil
}

// --- subnets ---

func handleSDNSubnets(c *ctx) (any, *apiError) {
	id, o, err := c.vnetVar()
	if err != nil {
		return nil, err
	}
	if !c.s.canAny(c.who, c.s.vnetPath(id, o), "SDN.Audit", "SDN.Allocate") {
		return nil, permErr(c.s.vnetPath(id, o), "SDN.Audit", "SDN.Allocate")
	}
	return c.sdnList("subnets", func(_ string, so sdnObj) bool { return objStr(so, "vnet") == id })
}

func handleSDNSubnetGet(c *ctx) (any, *apiError) {
	vid, o, err := c.vnetVar()
	if err != nil {
		return nil, err
	}
	if err := c.require(c.s.vnetPath(vid, o), "SDN.Audit"); err != nil {
		return nil, err
	}
	id := c.vars["subnet"]
	return c.sdnGet("subnets", id, fmt.Sprintf("sdn subnet '%s' does not exist", id))
}

func subnetID(zone string, p netip.Prefix, given string) string {
	addr, _, _ := strings.Cut(given, "/")
	return fmt.Sprintf("%s-%s-%d", zone, addr, p.Bits())
}

func subnetPrefix(id string) (netip.Prefix, bool) {
	_, rest, _ := strings.Cut(id, "-")
	network, mask, _ := cutLast(rest, "-")
	p, err := netip.ParsePrefix(network + "/" + mask)
	return p.Masked(), err == nil
}

func (c *ctx) checkSubnet(op string, p netip.Prefix, o sdnObj) *apiError {
	if gw := objStr(o, "gateway"); gw != "" {
		a, err := netip.ParseAddr(gw)
		if err != nil || !p.Contains(a) {
			return sdnVerify(op, map[string]string{"gateway": fmt.Sprintf("%s is not in subnet %s", gw, p)})
		}
	}
	if d := objStr(o, "dhcp-dns-server"); d != "" {
		if a, err := netip.ParseAddr(d); err != nil || a.Is4() != p.Addr().Is4() {
			return sdnVerify(op, map[string]string{"dhcp-dns-server": "must use the same address family as the subnet"})
		}
	}
	ranges, _ := o["dhcp-range"].([]string)
	for _, r := range ranges {
		x := parseProps(r)
		for _, k := range []string{"start-address", "end-address"} {
			if a, err := netip.ParseAddr(x[k]); err != nil || !p.Contains(a) {
				return sdnVerify(op, map[string]string{"dhcp-range": fmt.Sprintf("%s %s is not in subnet %s", k, x[k], p)})
			}
		}
	}
	return nil
}

func (c *ctx) checkRanges() *apiError {
	for i, r := range c.list("dhcp-range") {
		x := parseProps(r)
		key := fmt.Sprintf("dhcp-range[%d]", i)
		for _, k := range []string{"start-address", "end-address"} {
			if x[k] == "" {
				return paramErr1(key, fmt.Sprintf("invalid format - format error\n%s.%s: property is missing and it is not optional", key, k))
			}
		}
	}
	return nil
}

func handleSDNSubnetCreate(c *ctx) (any, *apiError) {
	const op = "create sdn subnet object"
	vid := c.vars["vnet"]
	sd := c.s.st.sdn
	v := sd.cfg["vnets"][vid]
	if v == nil {
		return nil, sdnVerify(op, map[string]string{"vnet": fmt.Sprintf("could not find vnet '%s'", vid)})
	}
	if err := c.require(c.s.vnetPath(vid, v), "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.checkRanges(); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	given := c.str("subnet")
	p, err := netip.ParsePrefix(given)
	if err != nil {
		return nil, paramErr1("subnet", "invalid format - invalid subnet '"+given+"'")
	}
	id := subnetID(objStr(v, "zone"), p, given)
	if sd.cfg["subnets"][id] != nil {
		return nil, sdnFailed(op, "sdn subnet object ID '%s' already defined", id)
	}
	o := sdnObj{}
	c.sdnSetParams(o, "subnet")
	o["vnet"] = vid
	if aerr := c.checkSubnet(op, p.Masked(), o); aerr != nil {
		return nil, aerr
	}
	sd.cfg["subnets"][id] = o
	return nil, nil
}

func handleSDNSubnetUpdate(c *ctx) (any, *apiError) {
	const op = "update sdn subnet object"
	vid, v, err := c.vnetVar()
	if err != nil {
		return nil, err
	}
	if err := c.require(c.s.vnetPath(vid, v), "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.checkRanges(); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	id := c.vars["subnet"]
	sd := c.s.st.sdn
	o := sd.cfg["subnets"][id]
	if o == nil {
		return nil, sdnFailed(op, "sdn subnet '%s' does not exist", id)
	}
	next, aerr := c.sdnUpdate("subnets", op, o, "subnet", "vnet")
	if aerr != nil {
		return nil, aerr
	}
	p, _ := subnetPrefix(id)
	if aerr := c.checkSubnet(op, p, next); aerr != nil {
		return nil, aerr
	}
	sd.cfg["subnets"][id] = next
	return nil, nil
}

func handleSDNSubnetDelete(c *ctx) (any, *apiError) {
	const op = "delete sdn subnet object"
	vid, v, err := c.vnetVar()
	if err != nil {
		return nil, err
	}
	if err := c.require(c.s.vnetPath(vid, v), "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	id := c.vars["subnet"]
	sd := c.s.st.sdn
	if sd.cfg["subnets"][id] == nil {
		return nil, sdnFailed(op, "sdn subnet object '%s' does not exist", id)
	}
	p, _ := subnetPrefix(id)
	for _, ip := range sd.ips {
		if a, err := netip.ParseAddr(ip.IP); err == nil && ip.Vnet == vid && p.Contains(a) {
			return nil, sdnFailed(op, "cannot delete subnet '%s', not empty", p)
		}
	}
	delete(sd.cfg["subnets"], id)
	return nil, nil
}

// --- controllers ---

func handleSDNControllers(c *ctx) (any, *apiError) {
	typ := c.str("type")
	return c.sdnList("controllers", func(id string, o sdnObj) bool {
		if typ != "" && objStr(o, "type") != typ {
			return false
		}
		return c.s.canAny(c.who, "/sdn/controllers/"+id, "SDN.Audit", "SDN.Allocate")
	})
}

func handleSDNControllerGet(c *ctx) (any, *apiError) {
	id := c.vars["controller"]
	if err := c.require("/sdn/controllers/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	return c.sdnGet("controllers", id, fmt.Sprintf("sdn '%s' does not exist", id))
}

var controllerRequired = map[string][]string{"evpn": {"asn"}, "bgp": {"asn", "node"}, "isis": {"node", "isis-net"}}

func (c *ctx) checkController(op string, o sdnObj) *apiError {
	for _, k := range controllerRequired[objStr(o, "type")] {
		if objStr(o, k) == "" {
			return missingOpt(k)
		}
	}
	if f := objStr(o, "fabric"); f != "" {
		if _, ok := c.s.st.sdn.cfg["fabrics"][f]; !ok {
			return sdnFailed(op, "fabric '%s' does not exist in configuration", f)
		}
	}
	for _, k := range []string{"route-map-in", "route-map-out"} {
		if m := objStr(o, k); m != "" && !c.s.routeMapExists(m) {
			return sdnFailed(op, "route map %s does not exist! at /usr/share/perl5/PVE/Network/SDN/Controllers/BgpPlugin.pm line 220.", m)
		}
	}
	return nil
}

func handleSDNControllerCreate(c *ctx) (any, *apiError) {
	const op = "create sdn controller object"
	id := c.str("controller")
	if err := c.require("/sdn/controllers", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg["controllers"][id] != nil {
		return nil, sdnFailed(op, "sdn controller object ID '%s' already defined", id)
	}
	o := sdnObj{}
	c.sdnSetParams(o, "controller")
	if err := c.checkController(op, o); err != nil {
		return nil, err
	}
	sd.cfg["controllers"][id] = o
	return nil, nil
}

func handleSDNControllerUpdate(c *ctx) (any, *apiError) {
	const op = "update sdn controller object"
	id := c.vars["controller"]
	if err := c.require("/sdn/controllers", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	o := sd.cfg["controllers"][id]
	if o == nil {
		return nil, sdnFailed(op, "sdn controller '%s' does not exist", id)
	}
	next, err := c.sdnUpdate("controllers", op, o, "controller")
	if err != nil {
		return nil, err
	}
	if err := c.checkController(op, next); err != nil {
		return nil, err
	}
	sd.cfg["controllers"][id] = next
	return nil, nil
}

func handleSDNControllerDelete(c *ctx) (any, *apiError) {
	const op = "delete sdn controller object"
	id := c.vars["controller"]
	if err := c.require("/sdn/controllers", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.cfg["controllers"][id] == nil {
		return nil, sdnFailed(op, "sdn controller object '%s' does not exist", id)
	}
	for _, zid := range sortedKeys(sd.cfg["zones"]) {
		z := sd.cfg["zones"][zid]
		sec, _ := z["secondary-controllers"].([]string)
		if objStr(z, "controller") == id || containsStr(sec, id) {
			return nil, sdnFailed(op, "controller %s is used by %s at /usr/share/perl5/PVE/Network/SDN/Controllers/EvpnPlugin.pm line 641.", id, zid)
		}
	}
	delete(sd.cfg["controllers"], id)
	return nil, nil
}

func containsStr(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// --- IPAM and DNS plugins (no pending state) ---

func (s *Server) sdnIpam(id string) sdnObj {
	if id == "pve" {
		if o := s.st.sdn.ipams["pve"]; o != nil {
			return o
		}
		return sdnObj{"type": "pve"}
	}
	return s.st.sdn.ipams[id]
}

// ipamFile is ipams.cfg; the implicit pve entry is not in it.
func (s *Server) ipamDigest() string { return sdnDigest(s.st.sdn.ipams) }

func pluginView(idKey, id string, o sdnObj, digest string, secret string) map[string]any {
	out := map[string]any{idKey: id, "digest": digest}
	for k, v := range o {
		if k != secret {
			out[k] = v
		}
	}
	return out
}

func handleSDNIpams(c *ctx) (any, *apiError) {
	typ := c.str("type")
	ids := map[string]bool{"pve": true}
	for id := range c.s.st.sdn.ipams {
		ids[id] = true
	}
	out := []map[string]any{}
	d := c.s.ipamDigest()
	for _, id := range sortedKeys(ids) {
		o := c.s.sdnIpam(id)
		if typ != "" && objStr(o, "type") != typ {
			continue
		}
		if c.s.canAny(c.who, "/sdn/ipams/"+id, "SDN.Audit", "SDN.Allocate") {
			out = append(out, pluginView("ipam", id, o, d, "token"))
		}
	}
	return out, nil
}

func handleSDNIpamGet(c *ctx) (any, *apiError) {
	id := c.vars["ipam"]
	if err := c.require("/sdn/ipams/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	o := c.s.sdnIpam(id)
	if o == nil {
		return nil, internalErr("sdn ipam '%s' does not exist", id)
	}
	return pluginView("ipam", id, o, c.s.ipamDigest(), "token"), nil
}

func (c *ctx) checkIpam(o sdnObj) *apiError {
	switch objStr(o, "type") {
	case "netbox", "phpipam":
		for _, k := range []string{"url", "token"} {
			if objStr(o, k) == "" {
				return missingOpt(k)
			}
		}
		if objStr(o, "type") == "phpipam" && objStr(o, "section") == "" {
			return missingOpt("section")
		}
	}
	return nil
}

func handleSDNIpamCreate(c *ctx) (any, *apiError) {
	const op = "create sdn ipam object"
	id := c.str("ipam")
	if err := c.require("/sdn/ipams", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.ipams[id] != nil {
		return nil, sdnFailed(op, "sdn ipam object ID '%s' already defined", id)
	}
	o := sdnObj{}
	c.sdnSetParams(o, "ipam")
	if err := c.checkIpam(o); err != nil {
		return nil, err
	}
	sd.ipams[id] = o
	return nil, nil
}

func handleSDNIpamUpdate(c *ctx) (any, *apiError) {
	const op = "update sdn ipam object"
	id := c.vars["ipam"]
	if err := c.require("/sdn/ipams", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	o := c.s.sdnIpam(id)
	if o == nil {
		return nil, sdnFailed(op, "sdn ipam '%s' does not exist", id)
	}
	if d := c.str("digest"); d != "" && d != c.s.ipamDigest() {
		return nil, sdnFailed(op, "detected modified configuration - file changed by other user? Try again.")
	}
	next := o.clone()
	for _, k := range splitList(c.str("delete")) {
		delete(next, k)
	}
	c.sdnSetParams(next, "ipam")
	if err := c.checkIpam(next); err != nil {
		return nil, err
	}
	sd.ipams[id] = next
	return nil, nil
}

func handleSDNIpamDelete(c *ctx) (any, *apiError) {
	id := c.vars["ipam"]
	if err := c.require("/sdn/ipams", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked("delete sdn ipam object"); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if c.s.sdnIpam(id) == nil {
		return nil, sdnFailed("delete sdn zone object", "sdn ipam '%s' does not exist", id)
	}
	delete(sd.ipams, id)
	return nil, nil
}

// handleSDNIpamStatus lists the mappings of the built-in IPAM: gateways of applied subnets and
// stored IPs. (PVE 9.3.1 answered [] on the demo cluster even with stored mappings; the shape here
// follows the documented fields.)
func handleSDNIpamStatus(c *ctx) (any, *apiError) {
	id := c.vars["ipam"]
	o := c.s.sdnIpam(id)
	if o == nil {
		return nil, internalErr("sdn ipam '%s' does not exist", id)
	}
	out := []map[string]any{}
	if objStr(o, "type") != "pve" {
		return out, nil
	}
	sd := c.s.st.sdn
	zoneIpam := func(z string) string { return objStr(sd.run["zones"][z], "ipam") }
	for _, sid := range sortedKeys(sd.run["subnets"]) {
		so := sd.run["subnets"][sid]
		vid := objStr(so, "vnet")
		zone := objStr(sd.run["vnets"][vid], "zone")
		if zoneIpam(zone) != id || !c.s.canAny(c.who, "/sdn/zones/"+zone+"/"+vid, "SDN.Audit", "SDN.Allocate") {
			continue
		}
		p, _ := subnetPrefix(sid)
		if gw := objStr(so, "gateway"); gw != "" {
			out = append(out, map[string]any{"zone": zone, "vnet": vid, "subnet": p.String(), "ip": gw, "gateway": 1})
		}
		for _, ip := range sd.ips {
			a, err := netip.ParseAddr(ip.IP)
			if err != nil || ip.Vnet != vid || !p.Contains(a) {
				continue
			}
			e := map[string]any{"zone": zone, "vnet": vid, "subnet": p.String(), "ip": ip.IP}
			if ip.MAC != "" {
				e["mac"] = ip.MAC
			}
			if ip.VMID != 0 {
				e["vmid"] = ip.VMID
			}
			if ip.Hostname != "" {
				e["hostname"] = ip.Hostname
			}
			out = append(out, e)
		}
	}
	return out, nil
}

func handleSDNDnsList(c *ctx) (any, *apiError) {
	typ := c.str("type")
	out := []map[string]any{}
	d := sdnDigest(c.s.st.sdn.dns)
	for _, id := range sortedKeys(c.s.st.sdn.dns) {
		o := c.s.st.sdn.dns[id]
		if typ != "" && objStr(o, "type") != typ {
			continue
		}
		if c.s.canAny(c.who, "/sdn/dns/"+id, "SDN.Audit", "SDN.Allocate") {
			out = append(out, pluginView("dns", id, o, d, "key"))
		}
	}
	return out, nil
}

func handleSDNDnsGet(c *ctx) (any, *apiError) {
	id := c.vars["dns"]
	if err := c.require("/sdn/dns/"+id, "SDN.Allocate"); err != nil {
		return nil, err
	}
	o := c.s.st.sdn.dns[id]
	if o == nil {
		return nil, internalErr("sdn dns '%s' does not exist", id)
	}
	return pluginView("dns", id, o, sdnDigest(c.s.st.sdn.dns), "key"), nil
}

func handleSDNDnsCreate(c *ctx) (any, *apiError) {
	const op = "create sdn dns object"
	id := c.str("dns")
	if err := c.require("/sdn/dns", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.dns[id] != nil {
		return nil, sdnFailed(op, "sdn dns object ID '%s' already defined", id)
	}
	o := sdnObj{}
	c.sdnSetParams(o, "dns")
	sd.dns[id] = o
	return nil, nil
}

func handleSDNDnsUpdate(c *ctx) (any, *apiError) {
	const op = "update sdn dns object"
	id := c.vars["dns"]
	if err := c.require("/sdn/dns", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	o := sd.dns[id]
	if o == nil {
		return nil, sdnFailed(op, "sdn dns '%s' does not exist", id)
	}
	if d := c.str("digest"); d != "" && d != sdnDigest(sd.dns) {
		return nil, sdnFailed(op, "detected modified configuration - file changed by other user? Try again.")
	}
	next := o.clone()
	for _, k := range splitList(c.str("delete")) {
		delete(next, k)
	}
	c.sdnSetParams(next, "dns")
	sd.dns[id] = next
	return nil, nil
}

func handleSDNDnsDelete(c *ctx) (any, *apiError) {
	const op = "delete sdn dns object"
	id := c.vars["dns"]
	if err := c.require("/sdn/dns", "SDN.Allocate"); err != nil {
		return nil, err
	}
	if err := c.sdnLocked(op); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.dns[id] == nil {
		return nil, sdnFailed(op, "sdn dns '%s' does not exist", id)
	}
	delete(sd.dns, id)
	return nil, nil
}

// --- IP mappings ---

func (c *ctx) ipVnet() (string, *apiError) {
	id := c.vars["vnet"]
	v := c.s.st.sdn.cfg["vnets"][id]
	if v == nil {
		return "", paramErr1("vnet", fmt.Sprintf("could not find vnet '%s'", id))
	}
	if err := c.require(c.s.vnetPath(id, v), "SDN.Allocate"); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Server) findSubnet(vnet, ip string) (string, netip.Prefix, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", netip.Prefix{}, false
	}
	for _, sid := range sortedKeys(s.st.sdn.cfg["subnets"]) {
		if objStr(s.st.sdn.cfg["subnets"][sid], "vnet") != vnet {
			continue
		}
		if p, ok := subnetPrefix(sid); ok && p.Contains(a) {
			return sid, p, true
		}
	}
	return "", netip.Prefix{}, false
}

func (s *Server) findIP(vnet, ip string) int {
	for i, x := range s.st.sdn.ips {
		if x.Vnet == vnet && x.IP == ip {
			return i
		}
	}
	return -1
}

func handleSDNIPCreate(c *ctx) (any, *apiError) {
	vid, err := c.ipVnet()
	if err != nil {
		return nil, err
	}
	ip := c.str("ip")
	_, p, ok := c.s.findSubnet(vid, ip)
	if !ok {
		return nil, internalErr("can't find any subnet for ip %s at /usr/share/perl5/PVE/Network/SDN/Subnets.pm line 118.", ip)
	}
	if c.s.findIP(vid, ip) >= 0 || c.s.isGateway(vid, ip) {
		return nil, internalErr("IP '%s' already exist", ip)
	}
	zone := objStr(c.s.st.sdn.cfg["vnets"][vid], "zone")
	c.s.st.sdn.ips = append(c.s.st.sdn.ips, &sdnIP{Zone: zone, Vnet: vid, CIDR: p.String(), IP: ip, MAC: c.str("mac")})
	return nil, nil
}

func (s *Server) isGateway(vnet, ip string) bool {
	for _, so := range s.st.sdn.cfg["subnets"] {
		if objStr(so, "vnet") == vnet && objStr(so, "gateway") == ip {
			return true
		}
	}
	return false
}

// handleSDNIPUpdate sets MAC and VMID of a mapping. (PVE 9.3.1 answered every PUT with "can't find
// any subnet for ip " on the demo cluster; the mock follows the schema.)
func handleSDNIPUpdate(c *ctx) (any, *apiError) {
	vid, err := c.ipVnet()
	if err != nil {
		return nil, err
	}
	ip := c.str("ip")
	i := c.s.findIP(vid, ip)
	if i < 0 {
		return nil, internalErr("IP '%s' does not exist in IPAM DB\n", ip)
	}
	x := c.s.st.sdn.ips[i]
	if c.has("mac") {
		x.MAC = c.str("mac")
	}
	if c.has("vmid") {
		x.VMID, _ = strconv.Atoi(c.str("vmid"))
	}
	return nil, nil
}

func handleSDNIPDelete(c *ctx) (any, *apiError) {
	vid, err := c.ipVnet()
	if err != nil {
		return nil, err
	}
	ip := c.str("ip")
	i := c.s.findIP(vid, ip)
	if i < 0 {
		return nil, internalErr("IP '%s' does not exist in IPAM DB\n", ip)
	}
	c.s.st.sdn.ips = append(c.s.st.sdn.ips[:i], c.s.st.sdn.ips[i+1:]...)
	return nil, nil
}

// --- apply, rollback, lock, dry run ---

// zoneOnNode: a zone without `nodes` exists on every node.
func zoneOnNode(z sdnObj, node string) bool {
	l := objStr(z, "nodes")
	if l == "" {
		return true
	}
	for _, n := range strings.Split(l, ",") {
		if strings.TrimSpace(n) == node {
			return true
		}
	}
	return false
}

// zoneBroken: a VLAN or QinQ zone whose bridge the node lacks fails to come up there.
func (s *Server) zoneBroken(n *node, z sdnObj) bool {
	t := objStr(z, "type")
	if t != "vlan" && t != "qinq" {
		return false
	}
	_, x := findIface(n.Network, objStr(z, "bridge"))
	return x == nil
}

func handleSDNApply(c *ctx) (any, *apiError) {
	if err := c.require("/sdn", "SDN.Allocate"); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.lock != "" && c.str("lock-token") != sd.lock {
		return nil, internalErr("could not commit SDN config: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 438.")
	}
	release := true
	if c.has("release-lock") {
		release, _ = c.boolParam("release-lock")
	}
	var lines []string
	for _, n := range c.s.st.nodes {
		if !n.Online {
			lines = append(lines, n.Name+": unable to reload network config - node offline")
			continue
		}
		lines = append(lines, n.Name+": reloading network config", "info: executing /usr/bin/dpkg -l ifupdown2")
		for _, zid := range sortedKeys(sd.cfg["zones"]) {
			if z := sd.cfg["zones"][zid]; zoneOnNode(z, n.Name) && c.s.zoneBroken(n, z) {
				lines = append(lines, "command 'ifreload -a' failed: exit code 1")
				break
			}
		}
	}
	tl := make([]taskLine, len(lines))
	for i, l := range lines {
		tl[i] = taskLine{time.Duration(i+1) * 120 * time.Millisecond, l}
	}
	snapshot := map[string]map[string]sdnObj{}
	for _, k := range sdnKinds {
		snapshot[k] = cloneSection(sd.cfg[k])
	}
	t := c.s.startTask(c.s.apiNode(), "reloadnetworkall", "", c.who.authID(), time.Duration(len(lines)+2)*120*time.Millisecond, tl, func() string {
		for _, k := range sdnKinds {
			sd.run[k] = snapshot[k]
		}
		if release && c.str("lock-token") != "" {
			sd.lock = ""
		}
		return "OK"
	})
	return t.UPID, nil
}

func handleSDNRollback(c *ctx) (any, *apiError) {
	if err := c.require("/sdn", "SDN.Allocate"); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.lock != "" && c.str("lock-token") != sd.lock {
		return nil, internalErr("could not rollback SDN config: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 438.")
	}
	sd.rollback()
	release := true
	if c.has("release-lock") {
		release, _ = c.boolParam("release-lock")
	}
	if release && c.str("lock-token") != "" {
		sd.lock = ""
	}
	return nil, nil
}

func handleSDNLock(c *ctx) (any, *apiError) {
	if err := c.require("/sdn", "SDN.Allocate"); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	if sd.lock != "" {
		return nil, internalErr("could not acquire lock for SDN config: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 438.")
	}
	allow, _ := c.boolParam("allow-pending")
	if sd.pending() && !allow {
		return nil, internalErr("could not acquire lock for SDN config: configuration has pending changes at /usr/share/perl5/PVE/API2/Network/SDN.pm line 164.")
	}
	sd.lock = c.s.randomUUID()
	return sd.lock, nil
}

func handleSDNUnlock(c *ctx) (any, *apiError) {
	if err := c.require("/sdn", "SDN.Allocate"); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	force, _ := c.boolParam("force")
	if sd.lock != "" && !force && c.str("lock-token") != sd.lock {
		return nil, internalErr("could not release lock: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 438.")
	}
	sd.lock = ""
	return nil, nil
}

// sdnInterfaces renders the generated /etc/network/interfaces.d/sdn of a node.
func (s *Server) sdnInterfaces(cfg map[string]map[string]sdnObj, node string) []string {
	out := []string{"#version:1", ""}
	for _, vid := range sortedKeys(cfg["vnets"]) {
		v := cfg["vnets"][vid]
		z := cfg["zones"][objStr(v, "zone")]
		if z == nil || !zoneOnNode(z, node) {
			continue
		}
		out = append(out, "auto "+vid, "iface "+vid)
		for _, sid := range sortedKeys(cfg["subnets"]) {
			so := cfg["subnets"][sid]
			if objStr(so, "vnet") != vid || objStr(so, "gateway") == "" || objStr(z, "type") != "simple" {
				continue
			}
			p, _ := subnetPrefix(sid)
			out = append(out, fmt.Sprintf("\taddress %s/%d", objStr(so, "gateway"), p.Bits()))
		}
		ports := "none"
		switch objStr(z, "type") {
		case "vlan", "qinq":
			ports = "ln_" + vid
		case "vxlan", "evpn":
			ports = "vxlan_" + vid
		}
		out = append(out, "\tbridge_ports "+ports, "\tbridge_stp off", "\tbridge_fd 0")
		if objOn(v, "vlanaware") {
			out = append(out, "\tbridge-vlan-aware yes", "\tbridge-vids 2-4094")
		}
		if m := objStr(z, "mtu"); m != "" {
			out = append(out, "\tmtu "+m)
		}
		if a := objStr(v, "alias"); a != "" {
			out = append(out, "\talias "+a)
		}
		out = append(out, "")
	}
	return out
}

func handleSDNDryRun(c *ctx) (any, *apiError) {
	name := c.str("node")
	var n *node
	for _, x := range c.s.st.nodes {
		if x.Name == name {
			n = x
		}
	}
	if n == nil {
		return nil, paramErr1("node", "no such cluster node '"+name+"'")
	}
	if err := c.require("/nodes/"+name, "Sys.Audit"); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	out := map[string]any{}
	if d := unifiedDiff(c.s.sdnInterfaces(sd.run, name), c.s.sdnInterfaces(sd.cfg, name),
		"/etc/network/interfaces.d/sdn", "/etc/network/interfaces.d/sdn.new"); d != "" {
		out["interfaces-diff"] = d
	}
	frr := func(cfg map[string]map[string]sdnObj) []string {
		var l []string
		for _, id := range sortedKeys(cfg["controllers"]) {
			o := cfg["controllers"][id]
			if objStr(o, "type") == "evpn" || objStr(o, "type") == "bgp" {
				l = append(l, fmt.Sprintf("router bgp %s", objStr(o, "asn")))
				for _, p := range strings.Split(objStr(o, "peers"), ",") {
					if p != "" {
						l = append(l, " neighbor "+p+" peer-group VTEP")
					}
				}
				l = append(l, "!")
			}
		}
		return l
	}
	if d := unifiedDiff(frr(sd.run), frr(sd.cfg), "/etc/frr/frr.conf", "/etc/frr/frr.conf.new"); d != "" {
		out["frr-diff"] = d
	}
	return out, nil
}

// --- node views ---

func (c *ctx) sdnNode() (*node, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Audit"); err != nil {
		return nil, err
	}
	return n, nil
}

func handleNodeSDNIndex(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	names := []string{"vnets", "zones"}
	if c.s.major >= 9 {
		names = append([]string{"fabrics"}, names...)
	}
	return index("name", names...), nil
}

// zoneStatus: available, error (bridge missing) or pending (changed since the last apply).
func (s *Server) zoneStatus(n *node, id string) string {
	sd := s.st.sdn
	z := sd.run["zones"][id]
	if s.zoneBroken(n, z) {
		return "error"
	}
	return "available"
}

func handleNodeSDNZones(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, id := range sortedKeys(c.s.st.sdn.run["zones"]) {
		z := c.s.st.sdn.run["zones"][id]
		if zoneOnNode(z, n.Name) && c.s.canAny(c.who, "/sdn/zones/"+id, "SDN.Audit", "SDN.Allocate") {
			out = append(out, map[string]any{"zone": id, "status": c.s.zoneStatus(n, id)})
		}
	}
	return out, nil
}

func (c *ctx) nodeZone() (*node, string, sdnObj, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, "", nil, err
	}
	id := c.vars["zone"]
	if err := c.require("/sdn/zones/"+id, "SDN.Audit"); err != nil {
		return nil, "", nil, err
	}
	return n, id, c.s.st.sdn.run["zones"][id], nil
}

func handleNodeSDNZone(c *ctx) (any, *apiError) {
	if _, _, _, err := c.nodeZone(); err != nil {
		return nil, err
	}
	names := []string{"content", "bridges"}
	if c.s.major >= 9 {
		names = append(names, "ip-vrf")
	}
	return index("subdir", names...), nil
}

func handleNodeSDNZoneContent(c *ctx) (any, *apiError) {
	if len(c.vars["zone"]) > 8 {
		return nil, paramErr1("zone", fmt.Sprintf("invalid format - invalid SDN zone '%s', must be 2-8 characters long, start with a letter, and contain only alphanumeric characters\n", c.vars["zone"]))
	}
	n, id, z, err := c.nodeZone()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	if z == nil || !zoneOnNode(z, n.Name) {
		return out, nil
	}
	status := c.s.zoneStatus(n, id)
	for _, vid := range sortedKeys(c.s.st.sdn.run["vnets"]) {
		if objStr(c.s.st.sdn.run["vnets"][vid], "zone") == id {
			e := map[string]any{"vnet": vid, "status": status, "statusmsg": nil}
			if status == "error" {
				e["statusmsg"] = "missing bridge " + objStr(z, "bridge")
			}
			out = append(out, e)
		}
	}
	return out, nil
}

// guestPorts lists the guest NICs on a node that use the bridge.
func (s *Server) guestPorts(n *node, bridge string) []map[string]any {
	var out []map[string]any
	for _, g := range s.sortedGuests() {
		if g.Node != n.Name {
			continue
		}
		for i := 0; i < 32; i++ {
			key := fmt.Sprintf("net%d", i)
			v := g.Config[key]
			if v == "" || parseProps(v)["bridge"] != bridge {
				continue
			}
			prefix := "tap"
			if g.Type == "lxc" {
				prefix = "veth"
			}
			p := map[string]any{"name": fmt.Sprintf("%s%di%d", prefix, g.VMID, i), "vmid": strconv.Itoa(g.VMID), "index": key}
			if tag := parseProps(v)["tag"]; tag != "" {
				if t, err := strconv.Atoi(tag); err == nil {
					p["primary_vlan"] = t
				}
			}
			out = append(out, p)
		}
	}
	return out
}

func handleNodeSDNZoneBridges(c *ctx) (any, *apiError) {
	n, id, z, err := c.nodeZone()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	if id == "localnetwork" {
		for _, x := range n.Network {
			if str(x["type"]) != "bridge" && str(x["type"]) != "OVSBridge" {
				continue
			}
			ports := []map[string]any{}
			for _, p := range strings.Fields(str(x["bridge_ports"])) {
				ports = append(ports, map[string]any{"name": p})
			}
			ports = append(ports, c.s.guestPorts(n, str(x["iface"]))...)
			vf := 0
			if str(x["bridge_vlan_aware"]) == "1" {
				vf = 1
			}
			out = append(out, map[string]any{"name": x["iface"], "vlan_filtering": vf, "ports": ports})
		}
		return out, nil
	}
	if z == nil || !zoneOnNode(z, n.Name) {
		return out, nil
	}
	for _, vid := range sortedKeys(c.s.st.sdn.run["vnets"]) {
		v := c.s.st.sdn.run["vnets"][vid]
		if objStr(v, "zone") != id {
			continue
		}
		ports := []map[string]any{}
		switch objStr(z, "type") {
		case "vlan", "qinq":
			ports = append(ports, map[string]any{"name": "ln_" + vid})
		case "vxlan", "evpn":
			ports = append(ports, map[string]any{"name": "vxlan_" + vid})
		}
		ports = append(ports, c.s.guestPorts(n, vid)...)
		vf := 0
		if objOn(v, "vlanaware") {
			vf = 1
		}
		out = append(out, map[string]any{"name": vid, "vlan_filtering": vf, "ports": ports})
	}
	return out, nil
}

func handleNodeSDNZoneIPVrf(c *ctx) (any, *apiError) {
	n, _, z, err := c.nodeZone()
	if err != nil {
		return nil, err
	}
	if objStr(z, "type") != "evpn" {
		return nil, paramErr1("zone", "zone is not an EVPN zone")
	}
	out := []map[string]any{}
	sd := c.s.st.sdn
	for _, sid := range sortedKeys(sd.run["subnets"]) {
		so := sd.run["subnets"][sid]
		if objStr(sd.run["vnets"][objStr(so, "vnet")], "zone") != c.vars["zone"] {
			continue
		}
		p, _ := subnetPrefix(sid)
		out = append(out, map[string]any{"ip": p.String(), "protocol": "connected", "metric": 0,
			"nexthops": []string{objStr(so, "vnet")}})
	}
	_ = n
	return out, nil
}

func handleNodeSDNVnet(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	return index("subdir", "mac-vrf"), nil
}

func handleNodeSDNVnetMacVrf(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	sd := c.s.st.sdn
	vid := c.vars["vnet"]
	v := sd.run["vnets"][vid]
	zid := objStr(v, "zone")
	if objStr(sd.run["zones"][zid], "type") != "evpn" {
		return nil, paramErr1("zone", fmt.Sprintf("zone %s is not an EVPN zone.", zid))
	}
	out := []map[string]any{}
	for _, ip := range sd.ips {
		if ip.Vnet == vid && ip.MAC != "" {
			out = append(out, map[string]any{"ip": ip.IP, "mac": ip.MAC, "nexthop": c.s.st.nodes[0].IP})
		}
	}
	return out, nil
}

// sortedGuests returns guests ordered by VMID.
func (s *Server) sortedGuests() []*guest {
	out := make([]*guest, 0, len(s.st.guests))
	for _, g := range s.st.guests {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VMID < out[j].VMID })
	return out
}

func (s *Server) sdnRoutes(r *router) {
	r.add("GET", "/cluster/sdn", handleSDNIndex)
	r.add("PUT", "/cluster/sdn", handleSDNApply)
	r.add("POST", "/cluster/sdn/rollback", handleSDNRollback).minVer = 9
	r.add("POST", "/cluster/sdn/lock", handleSDNLock).minVer = 9
	r.add("DELETE", "/cluster/sdn/lock", handleSDNUnlock).minVer = 9
	r.add("GET", "/cluster/sdn/dry-run", handleSDNDryRun).minVer = 9
	r.add("GET", "/cluster/sdn/zones", handleSDNZones)
	r.add("POST", "/cluster/sdn/zones", handleSDNZoneCreate)
	r.add("GET", "/cluster/sdn/zones/{zone}", handleSDNZoneGet)
	r.add("PUT", "/cluster/sdn/zones/{zone}", handleSDNZoneUpdate)
	r.add("DELETE", "/cluster/sdn/zones/{zone}", handleSDNZoneDelete)
	r.add("GET", "/cluster/sdn/vnets", handleSDNVnets)
	r.add("POST", "/cluster/sdn/vnets", handleSDNVnetCreate)
	r.add("GET", "/cluster/sdn/vnets/{vnet}", handleSDNVnetGet)
	r.add("PUT", "/cluster/sdn/vnets/{vnet}", handleSDNVnetUpdate)
	r.add("DELETE", "/cluster/sdn/vnets/{vnet}", handleSDNVnetDelete)
	r.add("GET", "/cluster/sdn/vnets/{vnet}/subnets", handleSDNSubnets)
	r.add("POST", "/cluster/sdn/vnets/{vnet}/subnets", handleSDNSubnetCreate)
	r.add("GET", "/cluster/sdn/vnets/{vnet}/subnets/{subnet}", handleSDNSubnetGet)
	r.add("PUT", "/cluster/sdn/vnets/{vnet}/subnets/{subnet}", handleSDNSubnetUpdate)
	r.add("DELETE", "/cluster/sdn/vnets/{vnet}/subnets/{subnet}", handleSDNSubnetDelete)
	r.add("POST", "/cluster/sdn/vnets/{vnet}/ips", handleSDNIPCreate)
	r.add("PUT", "/cluster/sdn/vnets/{vnet}/ips", handleSDNIPUpdate)
	r.add("DELETE", "/cluster/sdn/vnets/{vnet}/ips", handleSDNIPDelete)
	r.add("GET", "/cluster/sdn/controllers", handleSDNControllers)
	r.add("POST", "/cluster/sdn/controllers", handleSDNControllerCreate)
	r.add("GET", "/cluster/sdn/controllers/{controller}", handleSDNControllerGet)
	r.add("PUT", "/cluster/sdn/controllers/{controller}", handleSDNControllerUpdate)
	r.add("DELETE", "/cluster/sdn/controllers/{controller}", handleSDNControllerDelete)
	r.add("GET", "/cluster/sdn/ipams", handleSDNIpams)
	r.add("POST", "/cluster/sdn/ipams", handleSDNIpamCreate)
	r.add("GET", "/cluster/sdn/ipams/{ipam}", handleSDNIpamGet)
	r.add("PUT", "/cluster/sdn/ipams/{ipam}", handleSDNIpamUpdate)
	r.add("DELETE", "/cluster/sdn/ipams/{ipam}", handleSDNIpamDelete)
	r.add("GET", "/cluster/sdn/ipams/{ipam}/status", handleSDNIpamStatus)
	r.add("GET", "/cluster/sdn/dns", handleSDNDnsList)
	r.add("POST", "/cluster/sdn/dns", handleSDNDnsCreate)
	r.add("GET", "/cluster/sdn/dns/{dns}", handleSDNDnsGet)
	r.add("PUT", "/cluster/sdn/dns/{dns}", handleSDNDnsUpdate)
	r.add("DELETE", "/cluster/sdn/dns/{dns}", handleSDNDnsDelete)
	r.add("GET", "/nodes/{node}/sdn", handleNodeSDNIndex)
	r.add("GET", "/nodes/{node}/sdn/zones", handleNodeSDNZones)
	r.add("GET", "/nodes/{node}/sdn/zones/{zone}", handleNodeSDNZone)
	r.add("GET", "/nodes/{node}/sdn/zones/{zone}/content", handleNodeSDNZoneContent)
	r.add("GET", "/nodes/{node}/sdn/zones/{zone}/bridges", handleNodeSDNZoneBridges).minVer = 9
	r.add("GET", "/nodes/{node}/sdn/zones/{zone}/ip-vrf", handleNodeSDNZoneIPVrf).minVer = 9
	r.add("GET", "/nodes/{node}/sdn/vnets/{vnet}", handleNodeSDNVnet).minVer = 9
	r.add("GET", "/nodes/{node}/sdn/vnets/{vnet}/mac-vrf", handleNodeSDNVnetMacVrf).minVer = 9
	s.sdnFabricRoutes(r)
}

// seedSDN: an applied Simple zone with a VNet, a subnet and two IPAM entries, and a VLAN zone on
// vmbr1 with one VNet.
func (b *builder) seedSDN() {
	sd := b.st.sdn
	sd.seed("zones", "dmz", sdnObj{"type": "simple", "ipam": "pve"})
	sd.seed("zones", "vlans", sdnObj{"type": "vlan", "bridge": "vmbr1", "ipam": "pve"})
	sd.seed("vnets", "dmznet", sdnObj{"type": "vnet", "zone": "dmz", "alias": "VNet in zone dmz"})
	sd.seed("vnets", "vlan30", sdnObj{"type": "vnet", "zone": "vlans", "tag": int64(30)})
	sd.seed("subnets", "dmz-10.60.0.0-24", sdnObj{"type": "subnet", "vnet": "dmznet", "gateway": "10.60.0.1", "snat": 1,
		"dhcp-range": []string{"start-address=10.60.0.100,end-address=10.60.0.199"}})
	sd.ips = []*sdnIP{
		{Zone: "dmz", Vnet: "dmznet", CIDR: "10.60.0.0/24", IP: "10.60.0.10", MAC: "BC:24:11:6D:00:10", VMID: 104, Hostname: "proxy"},
		{Zone: "dmz", Vnet: "dmznet", CIDR: "10.60.0.0/24", IP: "10.60.0.20", MAC: "BC:24:11:6D:00:20"},
	}
}
