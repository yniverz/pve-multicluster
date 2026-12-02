package mock

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Firewall configuration as PVE 9.3.1 answers it. One file per scope: cluster.fw (options, rules,
// aliases, IP sets and security groups), <node>/host.fw (options, rules) and <vmid>.fw (options,
// rules, aliases, IP sets). Every object of a file carries the file's digest. Rules referring to
// an alias or IP set that is gone stay in the file; the list reports them with `errors`.

type fwRule map[string]string

var fwRuleKeys = []string{"type", "action", "enable", "macro", "iface", "proto", "source", "dest", "sport", "dport", "icmp-type", "log", "comment"}

type fwAlias struct {
	Name, CIDR, Comment string
}

type fwEntry struct {
	CIDR, Comment string
	NoMatch       bool
}

type fwIPSet struct {
	Name, Comment string
	Entries       []*fwEntry
}

type fwGroup struct {
	Name, Comment string
	Rules         []fwRule
}

type fwConf struct {
	Options map[string]string
	Rules   []fwRule
	Aliases map[string]*fwAlias
	IPSets  map[string]*fwIPSet
	Groups  map[string]*fwGroup // cluster.fw only
}

func newFwConf() *fwConf {
	return &fwConf{Options: map[string]string{}, Aliases: map[string]*fwAlias{}, IPSets: map[string]*fwIPSet{}, Groups: map[string]*fwGroup{}}
}

func (f *fwConf) empty() bool {
	return len(f.Options) == 0 && len(f.Rules) == 0 && len(f.Aliases) == 0 && len(f.IPSets) == 0 && len(f.Groups) == 0
}

// digest: the SHA-1 of the file; an empty (missing) file hashes like an empty string, as on PVE.
func (f *fwConf) digest() string {
	if f.empty() {
		sum := sha1.Sum(nil)
		return hex.EncodeToString(sum[:])
	}
	sum := sha1.Sum(marshal(f))
	return hex.EncodeToString(sum[:])
}

// fwConf returns the configuration of a scope ("cluster", "node/<name>", "vm/<vmid>"), creating it.
func (s *Server) fwConf(key string) *fwConf {
	if s.st.firewall == nil {
		s.st.firewall = map[string]*fwConf{}
	}
	f := s.st.firewall[key]
	if f == nil {
		f = newFwConf()
		s.st.firewall[key] = f
	}
	return f
}

// fwScope is the firewall file a request addresses, with what PVE checks for it.
type fwScope struct {
	conf  *fwConf
	dc    *fwConf // the cluster file (aliases and IP sets every scope can refer to)
	env   string  // rule environment: cluster, host, vm, ct, group
	guest bool
	kind  string // cluster, node, qemu, lxc
}

var fwNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9\-_]+$`)

// fwResolve checks permissions and finds the file of kind for this request.
func (c *ctx) fwResolve(kind string, write bool) (*fwScope, *apiError) {
	sc := &fwScope{dc: c.s.fwConf("cluster"), kind: kind}
	switch kind {
	case "cluster":
		priv := "Sys.Audit"
		if write {
			priv = "Sys.Modify"
		}
		if err := c.require("/", priv); err != nil {
			return nil, err
		}
		sc.conf, sc.env = sc.dc, "cluster"
	case "node":
		n, err := c.node()
		if err != nil {
			return nil, err
		}
		priv := "Sys.Audit"
		if write {
			priv = "Sys.Modify"
		}
		if err := c.require("/nodes/"+n.Name, priv); err != nil {
			return nil, err
		}
		sc.conf, sc.env = c.s.fwConf("node/"+n.Name), "host"
	case "vnet":
		id := c.vars["vnet"]
		v := c.s.st.sdn.run["vnets"][id]
		if v == nil {
			return nil, paramErr1("vnet", fmt.Sprintf("could not find vnet '%s'", id))
		}
		path := "/sdn/zones/" + objStr(v, "zone") + "/" + id
		if write {
			if err := c.require(path, "SDN.Allocate"); err != nil {
				return nil, err
			}
		} else if err := c.requireAny(path, "SDN.Audit", "SDN.Allocate"); err != nil {
			return nil, err
		}
		sc.conf, sc.env = c.s.fwConf("vnet/"+id), "vnet"
	case "qemu", "lxc":
		priv := "VM.Audit"
		if write {
			priv = "VM.Config.Network"
		}
		g, err := c.guest(kind, priv)
		if err != nil {
			return nil, err
		}
		sc.conf, sc.guest = c.s.fwConf("vm/"+strconv.Itoa(g.VMID)), true
		sc.env = "vm"
		if kind == "lxc" {
			sc.env = "ct"
		}
	}
	return sc, nil
}

func (c *ctx) fwDigest(sc *fwScope) *apiError {
	if d := c.str("digest"); d != "" && d != sc.conf.digest() {
		return internalErr("detected modified configuration - file changed by other user? Try again.\n")
	}
	return nil
}

// --- addresses ---

func parseFwIP(v string) (netip.Prefix, string) {
	if strings.Contains(v, "/") {
		addr, bits, _ := strings.Cut(v, "/")
		a, err := netip.ParseAddr(addr)
		if err != nil {
			return netip.Prefix{}, "invalid format - value does not look like a valid IP address or CIDR network\n"
		}
		n, err := strconv.Atoi(bits)
		if err != nil || n < 0 {
			return netip.Prefix{}, "invalid format - value does not look like a valid IP address or CIDR network\n"
		}
		if n > a.BitLen() {
			return netip.Prefix{}, fmt.Sprintf("invalid format - Prefix length %d is longer than IP address (%d)\n", n, a.BitLen())
		}
		return netip.PrefixFrom(a, n), ""
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, "invalid format - value does not look like a valid IP address or CIDR network\n"
	}
	return netip.PrefixFrom(a, a.BitLen()), ""
}

func ipVersion(p netip.Prefix) int {
	if p.Addr().Is4() {
		return 4
	}
	return 6
}

// lookup finds an alias or IP set by a reference with optional dc/ or guest/ prefix: a plain name
// is looked up in the guest file first, then in the cluster file.
func (sc *fwScope) lookupAlias(ref string) *fwAlias {
	if name, ok := strings.CutPrefix(ref, "dc/"); ok {
		return sc.dc.alias(name)
	}
	if name, ok := strings.CutPrefix(ref, "guest/"); ok {
		if !sc.guest {
			return nil
		}
		return sc.conf.alias(name)
	}
	if sc.guest {
		if a := sc.conf.alias(ref); a != nil {
			return a
		}
	}
	return sc.dc.alias(ref)
}

// alias names are unique regardless of case (they keep the case they were given)
func (f *fwConf) alias(name string) *fwAlias {
	return f.Aliases[strings.ToLower(name)]
}

func (sc *fwScope) lookupIPSet(ref string) (*fwIPSet, string) {
	if name, ok := strings.CutPrefix(ref, "dc/"); ok {
		return sc.dc.IPSets[name], name
	}
	if name, ok := strings.CutPrefix(ref, "guest/"); ok {
		if !sc.guest {
			return nil, name
		}
		return sc.conf.IPSets[name], name
	}
	if sc.guest {
		if s := sc.conf.IPSets[ref]; s != nil {
			return s, ref
		}
	}
	return sc.dc.IPSets[ref], ref
}

var fwRangeRe = regexp.MustCompile(`^([^-]+)-([^-]+)$`)

// addrVersion checks a source/destination spec and returns its IP version (0 when unknown).
func (sc *fwScope) addrVersion(v string) (int, string) {
	parts := strings.Split(v, ",")
	ver := 0
	for _, p := range parts {
		p = strings.TrimSpace(p)
		pv := 0
		switch {
		case strings.HasPrefix(p, "+"):
			if len(parts) > 1 {
				return 0, "invalid format - you can't use an IP set in a list\n"
			}
			set, name := sc.lookupIPSet(p[1:])
			if set == nil {
				return 0, fmt.Sprintf("no such ipset '%s'", name)
			}
		case strings.HasPrefix(p, "dc/") || strings.HasPrefix(p, "guest/") || !strings.ContainsAny(p, ".:"):
			a := sc.lookupAlias(p)
			if a == nil {
				return 0, fmt.Sprintf("no such alias '%s'", p)
			}
			pr, _ := parseFwIP(a.CIDR)
			pv = ipVersion(pr)
		case fwRangeRe.MatchString(p):
			if len(parts) > 1 {
				return 0, "invalid format - you can't use a range in a list\n"
			}
			m := fwRangeRe.FindStringSubmatch(p)
			a, e1 := netip.ParseAddr(m[1])
			b, e2 := netip.ParseAddr(m[2])
			if e1 != nil || e2 != nil || a.Is4() != b.Is4() {
				return 0, fmt.Sprintf("invalid format - invalid IP range '%s'\n", p)
			}
			pv = 4
			if !a.Is4() {
				pv = 6
			}
		default:
			pr, msg := parseFwIP(p)
			if msg != "" {
				return 0, msg
			}
			pv = ipVersion(pr)
		}
		if pv != 0 {
			if ver != 0 && ver != pv {
				return 0, "detected mixed ipv4/ipv6 addresses in rule"
			}
			ver = pv
		}
	}
	return ver, ""
}

// --- macros, protocols, ports ---

type fwMacro struct {
	Name, Descr, Proto, DPort string
}

// A small set of macros (PVE ships around 90); descriptions are the mock's own.
var fwMacros = []fwMacro{
	{"SSH", "Secure shell", "tcp", "22"},
	{"HTTP", "Web traffic", "tcp", "80"},
	{"HTTPS", "Encrypted web traffic", "tcp", "443"},
	{"DNS", "Name resolution", "", ""},
	{"Ping", "ICMP echo request", "icmp", ""},
	{"SMTP", "Mail delivery", "tcp", "25"},
	{"IMAPS", "Encrypted mailbox access", "tcp", "993"},
	{"NTP", "Network time", "udp", "123"},
	{"SNMP", "Network management", "udp", "161:162"},
	{"MySQL", "MySQL server", "tcp", "3306"},
	{"PostgreSQL", "PostgreSQL server", "tcp", "5432"},
	{"RDP", "Remote desktop", "tcp", "3389"},
	{"Ceph", "Ceph storage cluster", "tcp", ""},
	{"BGP", "Border gateway protocol", "tcp", "179"},
	{"Rsync", "Rsync daemon", "tcp", "873"},
}

func fwMacro_(name string) *fwMacro {
	for i := range fwMacros {
		if strings.EqualFold(fwMacros[i].Name, name) {
			return &fwMacros[i]
		}
	}
	return nil
}

var fwProtos = []string{"tcp", "udp", "icmp", "icmpv6", "ipv6-icmp", "igmp", "gre", "esp", "ah", "sctp", "udplite", "ipv6", "ospf", "vrrp", "l2tp", "pim"}

var fwServices = map[string]bool{"ssh": true, "http": true, "https": true, "ftp": true, "domain": true, "smtp": true,
	"ntp": true, "snmp": true, "imap": true, "imaps": true, "pop3": true, "ldap": true, "ldaps": true, "telnet": true,
	"mysql": true, "postgresql": true, "rsync": true, "bgp": true, "submission": true}

var fwICMP = map[string]bool{"any": true, "echo-reply": true, "echo-request": true, "destination-unreachable": true,
	"network-unreachable": true, "host-unreachable": true, "port-unreachable": true, "time-exceeded": true,
	"parameter-problem": true, "redirect": true, "router-advertisement": true, "router-solicitation": true,
	"neighbour-solicitation": true, "neighbour-advertisement": true, "neighbor-solicitation": true,
	"neighbor-advertisement": true, "packet-too-big": true, "source-quench": true, "timestamp-request": true}

func checkPorts(v string) string {
	for _, p := range strings.Split(v, ",") {
		for _, q := range strings.Split(p, ":") {
			if n, err := strconv.Atoi(q); err == nil {
				if n < 0 || n > 65535 {
					return fmt.Sprintf("invalid format - invalid port '%s'\n", q)
				}
				continue
			}
			if !fwServices[q] {
				return fmt.Sprintf("invalid format - invalid port '%s'\n", q)
			}
		}
	}
	return ""
}

var fwLevels = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", "nolog"}

var guestIfaceRe = regexp.MustCompile(`^net\d+$`)

// ruleErrors checks a rule the way PVE does, per field; the list shows the same errors for rules
// whose references are gone.
func (sc *fwScope) ruleErrors(r fwRule) (map[string]string, int) {
	errs := map[string]string{}
	typ := r["type"]
	allowed := map[string][]string{"cluster": {"in", "out", "forward", "group"}, "host": {"in", "out", "forward", "group"},
		"vm": {"in", "out", "group"}, "ct": {"in", "out", "group"}, "group": {"in", "out", "forward"},
		"vnet": {"forward", "group"}}
	if !slices.Contains(allowed[sc.env], typ) {
		errs["type"] = fmt.Sprintf("invalid rule type '%s' for rule_env '%s'", typ, sc.env)
	}
	act := r["action"]
	if typ == "group" {
		if !fwNameRe.MatchString(act) {
			errs["action"] = "value does not match the regex pattern"
		}
	} else if act != "ACCEPT" && act != "DROP" && act != "REJECT" {
		errs["action"] = fmt.Sprintf("unknown action '%s'", act)
	}
	if v := r["iface"]; v != "" && sc.env == "vnet" {
		errs["type"] = "parameter -i not allowed for this rule type"
	} else if v != "" && sc.guest && !guestIfaceRe.MatchString(v) {
		errs["iface"] = `value does not match the regex pattern 'net\d+'`
	}
	if v := r["log"]; v != "" && !slices.Contains(fwLevels, v) {
		errs["log"] = fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", v, strings.Join(fwLevels, ", "))
	}
	proto := r["proto"]
	if m := r["macro"]; m != "" {
		mac := fwMacro_(m)
		if mac == nil {
			errs["macro"] = fmt.Sprintf("unknown macro '%s'", m)
		} else if proto != "" && mac.Proto != "" {
			errs["proto"] = fmt.Sprintf("parameter 'proto' already define in macro (value = '%s')", mac.Proto)
		} else if r["dport"] != "" && mac.DPort != "" {
			errs["dport"] = fmt.Sprintf("parameter 'dport' already define in macro (value = '%s')", mac.DPort)
		}
	}
	if proto != "" {
		if n, err := strconv.Atoi(proto); err == nil {
			if n < 0 || n > 255 {
				errs["proto"] = fmt.Sprintf("invalid format - unknown protocol '%s'\n", proto)
			}
		} else if !slices.Contains(fwProtos, proto) {
			errs["proto"] = fmt.Sprintf("invalid format - unknown protocol '%s'\n", proto)
		}
	}
	for _, k := range []string{"sport", "dport"} {
		if v := r[k]; v != "" {
			if msg := checkPorts(v); msg != "" {
				errs[k] = msg
			} else if proto == "" && r["macro"] == "" {
				errs["proto"] = fmt.Sprintf("missing property - '%s' requires this property", k)
			}
		}
	}
	if v := r["icmp-type"]; v != "" {
		_, numErr := strconv.Atoi(v)
		if !fwICMP[v] && numErr != nil {
			errs["icmp-type"] = fmt.Sprintf("invalid format - invalid icmp-type value '%s'\n", v)
		} else if proto != "icmp" && proto != "icmpv6" && proto != "ipv6-icmp" {
			errs["proto"] = "missing property - 'icmp-type' requires this property"
		}
	}
	ver := 0
	for _, k := range []string{"source", "dest"} {
		v := r[k]
		if v == "" {
			continue
		}
		pv, msg := sc.addrVersion(v)
		if msg != "" {
			errs[k] = msg
			continue
		}
		if pv != 0 {
			if ver != 0 && ver != pv {
				errs[k] = "detected mixed ipv4/ipv6 addresses in rule"
				continue
			}
			ver = pv
		}
	}
	return errs, ver
}

func (sc *fwScope) ruleOut(r fwRule, pos int, digest string) map[string]any {
	out := map[string]any{"pos": pos, "digest": digest, "enable": 0}
	for _, k := range fwRuleKeys {
		v, ok := r[k]
		if !ok || v == "" {
			continue
		}
		if k == "enable" {
			n, _ := strconv.Atoi(v)
			out[k] = n
			continue
		}
		out[k] = v
	}
	errs, ver := sc.ruleErrors(r)
	if len(errs) > 0 {
		out["errors"] = errs
	} else if ver != 0 {
		out["ipversion"] = ver
	}
	return out
}

// --- rules ---

// fwRules resolves the rule list a request addresses: a scope's rules or a security group's.
func (c *ctx) fwRules(kind string, write bool) (*fwScope, *[]fwRule, *apiError) {
	if kind == "group" {
		sc, err := c.fwResolve("cluster", write)
		if err != nil {
			return nil, nil, err
		}
		g := sc.conf.Groups[c.vars["group"]]
		if g == nil {
			return nil, nil, internalErr("no such security group '%s'\n", c.vars["group"])
		}
		sc.env = "group"
		return sc, &g.Rules, nil
	}
	sc, err := c.fwResolve(kind, write)
	if err != nil {
		return nil, nil, err
	}
	return sc, &sc.conf.Rules, nil
}

func fwRuleList(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, rules, err := c.fwRules(kind, false)
		if err != nil {
			return nil, err
		}
		d := sc.conf.digest()
		out := []map[string]any{}
		for i, r := range *rules {
			out = append(out, sc.ruleOut(r, i, d))
		}
		return out, nil
	}
}

func (c *ctx) fwPos(rules []fwRule) (int, *apiError) {
	pos, err := strconv.Atoi(c.vars["pos"])
	if err != nil {
		return 0, paramErr1("pos", fmt.Sprintf("type check ('integer') failed - got '%s'", c.vars["pos"]))
	}
	if pos < 0 || pos >= len(rules) {
		return 0, internalErr("no rule at position %d\n", pos)
	}
	return pos, nil
}

func fwRuleGet(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, rules, err := c.fwRules(kind, false)
		if err != nil {
			return nil, err
		}
		pos, err := c.fwPos(*rules)
		if err != nil {
			return nil, err
		}
		out := sc.ruleOut((*rules)[pos], pos, sc.conf.digest())
		out["pos"] = strconv.Itoa(pos) // a string here, an integer in the list
		return out, nil
	}
}

func (c *ctx) fwRuleParams(r fwRule) *apiError {
	for _, k := range fwRuleKeys {
		if c.has(k) {
			r[k] = c.str(k)
		}
	}
	if c.has("enable") {
		n, err := c.intParam("enable", 0)
		if err != nil {
			return err
		}
		r["enable"] = strconv.Itoa(n)
	}
	return nil
}

func fwRuleCreate(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, rules, err := c.fwRules(kind, true)
		if err != nil {
			return nil, err
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		if c.str("type") == "" {
			return nil, paramErr1("type", "property is missing and it is not optional")
		}
		if c.str("action") == "" {
			return nil, paramErr1("action", "property is missing and it is not optional")
		}
		r := fwRule{}
		if err := c.fwRuleParams(r); err != nil {
			return nil, err
		}
		if errs, _ := sc.ruleErrors(r); len(errs) > 0 {
			return nil, paramErr(errs)
		}
		// a new rule always goes to the top; PVE ignores `pos` here
		*rules = slices.Insert(*rules, 0, r)
		return nil, nil
	}
}

func fwRuleUpdate(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, rules, err := c.fwRules(kind, true)
		if err != nil {
			return nil, err
		}
		pos, err := c.fwPos(*rules)
		if err != nil {
			return nil, err
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		if c.has("moveto") {
			to, err := c.intParam("moveto", 0)
			if err != nil {
				return nil, err
			}
			r := (*rules)[pos]
			*rules = slices.Delete(*rules, pos, pos+1)
			// PVE counts the target in the list before the move; past the end means the end
			if to > pos {
				to--
			}
			to = max(0, min(to, len(*rules)))
			*rules = slices.Insert(*rules, to, r)
			return nil, nil
		}
		r := fwRule{}
		for k, v := range (*rules)[pos] {
			r[k] = v
		}
		if err := c.fwRuleParams(r); err != nil {
			return nil, err
		}
		for _, k := range splitList(c.str("delete")) {
			delete(r, k)
		}
		if errs, _ := sc.ruleErrors(r); len(errs) > 0 {
			return nil, paramErr(errs)
		}
		(*rules)[pos] = r
		return nil, nil
	}
}

func fwRuleDelete(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, rules, err := c.fwRules(kind, true)
		if err != nil {
			return nil, err
		}
		pos, err := c.fwPos(*rules)
		if err != nil {
			return nil, err
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		*rules = slices.Delete(*rules, pos, pos+1)
		return nil, nil
	}
}

// --- security groups ---

func handleFwGroups(c *ctx) (any, *apiError) {
	sc, err := c.fwResolve("cluster", false)
	if err != nil {
		return nil, err
	}
	d := sc.conf.digest()
	out := []map[string]any{}
	for _, name := range sortedKeys(sc.conf.Groups) {
		g := sc.conf.Groups[name]
		e := map[string]any{"group": g.Name, "digest": d}
		if g.Comment != "" {
			e["comment"] = g.Comment
		}
		out = append(out, e)
	}
	return out, nil
}

func handleFwGroupCreate(c *ctx) (any, *apiError) {
	sc, err := c.fwResolve("cluster", true)
	if err != nil {
		return nil, err
	}
	name := c.str("group")
	if name == "" {
		return nil, paramErr1("group", "property is missing and it is not optional")
	}
	if len(name) > 18 {
		return nil, paramErr1("group", "value may only be 18 characters long")
	}
	if !fwNameRe.MatchString(name) {
		return nil, paramErr1("group", "value does not match the regex pattern")
	}
	if err := c.fwDigest(sc); err != nil {
		return nil, err
	}
	groups := sc.conf.Groups
	if old := c.str("rename"); old != "" {
		g := groups[old]
		if g == nil {
			return nil, paramErr1("group", fmt.Sprintf("Security group '%s' does not exist", old))
		}
		if old != name && groups[name] != nil {
			return nil, paramErr1("group", fmt.Sprintf("Security group '%s' already exists", name))
		}
		delete(groups, old)
		g.Name = name
		if c.has("comment") {
			g.Comment = c.str("comment")
		}
		groups[name] = g
		return nil, nil
	}
	if groups[name] != nil {
		return nil, paramErr1("group", fmt.Sprintf("Security group '%s' already exists", name))
	}
	groups[name] = &fwGroup{Name: name, Comment: c.str("comment")}
	return nil, nil
}

func handleFwGroupDelete(c *ctx) (any, *apiError) {
	sc, err := c.fwResolve("cluster", true)
	if err != nil {
		return nil, err
	}
	name := c.vars["group"]
	g := sc.conf.Groups[name]
	if g == nil {
		return nil, nil // PVE answers a missing group with success
	}
	if len(g.Rules) > 0 {
		return nil, internalErr("Security group '%s' is not empty\n", name)
	}
	delete(sc.conf.Groups, name)
	return nil, nil
}

// --- aliases ---

func fwAliasOut(a *fwAlias) map[string]any {
	pr, _ := parseFwIP(a.CIDR)
	out := map[string]any{"name": a.Name, "cidr": a.CIDR, "ipversion": ipVersion(pr)}
	if a.Comment != "" {
		out["comment"] = a.Comment
	}
	return out
}

func fwAliasList(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, false)
		if err != nil {
			return nil, err
		}
		d := sc.conf.digest()
		out := []map[string]any{}
		for _, n := range sortedKeys(sc.conf.Aliases) {
			e := fwAliasOut(sc.conf.Aliases[n])
			e["digest"] = d
			out = append(out, e)
		}
		return out, nil
	}
}

func (c *ctx) fwAlias(sc *fwScope) (*fwAlias, *apiError) {
	a := sc.conf.alias(c.vars["name"])
	if a == nil {
		return nil, internalErr("no such alias '%s'\n", c.vars["name"])
	}
	return a, nil
}

func fwAliasGet(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, false)
		if err != nil {
			return nil, err
		}
		a, err := c.fwAlias(sc)
		if err != nil {
			return nil, err
		}
		return fwAliasOut(a), nil
	}
}

func fwCIDRArg(c *ctx) (string, *apiError) {
	v := c.str("cidr")
	if v == "" {
		return "", paramErr1("cidr", "property is missing and it is not optional")
	}
	if _, msg := parseFwIP(v); msg != "" {
		return "", paramErr1("cidr", msg)
	}
	return v, nil
}

func fwAliasCreate(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		name := c.str("name")
		if !fwNameRe.MatchString(name) {
			return nil, paramErr1("name", "value does not match the regex pattern")
		}
		cidr, err := fwCIDRArg(c)
		if err != nil {
			return nil, err
		}
		if sc.conf.alias(name) != nil {
			return nil, paramErr1("name", fmt.Sprintf("alias '%s' already exists", name))
		}
		sc.conf.Aliases[strings.ToLower(name)] = &fwAlias{Name: name, CIDR: cidr, Comment: c.str("comment")}
		return nil, nil
	}
}

func fwAliasUpdate(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		a, err := c.fwAlias(sc)
		if err != nil {
			return nil, err
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		if c.has("cidr") {
			cidr, err := fwCIDRArg(c)
			if err != nil {
				return nil, err
			}
			a.CIDR = cidr
		}
		if c.has("comment") {
			a.Comment = c.str("comment")
		}
		if to := c.str("rename"); to != "" && to != a.Name {
			if !fwNameRe.MatchString(to) {
				return nil, paramErr1("rename", "value does not match the regex pattern")
			}
			if !strings.EqualFold(to, a.Name) && sc.conf.alias(to) != nil {
				return nil, paramErr1("name", fmt.Sprintf("alias '%s' already exists", to))
			}
			delete(sc.conf.Aliases, strings.ToLower(a.Name))
			a.Name = to
			sc.conf.Aliases[strings.ToLower(to)] = a
		}
		return nil, nil
	}
}

func fwAliasDelete(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		delete(sc.conf.Aliases, strings.ToLower(c.vars["name"])) // references do not stop it
		return nil, nil
	}
}

// --- IP sets ---

func fwIPSetList(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, false)
		if err != nil {
			return nil, err
		}
		d := sc.conf.digest()
		out := []map[string]any{}
		for _, n := range sortedKeys(sc.conf.IPSets) {
			s := sc.conf.IPSets[n]
			e := map[string]any{"name": s.Name, "digest": d}
			if s.Comment != "" {
				e["comment"] = s.Comment
			}
			out = append(out, e)
		}
		return out, nil
	}
}

func fwIPSetCreate(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		name := c.str("name")
		if !fwNameRe.MatchString(name) {
			return nil, paramErr1("name", "value does not match the regex pattern")
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		sets := sc.conf.IPSets
		if old := c.str("rename"); old != "" {
			s := sets[old]
			if s == nil {
				return nil, paramErr1("name", fmt.Sprintf("IPSet '%s' does not exist", old))
			}
			if old != name && sets[name] != nil {
				return nil, paramErr1("name", fmt.Sprintf("IPSet '%s' already exists", name))
			}
			delete(sets, old)
			s.Name = name
			if c.has("comment") {
				s.Comment = c.str("comment")
			}
			sets[name] = s
			return nil, nil
		}
		if sets[name] != nil {
			return nil, paramErr1("name", fmt.Sprintf("IPSet '%s' already exists", name))
		}
		sets[name] = &fwIPSet{Name: name, Comment: c.str("comment")}
		return nil, nil
	}
}

func (c *ctx) fwIPSet(sc *fwScope) (*fwIPSet, *apiError) {
	s := sc.conf.IPSets[c.vars["name"]]
	if s == nil {
		return nil, internalErr("no such IPSet '%s'\n", c.vars["name"])
	}
	return s, nil
}

func fwIPSetDelete(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		s := sc.conf.IPSets[c.vars["name"]]
		if s == nil {
			return nil, nil
		}
		force, err := c.boolParam("force")
		if err != nil {
			return nil, err
		}
		if len(s.Entries) > 0 && !force {
			return nil, internalErr("IPSet '%s' is not empty\n", s.Name)
		}
		delete(sc.conf.IPSets, s.Name)
		return nil, nil
	}
}

func fwEntryOut(e *fwEntry, d string) map[string]any {
	out := map[string]any{"cidr": e.CIDR, "digest": d}
	if e.Comment != "" {
		out["comment"] = e.Comment
	}
	if e.NoMatch {
		out["nomatch"] = 1
	}
	return out
}

func fwIPSetGet(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, false)
		if err != nil {
			return nil, err
		}
		s, err := c.fwIPSet(sc)
		if err != nil {
			return nil, err
		}
		d := sc.conf.digest()
		entries := slices.Clone(s.Entries)
		sort.Slice(entries, func(i, j int) bool { return entries[i].CIDR < entries[j].CIDR })
		out := []map[string]any{}
		for _, e := range entries {
			out = append(out, fwEntryOut(e, d))
		}
		return out, nil
	}
}

func fwEntryAdd(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		s, err := c.fwIPSet(sc)
		if err != nil {
			return nil, err
		}
		cidr := c.str("cidr")
		if cidr == "" {
			return nil, paramErr1("cidr", "property is missing and it is not optional")
		}
		if strings.ContainsAny(cidr, ".:") && !strings.HasPrefix(cidr, "dc/") && !strings.HasPrefix(cidr, "guest/") {
			if _, msg := parseFwIP(cidr); msg != "" {
				return nil, paramErr1("cidr", msg)
			}
		} else if sc.lookupAlias(cidr) == nil {
			return nil, internalErr("no such alias '%s'\n", cidr)
		}
		for _, e := range s.Entries {
			if e.CIDR == cidr {
				return nil, paramErr1("cidr", fmt.Sprintf("address '%s' already exists", cidr))
			}
		}
		nm, err := c.boolParam("nomatch")
		if err != nil {
			return nil, err
		}
		s.Entries = append(s.Entries, &fwEntry{CIDR: cidr, Comment: c.str("comment"), NoMatch: nm})
		return nil, nil
	}
}

func (c *ctx) fwEntry(s *fwIPSet) (int, *apiError) {
	for i, e := range s.Entries {
		if e.CIDR == c.vars["cidr"] {
			return i, nil
		}
	}
	return 0, paramErr1("cidr", "no such IP/Network")
}

func fwEntryGet(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, false)
		if err != nil {
			return nil, err
		}
		s, err := c.fwIPSet(sc)
		if err != nil {
			return nil, err
		}
		i, err := c.fwEntry(s)
		if err != nil {
			return nil, err
		}
		return fwEntryOut(s.Entries[i], sc.conf.digest()), nil
	}
}

func fwEntryUpdate(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		s, err := c.fwIPSet(sc)
		if err != nil {
			return nil, err
		}
		i, err := c.fwEntry(s)
		if err != nil {
			return nil, err
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		nm, err := c.boolParam("nomatch")
		if err != nil {
			return nil, err
		}
		e := s.Entries[i]
		e.NoMatch = nm
		e.Comment = c.str("comment")
		return nil, nil
	}
}

func fwEntryDelete(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		s, err := c.fwIPSet(sc)
		if err != nil {
			return nil, err
		}
		i, err := c.fwEntry(s)
		if err != nil {
			return nil, err
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		s.Entries = slices.Delete(s.Entries, i, i+1)
		return nil, nil
	}
}

// --- references, macros ---

func fwRefs(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, false)
		if err != nil {
			return nil, err
		}
		typ := c.str("type")
		if typ != "" && typ != "alias" && typ != "ipset" {
			return nil, paramErr1("type", fmt.Sprintf("value '%s' does not have a value in the enumeration 'alias, ipset'", typ))
		}
		out := []map[string]any{}
		add := func(f *fwConf, scope string) {
			if typ != "alias" {
				for _, n := range sortedKeys(f.IPSets) {
					e := map[string]any{"type": "ipset", "name": n, "ref": "+" + n, "scope": scope}
					if f.IPSets[n].Comment != "" {
						e["comment"] = f.IPSets[n].Comment
					}
					out = append(out, e)
				}
			}
			if typ != "ipset" {
				for _, n := range sortedKeys(f.Aliases) {
					a := f.Aliases[n]
					e := map[string]any{"type": "alias", "name": a.Name, "ref": a.Name, "scope": scope}
					if a.Comment != "" {
						e["comment"] = a.Comment
					}
					out = append(out, e)
				}
			}
		}
		add(sc.dc, "dc")
		if sc.guest {
			add(sc.conf, "guest")
		}
		return out, nil
	}
}

func handleFwMacros(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	// PVE lists them in no particular order
	for i := len(fwMacros) - 1; i >= 0; i-- {
		out = append(out, map[string]any{"macro": fwMacros[i].Name, "descr": fwMacros[i].Descr})
	}
	return out, nil
}

// --- options ---

type fwOpt struct {
	kind     string // bool, int, enum, string, ratelimit
	enum     []string
	min, max int
}

var fwPolicies = []string{"ACCEPT", "REJECT", "DROP"}

var fwOptions = map[string]map[string]fwOpt{
	"cluster": {
		"enable": {kind: "int", min: 0, max: 1 << 30}, "ebtables": {kind: "bool"},
		"policy_in": {kind: "enum", enum: fwPolicies}, "policy_out": {kind: "enum", enum: fwPolicies},
		"policy_forward": {kind: "enum", enum: []string{"ACCEPT", "DROP"}}, "log_ratelimit": {kind: "ratelimit"},
	},
	"node": {
		"enable": {kind: "bool"}, "log_level_in": {kind: "enum", enum: fwLevels}, "log_level_out": {kind: "enum", enum: fwLevels},
		"log_level_forward": {kind: "enum", enum: fwLevels}, "log_nf_conntrack": {kind: "bool"}, "ndp": {kind: "bool"},
		"nf_conntrack_allow_invalid": {kind: "bool"}, "nf_conntrack_helpers": {kind: "helpers"},
		"nf_conntrack_max":                     {kind: "int", min: 32768, max: 1 << 40},
		"nf_conntrack_tcp_timeout_established": {kind: "int", min: 7875, max: 1 << 40},
		"nf_conntrack_tcp_timeout_syn_recv":    {kind: "int", min: 30, max: 60},
		"nftables":                             {kind: "bool"}, "nosmurfs": {kind: "bool"}, "protection_synflood": {kind: "bool"},
		"protection_synflood_burst": {kind: "int", min: -1 << 40, max: 1000000},
		"protection_synflood_rate":  {kind: "int", min: -1 << 40, max: 1000000},
		"smurf_log_level":           {kind: "enum", enum: fwLevels}, "tcp_flags_log_level": {kind: "enum", enum: fwLevels},
		"tcpflags": {kind: "bool"},
	},
	"vnet": {
		"enable": {kind: "bool"}, "log_level_forward": {kind: "enum", enum: fwLevels},
		"policy_forward": {kind: "enum", enum: []string{"ACCEPT", "DROP"}},
	},
	"guest": {
		"dhcp": {kind: "bool"}, "enable": {kind: "bool"}, "ipfilter": {kind: "bool"}, "macfilter": {kind: "bool"},
		"ndp": {kind: "bool"}, "radv": {kind: "bool"}, "log_level_in": {kind: "enum", enum: fwLevels},
		"log_level_out": {kind: "enum", enum: fwLevels}, "policy_in": {kind: "enum", enum: fwPolicies},
		"policy_out": {kind: "enum", enum: fwPolicies},
	},
}

func optSet(kind string) map[string]fwOpt {
	if kind == "qemu" || kind == "lxc" {
		return fwOptions["guest"]
	}
	return fwOptions[kind]
}

var rateRe = regexp.MustCompile(`^[1-9][0-9]*/(second|minute|hour|day)$`)

var conntrackHelpers = []string{"amanda", "ftp", "irc", "netbios-ns", "pptp", "sane", "sip", "snmp", "tftp"}

// checkOpt validates one option value and returns its canonical stored form.
func checkOpt(o fwOpt, key, v string) (string, string) {
	switch o.kind {
	case "bool":
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return "1", ""
		case "0", "false", "no", "off":
			return "0", ""
		}
		return "", fmt.Sprintf("type check ('boolean') failed - got '%s'", v)
	case "int":
		n, err := strconv.Atoi(v)
		if err != nil {
			return "", fmt.Sprintf("type check ('integer') failed - got '%s'", v)
		}
		if n < o.min {
			return "", fmt.Sprintf("value must have a minimum value of %d", o.min)
		}
		if n > o.max {
			return "", fmt.Sprintf("value must have a maximum value of %d", o.max)
		}
		return v, ""
	case "enum":
		if !slices.Contains(o.enum, v) {
			return "", fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", v, strings.Join(o.enum, ", "))
		}
		return v, ""
	case "helpers":
		for _, h := range splitList(v) {
			if !slices.Contains(conntrackHelpers, h) {
				return "", fmt.Sprintf("invalid format - invalid conntrack helper '%s'\n", h)
			}
		}
		return v, ""
	case "ratelimit":
		p := parseProp(v)
		var lines []string
		if r := p.get("rate"); r != "" && !rateRe.MatchString(r) {
			lines = append(lines, key+".rate: value does not match the regex pattern")
		}
		if b := p.get("burst"); b != "" {
			if _, err := strconv.Atoi(b); err != nil {
				lines = append(lines, fmt.Sprintf("%s.burst: type check ('integer') failed - got '%s'", key, b))
			}
		}
		en := p.get("enable")
		if en == "" {
			en = p.get("")
		}
		if en == "" {
			lines = append(lines, key+".enable: property is missing and it is not optional")
		}
		if len(lines) > 0 {
			return "", "invalid format - format error\n" + strings.Join(lines, "\n") + "\n"
		}
		return v, ""
	}
	return v, ""
}

func fwOptionsGet(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, false)
		if err != nil {
			return nil, err
		}
		set := optSet(kind)
		out := map[string]any{"digest": sc.conf.digest()}
		for k, v := range sc.conf.Options {
			switch set[k].kind {
			case "bool", "int":
				n, _ := strconv.Atoi(v)
				out[k] = n
			default:
				out[k] = v
			}
		}
		return out, nil
	}
}

func fwOptionsSet(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		sc, err := c.fwResolve(kind, true)
		if err != nil {
			return nil, err
		}
		set := optSet(kind)
		errs := map[string]string{}
		vals := map[string]string{}
		for k, v := range c.params {
			if k == "digest" || k == "delete" {
				continue
			}
			o, ok := set[k]
			if !ok {
				errs[k] = "property is not defined in schema and the schema does not allow additional properties"
				continue
			}
			canon, msg := checkOpt(o, k, v)
			if msg != "" {
				errs[k] = msg
				continue
			}
			vals[k] = canon
		}
		dels := splitList(c.str("delete"))
		for _, k := range dels {
			if _, ok := set[k]; !ok {
				errs["delete"] = fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", k)
				if kind == "vnet" {
					errs["delete"] = fmt.Sprintf("no such option '%s'", k)
				}
			}
		}
		if len(errs) > 0 {
			return nil, paramErr(errs)
		}
		if err := c.fwDigest(sc); err != nil {
			return nil, err
		}
		for _, k := range dels {
			delete(sc.conf.Options, k)
		}
		for k, v := range vals {
			sc.conf.Options[k] = v
		}
		return nil, nil
	}
}

// --- log ---

type fwLogLine struct {
	At   time.Time
	Text string // without the time stamp: "<vmid> <level> <chain> " before, the rest after
	Pre  string
}

// fwLog builds a firewall log for a scope: a few start lines and, for enabled firewalls, dropped
// packets every few minutes over the last two days.
func (s *Server) fwLog(key string, vmid int) []fwLogLine {
	now := s.clock.Now()
	var out []fwLogLine
	start := now.Add(-48 * time.Hour).Truncate(time.Minute)
	if vmid == 0 {
		out = append(out, fwLogLine{At: start, Pre: "0 5 -", Text: "starting pvefw logger"})
	}
	f := s.st.firewall[key]
	if f == nil || f.Options["enable"] != "1" {
		return out
	}
	chain := "PVEFW-HOST-IN"
	if vmid != 0 {
		chain = fmt.Sprintf("tap%di0-IN", vmid)
	}
	for i := 0; i < 40; i++ {
		at := start.Add(time.Duration(i*71) * time.Minute)
		if at.After(now) {
			break
		}
		src := fmt.Sprintf("203.0.113.%d", 10+i%30)
		port := []int{23, 3389, 445, 5900}[i%4]
		out = append(out, fwLogLine{At: at, Pre: fmt.Sprintf("%d 6 %s", vmid, chain),
			Text: fmt.Sprintf("policy DROP: IN=vmbr0 SRC=%s DST=10.10.0.%d LEN=60 PROTO=TCP SPT=%d DPT=%d SYN", src, 11+vmid%50, 40000+i, port)})
	}
	return out
}

func fwLogHandler(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		key, vmid := "", 0
		switch kind {
		case "node":
			n, err := c.node()
			if err != nil {
				return nil, err
			}
			if err := c.require("/nodes/"+n.Name, "Sys.Syslog"); err != nil {
				return nil, err
			}
			key = "node/" + n.Name
		default:
			g, err := c.guest(kind, "VM.Console")
			if err != nil {
				return nil, err
			}
			key, vmid = "vm/"+strconv.Itoa(g.VMID), g.VMID
		}
		start, err := c.intParam("start", 0)
		if err != nil {
			return nil, err
		}
		limit, err := c.intParam("limit", 50)
		if err != nil {
			return nil, err
		}
		since, err := c.intParam("since", 0)
		if err != nil {
			return nil, err
		}
		until, err := c.intParam("until", 0)
		if err != nil {
			return nil, err
		}
		var lines []string
		for _, l := range c.s.fwLog(key, vmid) {
			if since > 0 && l.At.Unix() < int64(since) || until > 0 && l.At.Unix() > int64(until) {
				continue
			}
			lines = append(lines, fmt.Sprintf("%s %s %s", l.Pre, l.At.Format("02/Jan/2006:15:04:05 -0700"), l.Text))
		}
		if len(lines) == 0 {
			lines = []string{"no content"}
		}
		total := len(lines)
		out := []map[string]any{}
		for i := start; i < len(lines) && len(out) < limit; i++ {
			out = append(out, map[string]any{"n": i + 1, "t": lines[i]})
		}
		c.total = &total
		return out, nil
	}
}

// --- routes ---

func (s *Server) firewallRoutes(r *router) {
	r.add("GET", "/cluster/firewall", func(c *ctx) (any, *apiError) {
		return index("name", "aliases", "rules", "options", "groups", "ipset", "macros", "refs"), nil
	})
	r.add("GET", "/cluster/firewall/macros", handleFwMacros)
	r.add("GET", "/cluster/firewall/groups", handleFwGroups)
	r.add("POST", "/cluster/firewall/groups", handleFwGroupCreate)
	r.add("GET", "/cluster/firewall/groups/{group}", fwRuleList("group"))
	r.add("POST", "/cluster/firewall/groups/{group}", fwRuleCreate("group"))
	r.add("DELETE", "/cluster/firewall/groups/{group}", handleFwGroupDelete)
	r.add("GET", "/cluster/firewall/groups/{group}/{pos}", fwRuleGet("group"))
	r.add("PUT", "/cluster/firewall/groups/{group}/{pos}", fwRuleUpdate("group"))
	r.add("DELETE", "/cluster/firewall/groups/{group}/{pos}", fwRuleDelete("group"))
	r.add("GET", "/nodes/{node}/firewall", func(c *ctx) (any, *apiError) {
		return index("name", "rules", "options", "log"), nil
	})
	for _, typ := range []string{"qemu", "lxc"} {
		r.add("GET", "/nodes/{node}/"+typ+"/{vmid}/firewall", func(c *ctx) (any, *apiError) {
			return index("name", "rules", "aliases", "ipset", "refs", "options", "log"), nil
		})
	}
	r.add("GET", "/cluster/sdn/vnets/{vnet}/firewall", func(c *ctx) (any, *apiError) {
		return index("name", "rules", "options"), nil
	})
	vb := "/cluster/sdn/vnets/{vnet}/firewall"
	r.add("GET", vb+"/rules", fwRuleList("vnet"))
	r.add("POST", vb+"/rules", fwRuleCreate("vnet"))
	r.add("GET", vb+"/rules/{pos}", fwRuleGet("vnet"))
	r.add("PUT", vb+"/rules/{pos}", fwRuleUpdate("vnet"))
	r.add("DELETE", vb+"/rules/{pos}", fwRuleDelete("vnet"))
	r.add("GET", vb+"/options", fwOptionsGet("vnet"))
	r.add("PUT", vb+"/options", fwOptionsSet("vnet"))
	bases := map[string]string{"cluster": "/cluster/firewall", "node": "/nodes/{node}/firewall",
		"qemu": "/nodes/{node}/qemu/{vmid}/firewall", "lxc": "/nodes/{node}/lxc/{vmid}/firewall"}
	for kind, b := range bases {
		r.add("GET", b+"/rules", fwRuleList(kind))
		r.add("POST", b+"/rules", fwRuleCreate(kind))
		r.add("GET", b+"/rules/{pos}", fwRuleGet(kind))
		r.add("PUT", b+"/rules/{pos}", fwRuleUpdate(kind))
		r.add("DELETE", b+"/rules/{pos}", fwRuleDelete(kind))
		r.add("GET", b+"/options", fwOptionsGet(kind))
		r.add("PUT", b+"/options", fwOptionsSet(kind))
		if kind == "node" || kind == "qemu" || kind == "lxc" {
			r.add("GET", b+"/log", fwLogHandler(kind))
		}
		if kind == "node" {
			continue
		}
		r.add("GET", b+"/aliases", fwAliasList(kind))
		r.add("POST", b+"/aliases", fwAliasCreate(kind))
		r.add("GET", b+"/aliases/{name}", fwAliasGet(kind))
		r.add("PUT", b+"/aliases/{name}", fwAliasUpdate(kind))
		r.add("DELETE", b+"/aliases/{name}", fwAliasDelete(kind))
		r.add("GET", b+"/ipset", fwIPSetList(kind))
		r.add("POST", b+"/ipset", fwIPSetCreate(kind))
		r.add("GET", b+"/ipset/{name}", fwIPSetGet(kind))
		r.add("POST", b+"/ipset/{name}", fwEntryAdd(kind))
		r.add("DELETE", b+"/ipset/{name}", fwIPSetDelete(kind))
		r.add("GET", b+"/ipset/{name}/{cidr}", fwEntryGet(kind))
		r.add("PUT", b+"/ipset/{name}/{cidr}", fwEntryUpdate(kind))
		r.add("DELETE", b+"/ipset/{name}/{cidr}", fwEntryDelete(kind))
		r.add("GET", b+"/refs", fwRefs(kind))
	}
}

// seedFirewall gives the lab cluster a small firewall setup.
func (b *builder) seedFirewall() {
	s := b.s
	dc := s.fwConf("cluster")
	dc.Options["enable"] = "1"
	dc.Aliases["office"] = &fwAlias{Name: "office", CIDR: "198.51.100.0/24", Comment: "Office network"}
	dc.Aliases["monitoring"] = &fwAlias{Name: "monitoring", CIDR: "10.10.0.50"}
	dc.IPSets["management"] = &fwIPSet{Name: "management", Comment: "Admin workstations", Entries: []*fwEntry{
		{CIDR: "10.10.0.0/24"}, {CIDR: "office"}, {CIDR: "10.10.0.66", NoMatch: true, Comment: "kiosk"}}}
	dc.Groups["webserver"] = &fwGroup{Name: "webserver", Comment: "Public web servers", Rules: []fwRule{
		{"type": "in", "action": "ACCEPT", "macro": "HTTP", "enable": "1"},
		{"type": "in", "action": "ACCEPT", "macro": "HTTPS", "enable": "1"},
	}}
	dc.Rules = []fwRule{
		{"type": "in", "action": "ACCEPT", "macro": "SSH", "source": "+management", "enable": "1", "comment": "Admin access"},
		{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "9100", "source": "monitoring", "enable": "1", "log": "nolog", "comment": "Node exporter"},
		{"type": "in", "action": "DROP", "proto": "tcp", "dport": "23", "enable": "0", "log": "info"},
	}
	n1 := s.fwConf("node/pve1")
	n1.Rules = []fwRule{{"type": "in", "action": "ACCEPT", "iface": "vmbr1.30", "proto": "tcp", "dport": "6789,3300", "enable": "1", "comment": "Ceph monitors"}}
	n1.Options["enable"] = "1"
	g := s.fwConf("vm/101")
	g.Options["enable"] = "1"
	g.Options["policy_in"] = "DROP"
	g.Aliases["lb"] = &fwAlias{Name: "lb", CIDR: "10.10.20.5", Comment: "Load balancer"}
	g.IPSets["ipfilter-net0"] = &fwIPSet{Name: "ipfilter-net0", Entries: []*fwEntry{{CIDR: "10.10.20.101"}}}
	g.Rules = []fwRule{
		{"type": "group", "action": "webserver", "iface": "net0", "enable": "1"},
		{"type": "in", "action": "ACCEPT", "macro": "SSH", "source": "dc/office", "enable": "1"},
		{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "8080", "source": "lb", "enable": "1", "comment": "Health checks"},
	}
}
