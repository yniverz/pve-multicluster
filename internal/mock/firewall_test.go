package mock

import (
	"strconv"
	"strings"
	"testing"
)

// The cases follow what PVE 9.3.1 answered when probed (see CLAUDE.md, Firewall).
func TestFirewallRules(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	aud := e.login("auditor@pve", AuditorPassword)
	const C = "/cluster/firewall"

	rules := e.mustOK(e.do("GET", C+"/rules", aud, nil)).dataList(t)
	if len(rules) != 3 || rules[0]["macro"] != "SSH" || rules[0]["pos"] != float64(0) || rules[2]["enable"] != float64(0) {
		t.Fatalf("seed rules: %v", rules)
	}
	if rules[1]["ipversion"] != float64(4) {
		t.Fatalf("ipversion from alias: %v", rules[1])
	}
	digest := rules[0]["digest"].(string)
	if r := e.do("POST", C+"/rules", aud, form("type", "in", "action", "ACCEPT")); r.code != 403 {
		t.Fatalf("auditor add: %s", r.raw)
	}
	for _, c := range []struct {
		args  []string
		field string
		msg   string
	}{
		{[]string{"type", "in", "action", "DROP", "macro", "HTTP", "proto", "udp"}, "proto", "parameter 'proto' already define in macro (value = 'tcp')"},
		{[]string{"type", "out", "action", "REJECT", "proto", "tcp", "icmp-type", "echo-request"}, "proto", "missing property - 'icmp-type' requires this property"},
		{[]string{"type", "in", "action", "ACCEPT", "dport", "22"}, "proto", "missing property - 'dport' requires this property"},
		{[]string{"type", "in", "action", "ACCEPT", "proto", "tcp", "dport", "99999"}, "dport", "invalid port '99999'"},
		{[]string{"type", "in", "action", "nope"}, "action", "unknown action 'nope'"},
		{[]string{"type", "in", "action", "ACCEPT", "source", "+nope"}, "source", "no such ipset 'nope'"},
		{[]string{"type", "in", "action", "ACCEPT", "source", "nope"}, "source", "no such alias 'nope'"},
		{[]string{"type", "in", "action", "ACCEPT", "source", "10.0.0.1", "dest", "fd00::1"}, "dest", "detected mixed ipv4/ipv6 addresses in rule"},
		{[]string{"type", "in", "action", "ACCEPT", "source", "10.1.0.0/24,10.2.0.1-10.2.0.9"}, "source", "you can't use a range in a list"},
		{[]string{"type", "in", "action", "ACCEPT", "proto", "nope"}, "proto", "unknown protocol 'nope'"},
		{[]string{"type", "in", "action", "ACCEPT", "proto", "icmp", "icmp-type", "nope"}, "icmp-type", "invalid icmp-type value 'nope'"},
	} {
		r := e.do("POST", C+"/rules", root, form(c.args...))
		if r.code != 400 || !strings.Contains(r.errors()[c.field].(string), c.msg) {
			t.Fatalf("%v: %d %s", c.args, r.code, r.raw)
		}
	}
	// a security group that does not exist is accepted
	e.mustOK(e.do("POST", C+"/rules", root, form("type", "group", "action", "nope", "digest", digest)))
	if r := e.do("POST", C+"/rules", root, form("type", "in", "action", "ACCEPT", "digest", digest)); !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("stale digest: %s", r.raw)
	}
	// new rules go to the top, whatever `pos` says
	e.mustOK(e.do("POST", C+"/rules", root, form("type", "forward", "action", "ACCEPT", "comment", "first", "pos", "2", "source", "dc/office")))
	one := e.mustOK(e.do("GET", C+"/rules/0", aud, nil)).dataMap(t)
	if one["pos"] != "0" || one["comment"] != "first" || one["type"] != "forward" {
		t.Fatalf("get rule 0 (pos is a string): %v", one)
	}
	if r := e.do("GET", C+"/rules/99", aud, nil); r.code != 500 || !strings.Contains(r.raw, "no rule at position 99") {
		t.Fatalf("missing rule: %s", r.raw)
	}
	// moveto counts the target before the move; past the end moves to the end
	e.mustOK(e.do("PUT", C+"/rules/0", root, form("moveto", "3", "comment", "ignored")))
	rules = e.mustOK(e.do("GET", C+"/rules", aud, nil)).dataList(t)
	if rules[2]["comment"] != "first" || rules[0]["action"] != "nope" || rules[1]["macro"] != "SSH" {
		t.Fatalf("after move: %v", rules)
	}
	e.mustOK(e.do("PUT", C+"/rules/2", root, form("moveto", "99")))
	rules = e.mustOK(e.do("GET", C+"/rules", aud, nil)).dataList(t)
	last := len(rules) - 1
	if rules[last]["comment"] != "first" {
		t.Fatalf("move past end: %v", rules)
	}
	e.mustOK(e.do("PUT", C+"/rules/"+strconv.Itoa(last), root, form("delete", "comment,source", "enable", "1")))
	if r := e.mustOK(e.do("GET", C+"/rules/"+strconv.Itoa(last), aud, nil)).dataMap(t); r["comment"] != nil || r["source"] != nil || r["enable"] != float64(1) {
		t.Fatalf("delete keys: %v", r)
	}
	if r := e.do("DELETE", C+"/rules/0?digest=0000", root, nil); !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("delete stale digest: %s", r.raw)
	}

	// guests: no forward rules, iface must be a NIC key, refs resolve guest first
	const G = "/nodes/pve1/qemu/101/firewall"
	if r := e.do("POST", G+"/rules", root, form("type", "forward", "action", "ACCEPT")); !strings.Contains(r.raw, "invalid rule type 'forward' for rule_env 'vm'") {
		t.Fatalf("guest forward: %s", r.raw)
	}
	if r := e.do("POST", G+"/rules", root, form("type", "in", "action", "ACCEPT", "iface", "eth0")); !strings.Contains(r.raw, `regex pattern 'net\\d+'`) {
		t.Fatalf("guest iface: %s", r.raw)
	}
	for _, src := range []string{"lb", "guest/lb", "office", "dc/office", "+guest/ipfilter-net0", "+dc/management", "+management"} {
		e.mustOK(e.do("POST", G+"/rules", root, form("type", "in", "action", "ACCEPT", "source", src)))
	}
	if r := e.do("POST", G+"/rules", root, form("type", "in", "action", "ACCEPT", "source", "+guest/nope")); !strings.Contains(r.raw, "no such ipset 'nope'") {
		t.Fatalf("guest ipset: %s", r.raw)
	}
	refs := e.mustOK(e.do("GET", G+"/refs", aud, nil)).dataList(t)
	if len(refs) != 5 || refs[0]["ref"] != "+management" || refs[0]["scope"] != "dc" || refs[4]["ref"] != "lb" || refs[4]["scope"] != "guest" {
		t.Fatalf("guest refs: %v", refs)
	}
	if r := e.mustOK(e.do("GET", C+"/refs?type=alias", aud, nil)).dataList(t); len(r) != 2 || r[0]["type"] != "alias" {
		t.Fatalf("dc alias refs: %v", r)
	}

	// a removed alias leaves its rules in place, with errors in the list
	e.mustOK(e.do("DELETE", G+"/aliases/lb", root, nil))
	var broken map[string]any
	for _, r := range e.mustOK(e.do("GET", G+"/rules", aud, nil)).dataList(t) {
		if r["comment"] == "Health checks" {
			broken = r
		}
	}
	if broken == nil || broken["errors"].(map[string]any)["source"] != "no such alias 'lb'" {
		t.Fatalf("dangling ref: %v", broken)
	}
}

func TestFirewallObjects(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	aud := e.login("auditor@pve", AuditorPassword)
	const C = "/cluster/firewall"

	// aliases
	for _, c := range []struct{ name, cidr, field, msg string }{
		{"office", "10.0.0.1", "name", "alias 'office' already exists"},
		{"x1", "10.9.0.0/99", "cidr", "Prefix length 99 is longer than IP address (32)"},
		{"9x", "10.9.0.1", "name", "value does not match the regex pattern"},
	} {
		if r := e.do("POST", C+"/aliases", root, form("name", c.name, "cidr", c.cidr)); r.code != 400 || !strings.Contains(r.errors()[c.field].(string), c.msg) {
			t.Fatalf("alias %s: %s", c.name, r.raw)
		}
	}
	if r := e.do("POST", C+"/aliases", root, form("name", "OFFICE", "cidr", "10.0.0.1")); !strings.Contains(r.raw, "alias 'OFFICE' already exists") {
		t.Fatalf("alias names ignore case: %s", r.raw)
	}
	e.mustOK(e.do("POST", C+"/aliases", root, form("name", "v6", "cidr", "fd00::/64", "comment", "c")))
	list := e.mustOK(e.do("GET", C+"/aliases", aud, nil)).dataList(t)
	if len(list) != 3 || list[0]["name"] != "monitoring" || list[2]["ipversion"] != float64(6) || list[2]["digest"] == nil {
		t.Fatalf("aliases: %v", list)
	}
	e.mustOK(e.do("PUT", C+"/aliases/v6", root, form("rename", "v6b", "cidr", "fd00::1", "digest", list[0]["digest"].(string))))
	if a := e.mustOK(e.do("GET", C+"/aliases/v6b", aud, nil)).dataMap(t); a["cidr"] != "fd00::1" || a["comment"] != "c" {
		t.Fatalf("renamed alias: %v", a)
	}
	if r := e.do("PUT", C+"/aliases/v6b", root, form("cidr", "fd00::2", "digest", "abc")); !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("alias digest: %s", r.raw)
	}

	// IP sets and entries
	e.mustOK(e.do("POST", C+"/ipset", root, form("name", "probe", "comment", "p")))
	if r := e.do("POST", C+"/ipset", root, form("name", "probe")); !strings.Contains(r.raw, "IPSet 'probe' already exists") {
		t.Fatalf("ipset dup: %s", r.raw)
	}
	if r := e.do("POST", C+"/ipset", root, form("name", "xy", "rename", "nope")); !strings.Contains(r.raw, "IPSet 'nope' does not exist") {
		t.Fatalf("ipset rename missing: %s", r.raw)
	}
	e.mustOK(e.do("POST", C+"/ipset/probe", root, form("cidr", "10.8.0.0/16", "comment", "e1")))
	e.mustOK(e.do("POST", C+"/ipset/probe", root, form("cidr", "office")))
	e.mustOK(e.do("POST", C+"/ipset/probe", root, form("cidr", "10.8.1.0/24", "nomatch", "1")))
	if r := e.do("POST", C+"/ipset/probe", root, form("cidr", "10.8.0.0/16")); !strings.Contains(r.raw, "address '10.8.0.0/16' already exists") {
		t.Fatalf("entry dup: %s", r.raw)
	}
	if r := e.do("POST", C+"/ipset/probe", root, form("cidr", "nope-alias")); r.code != 500 || !strings.Contains(r.raw, "no such alias 'nope-alias'") {
		t.Fatalf("entry alias: %s", r.raw)
	}
	entries := e.mustOK(e.do("GET", C+"/ipset/probe", aud, nil)).dataList(t)
	if len(entries) != 3 || entries[1]["nomatch"] != float64(1) {
		t.Fatalf("entries: %v", entries)
	}
	e.mustOK(e.do("PUT", C+"/ipset/probe/10.8.0.0%2F16", root, form("comment", "e2", "nomatch", "1")))
	if en := e.mustOK(e.do("GET", C+"/ipset/probe/10.8.0.0%2F16", aud, nil)).dataMap(t); en["comment"] != "e2" || en["nomatch"] != float64(1) {
		t.Fatalf("entry edit: %v", en)
	}
	if r := e.do("GET", C+"/ipset/probe/10.7.0.0%2F16", aud, nil); !strings.Contains(r.raw, "no such IP/Network") {
		t.Fatalf("entry missing: %s", r.raw)
	}
	e.mustOK(e.do("POST", C+"/ipset", root, form("name", "probe2", "rename", "probe", "comment", "renamed")))
	if r := e.do("DELETE", C+"/ipset/probe2", root, nil); !strings.Contains(r.raw, "IPSet 'probe2' is not empty") {
		t.Fatalf("ipset delete: %s", r.raw)
	}
	e.mustOK(e.do("DELETE", C+"/ipset/probe2?force=1", root, nil))

	// security groups
	if r := e.do("POST", C+"/groups", root, form("group", "webserver")); !strings.Contains(r.raw, "Security group 'webserver' already exists") {
		t.Fatalf("group dup: %s", r.raw)
	}
	if r := e.do("POST", C+"/groups", root, form("group", "abcdefghijklmnopqrs")); !strings.Contains(r.raw, "value may only be 18 characters long") {
		t.Fatalf("group long: %s", r.raw)
	}
	e.mustOK(e.do("POST", C+"/groups", root, form("group", "probe")))
	e.mustOK(e.do("POST", C+"/groups/probe", root, form("type", "forward", "action", "ACCEPT", "proto", "tcp", "dport", "80")))
	if r := e.do("POST", C+"/groups/probe", root, form("type", "group", "action", "probe")); !strings.Contains(r.raw, "invalid rule type 'group' for rule_env 'group'") {
		t.Fatalf("group in group: %s", r.raw)
	}
	e.mustOK(e.do("POST", C+"/groups", root, form("group", "probe2", "rename", "probe", "comment", "r")))
	if g := e.mustOK(e.do("GET", C+"/groups/probe2", aud, nil)).dataList(t); len(g) != 1 || g[0]["dport"] != "80" {
		t.Fatalf("group rules: %v", g)
	}
	if r := e.do("DELETE", C+"/groups/probe2", root, nil); !strings.Contains(r.raw, "Security group 'probe2' is not empty") {
		t.Fatalf("group delete: %s", r.raw)
	}
	e.mustOK(e.do("DELETE", C+"/groups/probe2/0", root, nil))
	e.mustOK(e.do("DELETE", C+"/groups/probe2", root, nil))
	if g := e.mustOK(e.do("GET", C+"/groups", aud, nil)).dataList(t); len(g) != 1 || g[0]["group"] != "webserver" {
		t.Fatalf("groups: %v", g)
	}
}

func TestFirewallOptionsAndLog(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	aud := e.login("auditor@pve", AuditorPassword)

	e.mustOK(e.do("PUT", "/cluster/firewall/options", root, form("ebtables", "0", "policy_in", "ACCEPT", "log_ratelimit", "enable=1,rate=2/second,burst=7")))
	o := e.mustOK(e.do("GET", "/cluster/firewall/options", aud, nil)).dataMap(t)
	if o["ebtables"] != float64(0) || o["enable"] != float64(1) || o["log_ratelimit"] != "enable=1,rate=2/second,burst=7" {
		t.Fatalf("dc options: %v", o)
	}
	if r := e.do("PUT", "/cluster/firewall/options", root, form("log_ratelimit", "rate=fast")); r.code != 400 || !strings.Contains(r.errors()["log_ratelimit"].(string), "log_ratelimit.rate: value does not match the regex pattern") {
		t.Fatalf("bad rate: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/cluster/firewall/options", root, form("delete", "ebtables,policy_in,log_ratelimit")))
	if o := e.mustOK(e.do("GET", "/cluster/firewall/options", aud, nil)).dataMap(t); len(o) != 2 {
		t.Fatalf("after delete: %v", o)
	}
	if r := e.do("PUT", "/nodes/pve2/firewall/options", root, form("nf_conntrack_max", "1")); !strings.Contains(r.raw, "value must have a minimum value of 32768") {
		t.Fatalf("conntrack max: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/nodes/pve2/firewall/options", root, form("nosmurfs", "0", "nf_conntrack_helpers", "ftp,irc", "log_level_forward", "debug")))
	if o := e.mustOK(e.do("GET", "/nodes/pve2/firewall/options", aud, nil)).dataMap(t); o["nosmurfs"] != float64(0) || o["nf_conntrack_helpers"] != "ftp,irc" {
		t.Fatalf("node options: %v", o)
	}
	if o := e.mustOK(e.do("GET", "/nodes/pve1/lxc/200/firewall/options", aud, nil)).dataMap(t); o["digest"] != "da39a3ee5e6b4b0d3255bfef95601890afd80709" {
		t.Fatalf("empty guest options digest: %v", o)
	}

	// logs: the node with an enabled firewall has drops; an unused guest says "no content"
	r := e.mustOK(e.do("GET", "/nodes/pve1/firewall/log?limit=5", root, nil))
	lines := r.dataList(t)
	if len(lines) != 5 || lines[0]["n"] != float64(1) || !strings.Contains(lines[0]["t"].(string), "starting pvefw logger") || num64(r.body["total"]) < 10 {
		t.Fatalf("node log: %v", r.raw)
	}
	if l := e.mustOK(e.do("GET", "/nodes/pve1/lxc/200/firewall/log", root, nil)).dataList(t); len(l) != 1 || l[0]["t"] != "no content" {
		t.Fatalf("guest log: %v", l)
	}
	if l := e.mustOK(e.do("GET", "/nodes/pve1/firewall/log?since=1&until=2", root, nil)).dataList(t); l[0]["t"] != "no content" {
		t.Fatalf("log range: %v", l)
	}
	macros := e.mustOK(e.do("GET", "/cluster/firewall/macros", aud, nil)).dataList(t)
	if len(macros) < 10 || macros[0]["macro"] == nil || macros[0]["descr"] == nil {
		t.Fatalf("macros: %v", macros)
	}
}
