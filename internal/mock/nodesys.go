package mock

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // time zones for /nodes/{node}/time on hosts without zoneinfo
)

// Node system panels with the shapes of PVE 9.3.1: DNS, /etc/hosts, time zone, services, the
// systemd journal (text lines, and structured records on 9.3+), the legacy syslog and the API
// access log with its statistics (9.3+).
//
// Observed on 9.3.1: PUT dns replaces the whole set (a server left out is removed) and needs
// `search` (several domains separated by spaces); hosts and node config answer a wrong digest
// with 500 "detected modified configuration"; an unknown time zone is 400 {timezone: "No such
// timezone"}. Service actions run tasks srvstart/srvstop/srvrestart/srvreload with the service as
// ID. Structured journal pages start and end with {"ty":"cursor"}, carry {"ty":"host"} once and
// {"ty":"reboot","t":µs} where a new boot begins; with `units`/`identifiers` the lists come first.
// With a start cursor and nothing new, both cursor records repeat it.

type nodeSys struct {
	DNS     map[string]string
	Hosts   string
	TZ      string
	Svc     map[string]*svcState
	Journal []jEntry // entries the mock added (service actions)
}

type svcState struct {
	Name, Desc, UnitState, State, Active string
}

// jEntry is one journal entry. T is in microseconds.
type jEntry struct {
	T    int64
	ID   string
	PID  int
	Unit string
	Msg  string
	P    int
	Boot int
}

var defaultServices = []struct{ name, desc, unit string }{
	{"chrony", "chrony, an NTP client/server", "enabled"},
	{"corosync", "Corosync Cluster Engine", "enabled"},
	{"cron", "Regular background program processing daemon", "enabled"},
	{"ksmtuned", "Kernel Samepage Merging (KSM) Tuning Daemon", "enabled"},
	{"lxcfs", "FUSE filesystem for LXC", "enabled"},
	{"postfix", "Postfix Mail Transport Agent (main/default instance)", "enabled"},
	{"proxmox-firewall", "Proxmox nftables firewall", "enabled"},
	{"pve-cluster", "The Proxmox VE cluster filesystem", "enabled"},
	{"pve-firewall", "Proxmox VE firewall", "enabled"},
	{"pve-ha-crm", "PVE Cluster HA Resource Manager Daemon", "enabled"},
	{"pve-ha-lrm", "PVE Local HA Resource Manager Daemon", "enabled"},
	{"pve-lxc-syscalld", "Proxmox VE LXC Syscall Daemon", "enabled"},
	{"pve-notify-worker", "Proxmox VE notification worker", "enabled"},
	{"pvedaemon", "PVE API Daemon", "enabled"},
	{"pvefw-logger", "Proxmox VE firewall logger", "enabled"},
	{"pveproxy", "PVE API Proxy Server", "enabled"},
	{"pvescheduler", "Proxmox VE scheduler", "enabled"},
	{"pvestatd", "PVE Status Daemon", "enabled"},
	{"qmeventd", "PVE Qemu Event Daemon", "enabled"},
	{"spiceproxy", "PVE SPICE Proxy Server", "enabled"},
	{"sshd", "OpenBSD Secure Shell server", "enabled"},
	{"syslog", "syslog.service", "not-found"},
	{"systemd-journald", "Journal Service", "static"},
	{"systemd-timesyncd", "systemd-timesyncd.service", "not-found"},
}

func (s *Server) sysOf(n *node) *nodeSys {
	if s.st.nodeSys == nil {
		s.st.nodeSys = map[string]*nodeSys{}
	}
	if ns := s.st.nodeSys[n.Name]; ns != nil {
		return ns
	}
	oct := strings.Split(n.IP, ".")
	gw := n.IP
	if len(oct) == 4 {
		gw = strings.Join(oct[:3], ".") + ".1"
	}
	var hosts strings.Builder
	hosts.WriteString("127.0.0.1 localhost.localdomain localhost\n")
	fmt.Fprintf(&hosts, "%s %s.lab.example %s\n", n.IP, n.Name, n.Name)
	hosts.WriteString("\n# IPv6\n::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n")
	ns := &nodeSys{
		DNS:   map[string]string{"search": "lab.example", "dns1": gw},
		Hosts: hosts.String(),
		TZ:    "Europe/Berlin",
		Svc:   map[string]*svcState{},
	}
	for _, d := range defaultServices {
		st := &svcState{Name: d.name, Desc: d.desc, UnitState: d.unit, State: "running", Active: "active"}
		if d.unit == "not-found" {
			st.State, st.Active = "dead", "inactive"
		}
		if d.name == "corosync" && s.st.clusterName == "" {
			st.State, st.Active = "dead", "inactive"
		}
		ns.Svc[d.name] = st
	}
	s.st.nodeSys[n.Name] = ns
	return ns
}

func (c *ctx) sysNode(priv string) (*node, *nodeSys, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, nil, err
	}
	if err := c.require("/nodes/"+n.Name, priv); err != nil {
		return nil, nil, err
	}
	return n, c.s.sysOf(n), nil
}

// --- DNS, hosts, time ---

func handleNodeDNSGet(c *ctx) (any, *apiError) {
	_, ns, err := c.sysNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for k, v := range ns.DNS {
		out[k] = v
	}
	return out, nil
}

func handleNodeDNSPut(c *ctx) (any, *apiError) {
	_, ns, err := c.sysNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	search := strings.TrimSpace(c.str("search"))
	if search == "" {
		return nil, paramErr1("search", "property is missing and it is not optional")
	}
	next := map[string]string{"search": search}
	errs := map[string]string{}
	for _, k := range []string{"dns1", "dns2", "dns3"} {
		v := strings.TrimSpace(c.str(k))
		if v == "" {
			continue
		}
		if net.ParseIP(v) == nil {
			errs[k] = "invalid format - value does not look like a valid IP address\n"
			continue
		}
		next[k] = v
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	ns.DNS = next
	return nil, nil
}

func hostsDigest(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func handleNodeHostsGet(c *ctx) (any, *apiError) {
	_, ns, err := c.sysNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": ns.Hosts, "digest": hostsDigest(ns.Hosts)}, nil
}

func handleNodeHostsPost(c *ctx) (any, *apiError) {
	_, ns, err := c.sysNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	if !c.has("data") {
		return nil, paramErr1("data", "property is missing and it is not optional")
	}
	if d := c.str("digest"); d != "" && d != hostsDigest(ns.Hosts) {
		return nil, internalErr("detected modified configuration - file changed by other user? Try again.")
	}
	ns.Hosts = c.str("data")
	return nil, nil
}

func (s *Server) nodeLoc(ns *nodeSys) *time.Location {
	if l, err := time.LoadLocation(ns.TZ); err == nil {
		return l
	}
	return time.UTC
}

func handleNodeTimeGet(c *ctx) (any, *apiError) {
	_, ns, err := c.sysNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	now := c.s.clock.Now().In(c.s.nodeLoc(ns))
	_, off := now.Zone()
	return map[string]any{"timezone": ns.TZ, "time": now.Unix(), "localtime": now.Unix() + int64(off)}, nil
}

func handleNodeTimePut(c *ctx) (any, *apiError) {
	_, ns, err := c.sysNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	tz := c.str("timezone")
	if tz == "" {
		return nil, paramErr1("timezone", "property is missing and it is not optional")
	}
	if _, e := time.LoadLocation(tz); e != nil || tz == "Local" {
		return nil, paramErr1("timezone", "No such timezone")
	}
	ns.TZ = tz
	return nil, nil
}

// --- services ---

func svcJSON(st *svcState) map[string]any {
	return map[string]any{
		"service": st.Name, "name": st.Name, "desc": st.Desc, "state": st.State,
		"active-state": st.Active, "unit-state": st.UnitState,
	}
}

func handleNodeServices(c *ctx) (any, *apiError) {
	_, ns, err := c.sysNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, d := range defaultServices {
		out = append(out, svcJSON(ns.Svc[d.name]))
	}
	return out, nil
}

func (c *ctx) service(priv string) (*node, *nodeSys, *svcState, *apiError) {
	n, ns, err := c.sysNode(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	st := ns.Svc[c.vars["service"]]
	if st == nil {
		names := make([]string, 0, len(defaultServices))
		for _, d := range defaultServices {
			names = append(names, d.name)
		}
		return nil, nil, nil, paramErr1("service", fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", c.vars["service"], strings.Join(names, ", ")))
	}
	return n, ns, st, nil
}

func handleNodeServiceIndex(c *ctx) (any, *apiError) {
	if _, _, _, err := c.service("Sys.Audit"); err != nil {
		return nil, err
	}
	return []map[string]any{{"subdir": "state"}, {"subdir": "start"}, {"subdir": "stop"}, {"subdir": "restart"}, {"subdir": "reload"}}, nil
}

func handleNodeServiceState(c *ctx) (any, *apiError) {
	_, _, st, err := c.service("Sys.Audit")
	if err != nil {
		return nil, err
	}
	return svcJSON(st), nil
}

func handleNodeServiceAction(action string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, ns, st, err := c.service("Sys.Modify")
		if err != nil {
			return nil, err
		}
		s := c.s
		t := s.startTask(n.Name, "srv"+action, st.Name, c.who.UserID, time.Second, nil, func() string {
			if st.UnitState == "not-found" {
				return fmt.Sprintf("command 'systemctl %s %s' failed: exit code 5", action, st.Name)
			}
			unit := st.Name + ".service"
			now := s.clock.Now()
			add := func(d time.Duration, msg string) {
				ns.Journal = append(ns.Journal, jEntry{T: now.Add(d).UnixMicro(), ID: "systemd", PID: 1, Unit: unit, Msg: msg, P: 6, Boot: 1})
			}
			switch action {
			case "start":
				add(0, "Starting "+unit+" - "+st.Desc+"...")
				add(time.Millisecond, "Started "+unit+" - "+st.Desc+".")
				st.State, st.Active = "running", "active"
			case "stop":
				add(0, "Stopping "+unit+" - "+st.Desc+"...")
				add(time.Millisecond, unit+": Deactivated successfully.")
				add(2*time.Millisecond, "Stopped "+unit+" - "+st.Desc+".")
				st.State, st.Active = "dead", "inactive"
			case "restart":
				add(0, "Stopping "+unit+" - "+st.Desc+"...")
				add(time.Millisecond, "Stopped "+unit+" - "+st.Desc+".")
				add(2*time.Millisecond, "Starting "+unit+" - "+st.Desc+"...")
				add(3*time.Millisecond, "Started "+unit+" - "+st.Desc+".")
				st.State, st.Active = "running", "active"
			case "reload":
				if st.State != "running" {
					return fmt.Sprintf("command 'systemctl reload %s' failed: exit code 1", st.Name)
				}
				add(0, "Reloading "+unit+" - "+st.Desc+"...")
				add(time.Millisecond, "Reloaded "+unit+" - "+st.Desc+".")
			}
			return "OK"
		})
		return t.UPID, nil
	}
}

// --- journal ---

// periodic journal lines, one every journalStep from boot on (only the last journalKeep are kept).
var journalCycle = []struct {
	id, unit string
	p        int
	msg      string
}{
	{"pvestatd", "pvestatd.service", 6, "status update time (0.412 seconds)"},
	{"pveproxy", "pveproxy.service", 6, "worker 4120 finished"},
	{"pveproxy", "pveproxy.service", 6, "starting 1 worker(s)"},
	{"CRON", "cron.service", 6, "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"},
	{"pmxcfs", "pve-cluster.service", 6, "[status] notice: received log"},
	{"chronyd", "chrony.service", 6, "Selected source 192.0.2.123 (2.debian.pool.ntp.org)"},
	{"postfix/qmgr", "postfix.service", 4, "warning: private/smtp socket: malformed response"},
	{"pvedaemon", "pvedaemon.service", 6, "<root@pam> successful auth for user 'root@pam'"},
	{"kernel", "", 4, "perf: interrupt took too long (2504 > 2500), lowering kernel.perf_event_max_sample_rate to 79750"},
	{"pvestatd", "pvestatd.service", 6, "status update time (0.398 seconds)"},
	{"pve-ha-lrm", "pve-ha-lrm.service", 3, "unable to read lrm status of a removed resource"},
	{"sshd-session", "ssh.service", 5, "Accepted publickey for root from 192.0.2.50 port 51234 ssh2: ED25519"},
	{"smartd", "smartmontools.service", 2, "Device: /dev/sdb [SAT], 8 Currently unreadable (pending) sectors"},
	{"pvescheduler", "pvescheduler.service", 6, "starting server"},
}

const (
	journalStep = 20 * time.Second
	journalKeep = 6 * time.Hour
)

func pidOf(id string) int {
	h := 0
	for _, r := range id {
		h = h*31 + int(r)
	}
	if h < 0 {
		h = -h
	}
	return 700 + h%3000
}

// journal returns the node's journal up to now, oldest first: the end of the previous boot, the
// boot messages, periodic lines (the last journalKeep), cluster-log entries of the node and the
// mock's own entries.
func (s *Server) journal(n *node, ns *nodeSys) []jEntry {
	now := s.clock.Now()
	boot := n.BootTime
	prev := boot.Add(-3 * time.Hour)
	var out []jEntry
	add := func(t time.Time, id, unit string, p, b int, msg string) {
		out = append(out, jEntry{T: t.UnixMicro(), ID: id, PID: pidOf(id), Unit: unit, Msg: msg, P: p, Boot: b})
	}
	// previous boot
	add(prev, "kernel", "", 5, 0, "Linux version 6.14.8-2-pve (build@proxmox) #1 SMP PREEMPT_DYNAMIC PMX 6.14.8-2")
	add(prev.Add(2*time.Second), "systemd", "pveproxy.service", 6, 0, "Started pveproxy.service - PVE API Proxy Server.")
	add(boot.Add(-40*time.Second), "systemd-logind", "systemd-logind.service", 6, 0, "The system will reboot now!")
	add(boot.Add(-30*time.Second), "systemd", "pveproxy.service", 6, 0, "Stopping pveproxy.service - PVE API Proxy Server...")
	add(boot.Add(-20*time.Second), "systemd-shutdown", "", 6, 0, "Syncing filesystems and block devices.")
	// this boot
	add(boot, "kernel", "", 5, 1, "Linux version 6.17.2-1-pve (build@proxmox) #1 SMP PREEMPT_DYNAMIC PMX 6.17.2-1")
	add(boot.Add(time.Millisecond), "kernel", "", 6, 1, "Command line: BOOT_IMAGE=/boot/vmlinuz-6.17.2-1-pve root=/dev/mapper/pve-root ro quiet")
	add(boot.Add(2*time.Millisecond), "kernel", "", 4, 1, "ACPI: SPCR: Unexpected SPCR Access Width. Defaulting to byte size")
	for i, d := range defaultServices {
		if d.unit == "not-found" {
			continue
		}
		unit := d.name + ".service"
		add(boot.Add(5*time.Second+time.Duration(i)*100*time.Millisecond), "systemd", unit, 6, 1, "Started "+unit+" - "+d.desc+".")
	}
	from := boot.Add(time.Minute)
	if lim := now.Add(-journalKeep); lim.After(from) {
		k := int64(lim.Sub(from)/journalStep) + 1
		from = from.Add(time.Duration(k) * journalStep)
	}
	for t := from; !t.After(now); t = t.Add(journalStep) {
		k := int(t.Sub(boot.Add(time.Minute)) / journalStep)
		e := journalCycle[k%len(journalCycle)]
		add(t, e.id, e.unit, e.p, 1, e.msg)
	}
	for _, l := range s.st.clusterLog {
		if l.Node != n.Name || l.Time*1_000_000 < boot.UnixMicro() {
			continue
		}
		out = append(out, jEntry{T: l.Time*1_000_000 + int64(l.UID%1000)*1000 + 500, ID: l.Tag, PID: l.PID, Unit: l.Tag + ".service", Msg: l.Msg, P: l.Pri, Boot: 1})
	}
	out = append(out, s.cephBootJournal(n, boot)...)
	out = append(out, ns.Journal...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out
}

func journalCursor(n *node, t int64) string {
	return fmt.Sprintf("s=%016x;t=%x", n.ID, t)
}

var cursorTRe = regexp.MustCompile(`(?:^|;)t=([0-9a-f]+)(?:;|$)`)

func parseCursor(name, v string) (int64, *apiError) {
	m := cursorTRe.FindStringSubmatch(v)
	if m == nil {
		return 0, internalErr("Failed to seek to cursor: Invalid argument")
	}
	t, err := strconv.ParseInt(m[1], 16, 64)
	if err != nil {
		return 0, internalErr("Failed to seek to cursor: Invalid argument")
	}
	_ = name
	return t, nil
}

var priorityRe = regexp.MustCompile(`^([0-7])(?:\.\.([0-7]))?$`)

// globRe turns a journalctl identifier glob into a regular expression.
func globRe(g string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(g); i++ {
		switch ch := g[i]; ch {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			j := strings.IndexByte(g[i:], ']')
			if j < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := g[i+1 : i+j]
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			b.WriteString("[" + class + "]")
			i += j
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return regexp.MustCompile(`^$`)
	}
	return re
}

func journalLine(n *node, loc *time.Location, e jEntry) string {
	t := time.UnixMicro(e.T).In(loc).Format("Jan 02 15:04:05")
	if e.ID == "kernel" {
		return fmt.Sprintf("%s %s kernel: %s", t, n.Name, e.Msg)
	}
	return fmt.Sprintf("%s %s %s[%d]: %s", t, n.Name, e.ID, e.PID, e.Msg)
}

func handleNodeJournal(c *ctx) (any, *apiError) {
	n, ns, err := c.sysNode("Sys.Syslog")
	if err != nil {
		return nil, err
	}
	s := c.s
	v93 := s.atLeast("9.3")
	structured := false
	if v93 {
		var e *apiError
		if structured, e = c.boolParam("structured"); e != nil {
			return nil, e
		}
	}
	all := s.journal(n, ns)

	// filters
	keep := func(e jEntry) bool { return true }
	if v93 {
		var lo, hi = 0, 7
		if p := c.str("priority"); p != "" {
			m := priorityRe.FindStringSubmatch(p)
			if m == nil {
				return nil, paramErr1("priority", "value does not match the regex pattern")
			}
			hi, _ = strconv.Atoi(m[1])
			if m[2] != "" {
				lo = hi
				hi, _ = strconv.Atoi(m[2])
			}
		}
		var idRe *regexp.Regexp
		if g := c.str("service"); g != "" {
			idRe = globRe(g)
		}
		unit := c.str("unit")
		if unit != "" && !strings.Contains(unit, ".") {
			unit += ".service"
		}
		kernel, e := c.boolParam("kernel")
		if e != nil {
			return nil, e
		}
		keep = func(e jEntry) bool {
			return e.P >= lo && e.P <= hi && (idRe == nil || idRe.MatchString(e.ID)) &&
				(unit == "" || e.Unit == unit) && (!kernel || e.ID == "kernel")
		}
	}
	var startT, endT int64 = -1, -1
	if v := c.str("startcursor"); v != "" {
		if startT, err = parseCursor("startcursor", v); err != nil {
			return nil, err
		}
	}
	if v := c.str("endcursor"); v != "" {
		if endT, err = parseCursor("endcursor", v); err != nil {
			return nil, err
		}
	}
	since, e := c.intParam("since", -1)
	if e != nil {
		return nil, e
	}
	until, e := c.intParam("until", -1)
	if e != nil {
		return nil, e
	}
	last, e := c.intParam("lastentries", -1)
	if e != nil {
		return nil, e
	}
	var sel, matched []jEntry
	idSet, unitSet := map[string]bool{}, map[string]bool{}
	for _, x := range all {
		if startT >= 0 && x.T <= startT || endT >= 0 && x.T >= endT {
			continue
		}
		if since >= 0 && x.T < int64(since)*1_000_000 || until >= 0 && x.T > int64(until)*1_000_000+999_999 {
			continue
		}
		idSet[x.ID] = true
		if x.Unit != "" {
			unitSet[x.Unit] = true
		}
		matched = append(matched, x)
	}
	for _, x := range matched {
		if keep(x) {
			sel = append(sel, x)
		}
	}
	if last >= 0 && len(sel) > last {
		sel = sel[len(sel)-last:]
	}

	loc := s.nodeLoc(ns)
	var first, end string
	switch {
	case len(sel) > 0:
		first, end = journalCursor(n, sel[0].T), journalCursor(n, sel[len(sel)-1].T)
	case c.str("startcursor") != "":
		first, end = c.str("startcursor"), c.str("startcursor")
	default:
		first = journalCursor(n, s.clock.Now().UnixMicro())
	}
	if !structured {
		out := []string{first}
		prevBoot := -1
		for _, x := range sel {
			if prevBoot >= 0 && x.Boot != prevBoot {
				out = append(out, fmt.Sprintf("-- Boot %032x --", x.Boot+n.ID*16))
			}
			prevBoot = x.Boot
			out = append(out, journalLine(n, loc, x))
		}
		if end != "" {
			out = append(out, end)
		}
		return out, nil
	}
	var out []any
	if b, _ := c.boolParam("identifiers"); b {
		out = append(out, map[string]any{"ty": "identifiers", "ids": sortedKeys(idSet)})
	}
	if b, _ := c.boolParam("units"); b {
		out = append(out, map[string]any{"ty": "units", "names": sortedKeys(unitSet)})
	}
	out = append(out, map[string]any{"ty": "cursor", "c": first})
	if len(sel) > 0 {
		out = append(out, map[string]any{"ty": "host", "h": n.Name})
	}
	prevBoot := -1
	for _, x := range sel {
		if prevBoot >= 0 && x.Boot != prevBoot {
			out = append(out, map[string]any{"ty": "reboot", "t": x.T})
		}
		prevBoot = x.Boot
		m := map[string]any{"t": x.T, "id": x.ID, "msg": x.Msg, "p": x.P}
		if x.ID != "kernel" {
			m["pid"] = x.PID
		}
		out = append(out, m)
	}
	if end != "" {
		out = append(out, map[string]any{"ty": "cursor", "c": end})
	}
	return out, nil
}

var syslogTimeRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}( \d{2}:\d{2}(:\d{2})?)?$`)

// handleNodeSyslog: the legacy view, oldest first, numbered from start+1, `total` counts all.
func handleNodeSyslog(c *ctx) (any, *apiError) {
	n, ns, err := c.sysNode("Sys.Syslog")
	if err != nil {
		return nil, err
	}
	loc := c.s.nodeLoc(ns)
	parse := func(name string) (int64, *apiError) {
		v := c.str(name)
		if v == "" {
			return -1, nil
		}
		if !syslogTimeRe.MatchString(v) {
			return 0, paramErr1(name, "value does not match the regex pattern")
		}
		for _, f := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02"} {
			if t, e := time.ParseInLocation(f, v, loc); e == nil {
				return t.UnixMicro(), nil
			}
		}
		return 0, paramErr1(name, "invalid date")
	}
	since, err := parse("since")
	if err != nil {
		return nil, err
	}
	until, err := parse("until")
	if err != nil {
		return nil, err
	}
	start, err := c.intParam("start", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.intParam("limit", 50)
	if err != nil {
		return nil, err
	}
	unit := c.str("service")
	if unit != "" && !strings.Contains(unit, ".") {
		unit += ".service"
	}
	var lines []string
	for _, x := range c.s.journal(n, ns) {
		if since >= 0 && x.T < since || until >= 0 && x.T > until || unit != "" && x.Unit != unit {
			continue
		}
		lines = append(lines, journalLine(n, loc, x))
	}
	total := len(lines)
	c.total = &total
	out := []map[string]any{}
	for i := start; i < len(lines) && (limit <= 0 || i < start+limit); i++ {
		out = append(out, map[string]any{"n": i + 1, "t": lines[i]})
	}
	if len(out) == 0 {
		out = append(out, map[string]any{"n": start + 1, "t": "no content"})
	}
	return out, nil
}

// --- API access log ---

type accessRec struct {
	Seq     int
	T       int64
	Method  string
	URI     string
	Client  string
	AuthID  string
	Status  int
	Size    int
	Version string
}

const accessKeep = 20000

// logAccess appends a request to the access log (caller holds no lock).
func (s *Server) logAccess(rec accessRec) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.accessSeq++
	rec.Seq = s.st.accessSeq
	rec.T = s.clock.Now().Unix()
	s.st.access = append(s.st.access, rec)
	if len(s.st.access) > accessKeep {
		s.st.access = append([]accessRec(nil), s.st.access[len(s.st.access)-accessKeep:]...)
	}
}

var (
	upidSegRe = regexp.MustCompile(`^UPID:`)
	numSegRe  = regexp.MustCompile(`^\d+$`)
)

// pathGroup replaces the parts of an API path that name objects with placeholders.
func pathGroup(uri string) string {
	p, _, _ := strings.Cut(uri, "?")
	segs := strings.Split(p, "/")
	for i := 1; i < len(segs); i++ {
		prev := segs[i-1]
		switch {
		case prev == "nodes":
			segs[i] = "{node}"
		case (prev == "qemu" || prev == "lxc") && numSegRe.MatchString(segs[i]):
			segs[i] = "{id}"
		case prev == "tasks" && upidSegRe.MatchString(segs[i]):
			segs[i] = "{upid}"
		case prev == "storage" && i >= 2 && segs[i-2] == "{node}":
			segs[i] = "{storage}"
		case (prev == "tfa" || prev == "users") && strings.Contains(segs[i], "@"):
			segs[i] = "{userid}"
		}
	}
	return strings.Join(segs, "/")
}

func redactQuery(uri string) string {
	p, q, ok := strings.Cut(uri, "?")
	if !ok {
		return uri
	}
	parts := strings.Split(q, "&")
	for i, kv := range parts {
		k, _, _ := strings.Cut(kv, "=")
		parts[i] = k + "=[REDACTED]"
	}
	return p + "?" + strings.Join(parts, "&")
}

type accessFilter struct {
	since, until       int64
	authID             string
	exact              bool
	client, method     string
	path, group        string
	minStatus, maxStat int
	search             string
}

func (c *ctx) accessFilter(defSince int64) (accessFilter, *apiError) {
	f := accessFilter{since: -1, until: -1, minStatus: -1, maxStat: -1}
	for _, p := range []struct {
		name string
		dst  *int64
		def  int64
	}{{"since", &f.since, defSince}, {"until", &f.until, -1}} {
		v, err := c.intParam(p.name, int(p.def))
		if err != nil {
			return f, err
		}
		*p.dst = int64(v)
	}
	var err *apiError
	if f.minStatus, err = c.intParam("min-status", -1); err != nil {
		return f, err
	}
	if f.maxStat, err = c.intParam("max-status", -1); err != nil {
		return f, err
	}
	if f.exact, err = c.boolParam("auth-id-exact"); err != nil {
		return f, err
	}
	f.authID, f.client, f.method = c.str("auth-id"), c.str("client"), c.str("method")
	f.path, f.group, f.search = c.str("path"), c.str("path-group"), strings.ToLower(c.str("search"))
	if f.client != "" && net.ParseIP(f.client) == nil {
		return f, paramErr1("client", "invalid format - value does not look like a valid IP address\n")
	}
	return f, nil
}

func (f accessFilter) match(r accessRec) bool {
	if f.since >= 0 && r.T < f.since || f.until >= 0 && r.T > f.until {
		return false
	}
	if f.authID != "" {
		if f.exact {
			if f.authID == "-" && r.AuthID != "" || f.authID != "-" && r.AuthID != f.authID {
				return false
			}
		} else if !strings.Contains(strings.ToLower(r.AuthID), strings.ToLower(f.authID)) {
			return false
		}
	}
	if f.client != "" && r.Client != f.client || f.method != "" && r.Method != f.method {
		return false
	}
	path, _, _ := strings.Cut(r.URI, "?")
	if f.path != "" && !strings.Contains(path, f.path) || f.group != "" && pathGroup(r.URI) != f.group {
		return false
	}
	if f.minStatus >= 0 && r.Status < f.minStatus || f.maxStat >= 0 && r.Status > f.maxStat {
		return false
	}
	if f.search != "" && !strings.Contains(strings.ToLower(r.Client+" "+r.AuthID+" "+path), f.search) {
		return false
	}
	return true
}

func accessCursor(seq int) string { return fmt.Sprintf("1.%d", seq) }

func parseAccessCursor(name, v string) (int, *apiError) {
	_, num, ok := strings.Cut(v, ".")
	n, err := strconv.Atoi(num)
	if !ok || err != nil {
		return 0, paramErr1(name, "invalid cursor")
	}
	return n, nil
}

func handleAccessLog(c *ctx) (any, *apiError) {
	if !c.s.atLeast("9.3") {
		return nil, notImplemented(c.method, c.path)
	}
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Syslog"); err != nil {
		return nil, err
	}
	f, err := c.accessFilter(-1)
	if err != nil {
		return nil, err
	}
	limit, err := c.intParam("limit", 500)
	if err != nil {
		return nil, err
	}
	if c.has("cursor") && c.has("after") {
		return nil, paramErr1("after", "cannot be combined with 'cursor'")
	}
	log := c.s.st.access
	hi, lo := len(log)-1, 0 // indexes to scan, newest first
	var cursored bool
	if v := c.str("cursor"); v != "" {
		seq, err := parseAccessCursor("cursor", v)
		if err != nil {
			return nil, err
		}
		cursored = true
		hi = sort.Search(len(log), func(i int) bool { return log[i].Seq >= seq }) - 1
	}
	if v := c.str("after"); v != "" {
		seq, err := parseAccessCursor("after", v)
		if err != nil {
			return nil, err
		}
		lo = sort.Search(len(log), func(i int) bool { return log[i].Seq >= seq })
	}
	root := c.who.UserID == "root@pam" && c.who.TokenName == ""
	entries := []map[string]any{}
	i := hi
	var back int64
	for ; i >= lo && len(entries) < limit; i-- {
		r := log[i]
		back = r.T
		if !f.match(r) {
			continue
		}
		uri := r.URI
		if !root {
			uri = redactQuery(uri)
		}
		m := map[string]any{"time": r.T, "utc-offset": 0, "method": r.Method, "uri": uri, "client": r.Client,
			"status": r.Status, "size": r.Size, "http-version": r.Version}
		if r.AuthID != "" {
			m["auth-id"] = r.AuthID
		}
		entries = append(entries, m)
	}
	out := map[string]any{"entries": entries, "invalid-lines": 0, "gaps": []any{}, "complete": i < lo}
	if back > 0 {
		out["searched-back-to"] = back
	}
	if i >= lo {
		out["next-cursor"] = accessCursor(log[i+1].Seq)
	}
	if !cursored {
		out["head-cursor"] = accessCursor(c.s.st.accessSeq + 1)
	}
	return out, nil
}

type accCount struct {
	key                         string
	req, client, server, unauth int
	last                        int64
}

func (a *accCount) add(r accessRec) {
	a.req++
	switch {
	case r.Status >= 500:
		a.server++
	case r.Status >= 400:
		a.client++
	}
	if r.AuthID == "" {
		a.unauth++
	}
	if r.T > a.last {
		a.last = r.T
	}
}

func (a *accCount) json(withKey bool) map[string]any {
	m := map[string]any{"requests": a.req, "client-errors": a.client, "server-errors": a.server, "unauthenticated": a.unauth}
	if withKey {
		m["last"] = a.last
		if a.key != "" {
			m["key"] = a.key
		}
	}
	return m
}

func handleAccessLogStats(c *ctx) (any, *apiError) {
	if !c.s.atLeast("9.3") {
		return nil, notImplemented(c.method, c.path)
	}
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Syslog"); err != nil {
		return nil, err
	}
	now := c.s.clock.Now().Unix()
	f, err := c.accessFilter(now - 86400)
	if err != nil {
		return nil, err
	}
	if f.until < 0 {
		f.until = now
	}
	top, err := c.intParam("top", 10)
	if err != nil {
		return nil, err
	}
	bucket, err := c.intParam("bucket", 0)
	if err != nil {
		return nil, err
	}
	span := f.until - f.since
	if span < 1 {
		span = 1
	}
	if bucket <= 0 {
		bucket = int((span + 299) / 300)
		if bucket < 1 {
			bucket = 1
		}
	}
	start := f.since - f.since%int64(bucket)
	nb := int((f.until-start)/int64(bucket)) + 1
	hist := make([]accCount, nb)
	var total accCount
	groups := map[string]map[string]*accCount{"path-groups": {}, "auth-ids": {}, "clients": {}, "statuses": {}}
	var back int64
	for i := len(c.s.st.access) - 1; i >= 0; i-- {
		r := c.s.st.access[i]
		back = r.T
		if !f.match(r) {
			continue
		}
		total.add(r)
		if b := int((r.T - start) / int64(bucket)); b >= 0 && b < nb {
			hist[b].add(r)
		}
		for g, key := range map[string]string{"path-groups": pathGroup(r.URI), "auth-ids": r.AuthID, "clients": r.Client, "statuses": strconv.Itoa(r.Status)} {
			m := groups[g]
			if m[key] == nil {
				m[key] = &accCount{key: key}
			}
			m[key].add(r)
		}
	}
	out := map[string]any{
		"since": f.since, "until": f.until, "total": total.json(false), "complete": true, "gaps": []any{},
		"invalid-lines": 0, "covered": []map[string]any{{"file": "/var/log/pveproxy/access.log", "start": 0, "end": len(c.s.st.access) * 120}},
	}
	if back > 0 {
		out["searched-back-to"] = back
	}
	counts := make([]map[string]any, nb)
	for i := range hist {
		counts[i] = hist[i].json(false)
	}
	out["histogram"] = map[string]any{"bucket": bucket, "start": start, "counts": counts}
	for g, m := range groups {
		rows := make([]*accCount, 0, len(m))
		for _, a := range m {
			rows = append(rows, a)
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].req != rows[j].req {
				return rows[i].req > rows[j].req
			}
			return rows[i].key < rows[j].key
		})
		var others accCount
		list := []map[string]any{}
		for i, a := range rows {
			if i < top {
				list = append(list, a.json(true))
				continue
			}
			others.req += a.req
			others.client += a.client
			others.server += a.server
			others.unauth += a.unauth
		}
		out[g] = map[string]any{"rows": list, "others": others.json(false), "tracked": len(rows), "truncated": false}
	}
	return out, nil
}

func (s *Server) nodeSysRoutes(r *router) {
	r.add("GET", "/nodes/{node}/dns", handleNodeDNSGet)
	r.add("PUT", "/nodes/{node}/dns", handleNodeDNSPut)
	r.add("GET", "/nodes/{node}/hosts", handleNodeHostsGet)
	r.add("POST", "/nodes/{node}/hosts", handleNodeHostsPost)
	r.add("GET", "/nodes/{node}/time", handleNodeTimeGet)
	r.add("PUT", "/nodes/{node}/time", handleNodeTimePut)
	r.add("GET", "/nodes/{node}/services", handleNodeServices)
	r.add("GET", "/nodes/{node}/services/{service}", handleNodeServiceIndex)
	r.add("GET", "/nodes/{node}/services/{service}/state", handleNodeServiceState)
	for _, a := range []string{"start", "stop", "restart", "reload"} {
		r.add("POST", "/nodes/{node}/services/{service}/"+a, handleNodeServiceAction(a))
	}
	r.add("GET", "/nodes/{node}/journal", handleNodeJournal)
	r.add("GET", "/nodes/{node}/syslog", handleNodeSyslog)
	r.add("GET", "/nodes/{node}/access-log", handleAccessLog).minVer = 9
	r.add("GET", "/nodes/{node}/access-log/stats", handleAccessLogStats).minVer = 9
}
