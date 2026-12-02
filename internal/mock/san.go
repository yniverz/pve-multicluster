package mock

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SAN and multipath (9.3+). Observed on 9.3.1 (no SAN attached): the cluster status lists every
// node with its initiator names and the time of its last report; an explicit WWID entry without a
// LUN shows up as a LUN with state 'missing' on each node it applies to (an entry whose node list
// names no cluster node has no nodes and state 'unknown'); `nodes` is only checked for syntax;
// WWID entries and the overrides use a file digest; updating or removing an entry that does not
// exist fails with "… has no explicit multipath entry …"; overrides with an unknown section are
// refused at the parameter. LUN details (paths, usage) follow the API schema.

type mpEntry struct {
	WWID, Alias, Nodes, NoPathRetry string
	PathsExpected                   int
}

type sanPath struct {
	Device, State, Checker, Address, ANA string
}

type sanLUN struct {
	WWID, MapName, Vendor, Model, Serial, Transport string
	Size                                            int64
	Native                                          bool // NVMe namespace (kernel-native multipath)
	MultipathStorage, UsedByStorage                 string
	Usage, VGName, Detail                           string
	ISCSITarget                                     string
	ISCSILun                                        int
	NVMeSubsystem                                   string
	NVMeNSID                                        int
	UsedByGuest                                     int
	// Paths per node that sees the LUN.
	Paths map[string][]sanPath
	// Expected paths per node from a storage's portals (0 = unknown).
	StoragePaths int
}

type iscsiTarget struct {
	Node, Target, Portal, State, UsedBy string
	Session                             int
	Devices                             []map[string]any
}

type nvmeCtrl struct {
	Node, Name, Subsys, Portal, Transport, State, UsedBy string
	Namespaces                                           int
}

type sanState struct {
	entries   []*mpEntry
	overrides string
	luns      []*sanLUN
	targets   []*iscsiTarget
	ctrls     []*nvmeCtrl
}

var (
	mpAliasRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	mpRetryRe = regexp.MustCompile(`^(?:queue|fail|[0-9]+)$`)
	// sections multipath.conf allows besides 'multipaths' (which the WWID entries own)
	mpSections = map[string]bool{"defaults": true, "blacklist": true, "blacklist_exceptions": true, "devices": true, "overrides": true}
)

func (s *Server) mpEntry(wwid string) *mpEntry {
	for _, e := range s.st.san.entries {
		if e.WWID == wwid {
			return e
		}
	}
	return nil
}

func (s *Server) mpDigest() string {
	h := sha1.New()
	for _, e := range s.st.san.entries {
		fmt.Fprintf(h, "%s|%s|%s|%s|%d\n", e.WWID, e.Alias, e.Nodes, e.NoPathRetry, e.PathsExpected)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func overridesDigest(o string) string {
	h := sha1.Sum([]byte(o))
	return hex.EncodeToString(h[:])
}

func mpEntryMap(e *mpEntry) map[string]any {
	m := map[string]any{"wwid": e.WWID}
	if e.Alias != "" {
		m["alias"] = e.Alias
	}
	if e.Nodes != "" {
		m["nodes"] = e.Nodes
	}
	if e.NoPathRetry != "" {
		m["no-path-retry"] = e.NoPathRetry
	}
	if e.PathsExpected > 0 {
		m["paths-expected"] = e.PathsExpected
	}
	return m
}

// --- multipath WWID entries ---

func handleMultipathIndex(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	return []map[string]string{{"name": "overrides"}, {"name": "wwid"}}, nil
}

func handleMPList(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, e := range c.s.st.san.entries {
		out = append(out, mpEntryMap(e))
	}
	return out, nil
}

func handleMPGet(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	e := c.s.mpEntry(c.vars["wwid"])
	if e == nil {
		return nil, internalErr("WWID '%s' has no explicit multipath entry", c.vars["wwid"])
	}
	m := mpEntryMap(e)
	m["digest"] = c.s.mpDigest()
	return m, nil
}

func (c *ctx) applyMPEntry(e *mpEntry) *apiError {
	errs := map[string]string{}
	if a, ok := c.params["alias"]; ok {
		if a != "" && !mpAliasRe.MatchString(a) {
			errs["alias"] = "value does not match the regex pattern"
		}
		for _, o := range c.s.st.san.entries {
			if a != "" && o != e && o.Alias == a {
				errs["alias"] = fmt.Sprintf("alias '%s' is already used by WWID '%s'", a, o.WWID)
			}
		}
		e.Alias = a
	}
	if r, ok := c.params["no-path-retry"]; ok {
		if !mpRetryRe.MatchString(r) {
			errs["no-path-retry"] = "value does not match the regex pattern"
		}
		e.NoPathRetry = r
	}
	if n, ok := c.params["nodes"]; ok {
		e.Nodes = n
	}
	if p, ok := c.params["paths-expected"]; ok {
		e.PathsExpected, _ = strconv.Atoi(p)
	}
	for _, d := range splitList(c.str("delete")) {
		switch d {
		case "alias":
			e.Alias = ""
		case "nodes":
			e.Nodes = ""
		case "no-path-retry":
			e.NoPathRetry = ""
		case "paths-expected":
			e.PathsExpected = 0
		default:
			errs["delete"] = fmt.Sprintf("invalid key '%s'", d)
		}
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	return nil
}

func (c *ctx) checkMPDigest(what string) *apiError {
	if d := c.str("digest"); d != "" && d != c.s.mpDigest() {
		return internalErr("%s failed - detected modified configuration - file changed by other user? Try again.", what)
	}
	return nil
}

func handleMPCreate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	wwid := c.str("wwid")
	what := fmt.Sprintf("adding WWID '%s'", wwid)
	if err := c.checkMPDigest(what); err != nil {
		return nil, err
	}
	if c.s.mpEntry(wwid) != nil {
		return nil, paramErr1("wwid", fmt.Sprintf("WWID '%s' already has an explicit multipath entry", wwid))
	}
	e := &mpEntry{WWID: wwid}
	if err := c.applyMPEntry(e); err != nil {
		return nil, err
	}
	c.s.st.san.entries = append(c.s.st.san.entries, e)
	return nil, nil
}

func handleMPUpdate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	wwid := c.vars["wwid"]
	what := fmt.Sprintf("updating WWID '%s'", wwid)
	if err := c.checkMPDigest(what); err != nil {
		return nil, err
	}
	e := c.s.mpEntry(wwid)
	if e == nil {
		return nil, internalErr("%s failed - WWID '%s' has no explicit multipath entry, add it first", what, wwid)
	}
	cp := *e
	if err := c.applyMPEntry(&cp); err != nil {
		return nil, err
	}
	*e = cp
	return nil, nil
}

func handleMPDelete(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	wwid := c.vars["wwid"]
	what := fmt.Sprintf("removing WWID '%s'", wwid)
	if err := c.checkMPDigest(what); err != nil {
		return nil, err
	}
	for i, e := range c.s.st.san.entries {
		if e.WWID == wwid {
			c.s.st.san.entries = append(c.s.st.san.entries[:i], c.s.st.san.entries[i+1:]...)
			return nil, nil
		}
	}
	return nil, internalErr("%s failed - WWID '%s' has no explicit multipath entry - a LUN of a multipath-enabled storage is managed through that storage's 'managed-multipath' option", what, wwid)
}

// --- overrides ---

func handleMPOverridesGet(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	o := c.s.st.san.overrides
	m := map[string]any{"digest": overridesDigest(o)}
	if o != "" {
		m["overrides"] = o
	}
	return m, nil
}

// checkOverrides reads the top-level sections of multipath.conf text.
func checkOverrides(o string) string {
	depth := 0
	for _, line := range strings.Split(o, "\n") {
		l := strings.TrimSpace(line)
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l == "" {
			continue
		}
		if depth == 0 {
			name := strings.TrimSpace(strings.TrimSuffix(l, "{"))
			if !strings.HasSuffix(l, "{") {
				return fmt.Sprintf("multipath overrides: expected a section, got '%s'", l)
			}
			if !mpSections[name] {
				return fmt.Sprintf("multipath overrides: unknown section '%s'", name)
			}
		}
		depth += strings.Count(l, "{") - strings.Count(l, "}")
		if depth < 0 {
			return "multipath overrides: unbalanced braces"
		}
	}
	if depth != 0 {
		return "multipath overrides: unbalanced braces"
	}
	return ""
}

func handleMPOverridesPut(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	if d := c.str("digest"); d != "" && d != overridesDigest(c.s.st.san.overrides) {
		return nil, internalErr("updating multipath overrides failed - detected modified configuration - file changed by other user? Try again.")
	}
	o := c.str("overrides")
	if msg := checkOverrides(o); msg != "" {
		return nil, paramErr1("overrides", msg+"\n")
	}
	if o != "" && !strings.HasSuffix(o, "\n") {
		o += "\n"
	}
	c.s.st.san.overrides = o
	return nil, nil
}

// --- LUN health ---

// lunNodes are the nodes that should see a LUN: its entry's nodes, its storage's nodes, or the
// nodes that see it.
func (s *Server) lunNodes(wwid string, l *sanLUN) []string {
	var want []string
	if e := s.mpEntry(wwid); e != nil {
		if e.Nodes != "" {
			for _, n := range splitList(e.Nodes) {
				if s.st.nodeByName[n] != nil {
					want = append(want, n)
				}
			}
			return want
		}
		for _, n := range s.st.nodes {
			want = append(want, n.Name)
		}
		return want
	}
	if l == nil {
		return nil
	}
	if st := s.storageByID(l.MultipathStorage); st != nil && st.Nodes != nil {
		return append(want, st.Nodes...)
	}
	for n := range l.Paths {
		want = append(want, n)
	}
	sort.Strings(want)
	return want
}

type lunHealth struct {
	state                   string // optimal, degraded, failed, missing
	active, total, expected int
}

func (s *Server) lunHealthOn(l *sanLUN, node string) lunHealth {
	if l == nil || l.Paths[node] == nil {
		return lunHealth{state: "missing"}
	}
	h := lunHealth{total: len(l.Paths[node])}
	for _, p := range l.Paths[node] {
		if p.State == "active" || p.State == "live" || p.State == "running" {
			h.active++
		}
	}
	h.expected = l.StoragePaths
	if e := s.mpEntry(l.WWID); e != nil && e.PathsExpected > h.expected {
		h.expected = e.PathsExpected
	}
	want := h.expected
	if want == 0 {
		want = h.total
	}
	switch {
	case h.active == 0:
		h.state = "failed"
	case h.active < want:
		h.state = "degraded"
	default:
		h.state = "optimal"
	}
	return h
}

var lunRank = map[string]int{"optimal": 0, "degraded": 1, "missing": 2, "failed": 3}

func (s *Server) sanLUN(wwid string) *sanLUN {
	for _, l := range s.st.san.luns {
		if l.WWID == wwid {
			return l
		}
	}
	return nil
}

func handleSanStatus(c *ctx) (any, *apiError) {
	s := c.s
	if !s.canAll(c.who, "/", "Sys.Audit") && !s.canAll(c.who, "/storage", "Datastore.Allocate") {
		return nil, permErr("/", "Sys.Audit")
	}
	now := s.clock.Now()
	nodes := map[string]any{}
	for _, n := range s.st.nodes {
		t := now.Add(-time.Duration(5+n.ID*3) * time.Second)
		if !n.Online {
			t = n.BootTime // the last report before it went away
		}
		nodes[n.Name] = map[string]any{"time": t.Unix(), "state": "ok",
			"iscsi-initiator-name": "iqn.1993-08.org.debian:01:" + fmt.Sprintf("%012x", 0xa1b2c3d40000+n.ID),
			"nvme-host-nqn":        fmt.Sprintf("nqn.2014-08.org.nvmexpress:uuid:5f1c2d3e-0000-4000-8000-%012d", n.ID)}
	}
	seen := map[string]bool{}
	var wwids []string
	for _, l := range s.st.san.luns {
		wwids = append(wwids, l.WWID)
		seen[l.WWID] = true
	}
	for _, e := range s.st.san.entries {
		if !seen[e.WWID] {
			wwids = append(wwids, e.WWID)
		}
	}
	luns := []map[string]any{}
	for _, w := range wwids {
		l := s.sanLUN(w)
		e := s.mpEntry(w)
		m := map[string]any{"wwid": w, "explicit": e != nil}
		if e != nil && e.Alias != "" {
			m["name"] = e.Alias
		} else if l != nil && l.MapName != "" && l.MapName != w {
			m["name"] = l.MapName
		}
		per := map[string]any{}
		worst := ""
		for _, n := range s.lunNodes(w, l) {
			h := s.lunHealthOn(l, n)
			if nd := s.st.nodeByName[n]; nd != nil && !nd.Online {
				continue // no fresh report from that node
			}
			entry := map[string]any{"state": h.state}
			if h.state != "missing" {
				entry["paths-active"] = h.active
				entry["paths-total"] = h.total
				if h.expected > 0 {
					entry["paths-expected"] = h.expected
				}
			}
			per[n] = entry
			if worst == "" || lunRank[h.state] > lunRank[worst] {
				worst = h.state
			}
		}
		if worst == "" {
			worst = "unknown"
		}
		m["nodes"] = per
		m["state"] = worst
		if l != nil {
			m["size"] = l.Size
			if l.Native {
				m["native"] = true
			}
			if l.MultipathStorage != "" {
				m["multipath-storage"] = l.MultipathStorage
			}
			if l.UsedByStorage != "" {
				m["used-by-storage"] = l.UsedByStorage
			}
		}
		luns = append(luns, m)
	}
	return map[string]any{"nodes": nodes, "luns": luns}, nil
}

// --- node views ---

func (c *ctx) sanNode(perm bool) (*node, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if perm && !c.s.canAll(c.who, "/nodes/"+n.Name, "Sys.Audit") && !c.s.canAll(c.who, "/storage", "Datastore.Allocate") {
		return nil, permErr("/nodes/"+n.Name, "Sys.Audit")
	}
	if !perm {
		if err := c.require("/nodes/"+n.Name, "Sys.Audit"); err != nil {
			return nil, err
		}
	}
	return n, nil
}

func handleNodeSanIndex(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	return []map[string]string{{"name": "iscsi"}, {"name": "luns"}, {"name": "nvmeof"}}, nil
}

func handleIscsiStatus(c *ctx) (any, *apiError) {
	n, err := c.sanNode(false)
	if err != nil {
		return nil, err
	}
	return map[string]any{"supported": true, "initiator-name": "iqn.1993-08.org.debian:01:" + fmt.Sprintf("%012x", 0xa1b2c3d40000+n.ID)}, nil
}

func handleIscsiTargets(c *ctx) (any, *apiError) {
	n, err := c.sanNode(false)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, t := range c.s.st.san.targets {
		if t.Node != n.Name {
			continue
		}
		m := map[string]any{"target": t.Target, "portal": t.Portal, "state": t.State, "devices": t.Devices}
		if t.Session > 0 {
			m["session-id"] = t.Session
			m["kernel-state"] = map[string]string{"logged-in": "LOGGED_IN", "recovering": "IN_LOGIN", "failed": "FAILED"}[t.State]
		}
		if t.UsedBy != "" {
			m["used-by-storage"] = t.UsedBy
		}
		out = append(out, m)
	}
	return out, nil
}

func handleNvmeStatus(c *ctx) (any, *apiError) {
	n, err := c.sanNode(false)
	if err != nil {
		return nil, err
	}
	id := fmt.Sprintf("5f1c2d3e-0000-4000-8000-%012d", n.ID)
	return map[string]any{"supported": true, "host-id": id, "host-nqn": "nqn.2014-08.org.nvmexpress:uuid:" + id}, nil
}

func handleNvmeControllers(c *ctx) (any, *apiError) {
	n, err := c.sanNode(false)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, x := range c.s.st.san.ctrls {
		if x.Node != n.Name {
			continue
		}
		m := map[string]any{"controller": x.Name, "subsysnqn": x.Subsys, "portal": x.Portal, "transport": x.Transport,
			"state": x.State, "namespaces": x.Namespaces}
		if x.UsedBy != "" {
			m["used-by-storage"] = x.UsedBy
		}
		out = append(out, m)
	}
	return out, nil
}

func handleNvmeDisconnect(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	name := c.vars["controller"]
	var x *nvmeCtrl
	idx := -1
	for i, y := range c.s.st.san.ctrls {
		if y.Node == n.Name && y.Name == name {
			x, idx = y, i
		}
	}
	if x == nil {
		return nil, internalErr("controller '%s' does not exist", name)
	}
	if p := c.str("portal"); p != "" && p != x.Portal {
		return nil, internalErr("controller '%s' no longer has portal '%s'", name, p)
	}
	if q := c.str("subsysnqn"); q != "" && q != x.Subsys {
		return nil, internalErr("controller '%s' no longer has subsystem NQN '%s'", name, q)
	}
	// the last live path to a namespace that is in use cannot go
	if x.UsedBy != "" {
		others := 0
		for _, y := range c.s.st.san.ctrls {
			if y != x && y.Node == n.Name && y.Subsys == x.Subsys && y.State == "live" {
				others++
			}
		}
		if others == 0 {
			return nil, internalErr("refusing to disconnect '%s' - it is the last path to namespaces of subsystem '%s' in use by storage '%s'", name, x.Subsys, x.UsedBy)
		}
	}
	user := c.who.authID()
	t := c.s.startTask(n.Name, "nvmedisconnect", name, user, 600*time.Millisecond,
		[]taskLine{{100 * time.Millisecond, fmt.Sprintf("disconnecting %s (%s at %s)", name, x.Subsys, x.Portal)}}, func() string {
			for i, y := range c.s.st.san.ctrls {
				if y == x {
					c.s.st.san.ctrls = append(c.s.st.san.ctrls[:i], c.s.st.san.ctrls[i+1:]...)
					break
				}
			}
			// its paths go away
			for _, l := range c.s.st.san.luns {
				if l.NVMeSubsystem != x.Subsys {
					continue
				}
				var keep []sanPath
				for _, p := range l.Paths[n.Name] {
					if p.Device != x.Name {
						keep = append(keep, p)
					}
				}
				l.Paths[n.Name] = keep
				if len(keep) == 0 {
					delete(l.Paths, n.Name)
				}
			}
			return "OK"
		})
	_ = idx
	return t.UPID, nil
}

func (s *Server) lunDevpath(l *sanLUN, node string) string {
	switch {
	case l.Native:
		return fmt.Sprintf("/dev/nvme%dn%d", 1, l.NVMeNSID)
	case l.MapName != "" || s.mpEntry(l.WWID) != nil || l.MultipathStorage != "":
		name := l.WWID
		if e := s.mpEntry(l.WWID); e != nil && e.Alias != "" {
			name = e.Alias
		} else if l.MapName != "" {
			name = l.MapName
		}
		return "/dev/mapper/" + name
	}
	if ps := l.Paths[node]; len(ps) > 0 {
		return "/dev/" + ps[0].Device
	}
	return ""
}

func handleNodeLUNs(c *ctx) (any, *apiError) {
	n, err := c.sanNode(true)
	if err != nil {
		return nil, err
	}
	s := c.s
	out := []map[string]any{}
	for _, l := range s.st.san.luns {
		paths := l.Paths[n.Name]
		if paths == nil {
			continue
		}
		h := s.lunHealthOn(l, n.Name)
		m := map[string]any{"wwid": l.WWID, "devpath": s.lunDevpath(l, n.Name), "size": l.Size, "usage": l.Usage,
			"paths-active": h.active, "paths-total": h.total, "state": h.state}
		if l.Vendor != "" {
			m["vendor"], m["model"], m["serial"] = l.Vendor, l.Model, l.Serial
		}
		if l.Transport != "" {
			m["transport"] = l.Transport
		}
		if h.expected > 0 {
			m["paths-expected"] = h.expected
		}
		switch {
		case l.Native:
			m["multipath"] = "native"
			m["by-id"] = "/dev/disk/by-id/nvme-" + l.WWID
		case s.mpEntry(l.WWID) != nil:
			m["multipath"] = "manual"
			m["by-id"] = "/dev/disk/by-id/dm-uuid-mpath-" + l.WWID
		case l.MultipathStorage != "":
			m["multipath"] = "storage"
			m["by-id"] = "/dev/disk/by-id/dm-uuid-mpath-" + l.WWID
		case l.MapName != "":
			m["multipath"] = "unmanaged"
		default:
			m["multipath"] = "none"
		}
		if e := s.mpEntry(l.WWID); e != nil && e.Alias != "" {
			m["name"] = e.Alias
		} else if l.MapName != "" && l.MapName != l.WWID {
			m["name"] = l.MapName
		}
		pl := []map[string]any{}
		for _, p := range paths {
			pm := map[string]any{"device": p.Device, "state": p.State}
			if p.Checker != "" {
				pm["checker-state"] = p.Checker
			}
			if p.Address != "" {
				pm["address"] = p.Address
			}
			if p.ANA != "" {
				pm["ana-state"] = p.ANA
			}
			pl = append(pl, pm)
		}
		m["path-list"] = pl
		for k, v := range map[string]string{"multipath-storage": l.MultipathStorage, "used-by-storage": l.UsedByStorage,
			"vgname": l.VGName, "detail": l.Detail, "iscsi-target": l.ISCSITarget, "nvme-subsystem": l.NVMeSubsystem} {
			if v != "" {
				m[k] = v
			}
		}
		if l.ISCSITarget != "" {
			m["iscsi-lun"] = l.ISCSILun
		}
		if l.NVMeNSID > 0 {
			m["nvme-nsid"] = l.NVMeNSID
		}
		if l.UsedByGuest > 0 && s.canAny(c.who, "/vms/"+strconv.Itoa(l.UsedByGuest), "VM.Audit") {
			m["used-by-guest"] = l.UsedByGuest
		}
		out = append(out, m)
	}
	return out, nil
}

// --- shared LVM on a LUN (POST /nodes/{node}/disks/lvm) ---

// handleCreateVG creates a volume group. The mock knows only SAN LUNs as devices: with
// add_storage a LUN gets a shared LVM storage for every node (the parameter's description in 9.3).
func handleCreateVG(c *ctx) (any, *apiError) {
	s := c.s
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	add, _ := c.boolParam("add_storage")
	if add {
		if err := c.require("/storage", "Datastore.Allocate"); err != nil {
			return nil, err
		}
	}
	name, dev := c.str("name"), c.str("device")
	var lun *sanLUN
	for _, l := range s.st.san.luns {
		if l.Paths[n.Name] != nil && (s.lunDevpath(l, n.Name) == dev || "/dev/disk/by-id/dm-uuid-mpath-"+l.WWID == dev) {
			lun = l
		}
	}
	if lun == nil {
		return nil, internalErr("unable to get device info for '%s'", dev)
	}
	if lun.Usage != "unused" {
		return nil, internalErr("device '%s' is already in use", dev)
	}
	if add && s.storageByID(name) != nil {
		return nil, internalErr("storage ID '%s' already defined", name)
	}
	for _, l := range s.st.san.luns {
		if l.VGName == name {
			return nil, internalErr("volume group '%s' already exists", name)
		}
	}
	user := c.who.authID()
	t := s.startTask(n.Name, "lvmcreate", name, user, 900*time.Millisecond, []taskLine{
		{100 * time.Millisecond, fmt.Sprintf("  Physical volume \"%s\" successfully created.", dev)},
		{100 * time.Millisecond, fmt.Sprintf("  Volume group \"%s\" successfully created", name)},
	}, func() string {
		lun.Usage, lun.VGName = "lvm", name
		if add {
			st := &storage{ID: name, Type: "lvm", Content: "images,rootdir", Shared: true, Total: lun.Size,
				Extra: map[string]any{"vgname": name}}
			s.st.storages = append(s.st.storages, st)
			lun.UsedByStorage = name
		}
		return "OK"
	})
	return t.UPID, nil
}

// sanScenario attaches the lab to a SAN: an iSCSI array with multipath (two portals) serving a
// LUN with a shared LVM on it (degraded on pve3) and a spare LUN, an NVMe/TCP subsystem, and an
// explicit entry for a LUN the nodes no longer see.
func (b *builder) sanScenario() {
	const target = "iqn.2005-10.org.freenas.ctl:pve"
	b.addStorage(&storage{ID: "san-iscsi", Type: "iscsi", Content: "none", Shared: true,
		Extra: map[string]any{"portal": "10.20.0.10", "target": target, "managed-multipath": "1"}})
	b.addStorage(&storage{ID: "san-lvm", Type: "lvm", Content: "images,rootdir", Shared: true, Total: 500 * gib, BaseUsed: 120 * gib,
		Extra: map[string]any{"vgname": "san-vg", "saferemove": "0"}})
	nodes := []string{"pve1", "pve2", "pve3"}
	sd := 'b'
	dev := func() string { d := "sd" + string(sd); sd++; return d }
	two := func(node string, degraded bool) []sanPath {
		a := sanPath{Device: dev(), State: "active", Checker: "ready", Address: "10.20.0.10:3260"}
		z := sanPath{Device: dev(), State: "active", Checker: "ready", Address: "10.21.0.10:3260"}
		if degraded {
			z.State, z.Checker = "failed", "faulty"
		}
		return []sanPath{a, z}
	}
	vg := &sanLUN{WWID: "36589cfc000000a1b2c3d4e5f60718293", Vendor: "TrueNAS", Model: "iSCSI Disk", Serial: "a1b2c3d4e5f6",
		Transport: "iscsi", Size: 500 * gib, MultipathStorage: "san-iscsi", UsedByStorage: "san-lvm", Usage: "lvm", VGName: "san-vg",
		ISCSITarget: target, ISCSILun: 0, StoragePaths: 2, Paths: map[string][]sanPath{}}
	spare := &sanLUN{WWID: "36589cfc000000f9e8d7c6b5a49382716", Vendor: "TrueNAS", Model: "iSCSI Disk", Serial: "f9e8d7c6b5a4",
		Transport: "iscsi", Size: 200 * gib, MultipathStorage: "san-iscsi", Usage: "unused",
		ISCSITarget: target, ISCSILun: 1, StoragePaths: 2, Paths: map[string][]sanPath{}}
	for _, n := range nodes {
		vg.Paths[n] = two(n, n == "pve3")
		spare.Paths[n] = two(n, false)
		for i, portal := range []string{"10.20.0.10:3260", "10.21.0.10:3260"} {
			state := "logged-in"
			if n == "pve3" && i == 1 {
				state = "recovering"
			}
			b.st.san.targets = append(b.st.san.targets, &iscsiTarget{Node: n, Target: target, Portal: portal, State: state,
				Session: 3 + i, UsedBy: "san-iscsi", Devices: []map[string]any{
					{"lun": 0, "devpath": "/dev/" + vg.Paths[n][i].Device}, {"lun": 1, "devpath": "/dev/" + spare.Paths[n][i].Device}}})
		}
	}
	const subsys = "nqn.2011-06.com.example:nvme-array"
	b.addStorage(&storage{ID: "nvme-fabric", Type: "nvmeof", Content: "images", Shared: true, Nodes: []string{"pve1", "pve2"},
		Extra: map[string]any{"subsysnqn": subsys, "portals": "10.30.0.20,10.31.0.20"}})
	ns := &sanLUN{WWID: "eui.0025385a71b04c3e", Model: "NVMe Array", Serial: "NVA123456", Transport: "nvme-tcp", Size: 1 * tib,
		Native: true, UsedByStorage: "nvme-fabric", Usage: "other", Detail: "in use by storage", NVMeSubsystem: subsys, NVMeNSID: 1,
		StoragePaths: 2, Paths: map[string][]sanPath{}}
	for _, n := range []string{"pve1", "pve2"} {
		ns.Paths[n] = []sanPath{{Device: "nvme1", State: "live", ANA: "optimized", Address: "traddr=10.30.0.20,trsvcid=4420"},
			{Device: "nvme2", State: "live", ANA: "non-optimized", Address: "traddr=10.31.0.20,trsvcid=4420"}}
		b.st.san.ctrls = append(b.st.san.ctrls,
			&nvmeCtrl{Node: n, Name: "nvme1", Subsys: subsys, Portal: "10.30.0.20:4420", Transport: "tcp", State: "live", UsedBy: "nvme-fabric", Namespaces: 1},
			&nvmeCtrl{Node: n, Name: "nvme2", Subsys: subsys, Portal: "10.31.0.20:4420", Transport: "tcp", State: "live", UsedBy: "nvme-fabric", Namespaces: 1})
	}
	b.st.san.luns = []*sanLUN{vg, spare, ns}
	b.st.san.entries = []*mpEntry{
		{WWID: spare.WWID, Alias: "spare-lun", PathsExpected: 2, NoPathRetry: "queue"},
		{WWID: "36589cfc0000001122334455667788aa", Alias: "old-array", Nodes: "pve1,pve2"},
	}
	b.st.san.overrides = "devices {\n\tdevice {\n\t\tvendor \"TrueNAS\"\n\t\tproduct \"iSCSI Disk\"\n\t\tpath_grouping_policy group_by_prio\n\t\tno_path_retry queue\n\t}\n}\n"
}
