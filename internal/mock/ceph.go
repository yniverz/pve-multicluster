package mock

// Hyper-converged Ceph: status, metadata, flags, health mutes, monitors, managers, MDS, OSDs,
// configuration, CRUSH, the cluster log, service actions and the rolling bulk restart. Shapes as
// PVE 9.3.1 answers (probed 2026-11-30 on the demo cluster):
//   - /cluster/ceph/status and /nodes/{node}/ceph/status are the same `ceph status` object; health
//     checks carry `muted` and (9.3) `blocks-restart` per daemon type; mutes are listed in
//     health.mutes and a muted check does not count towards the status.
//   - PUT /cluster/ceph/flags changes only the flags it names (task cephsetflags, "set x"/"unset x");
//     PUT /cluster/ceph/flags/{flag} answers null at once.
//   - start/stop/restart act on the daemons of the node that handles the call: stopping a daemon of
//     another host through this node is a task that ends OK and changes nothing.
//   - create/destroy of daemons are tasks; several failures surface only in the task (manager
//     exists or is missing, MDS already in the config), others answer 500 at once (monitor address
//     in use, monitor not on this node, OSD of another node, unknown device).
//   - OSD in/out/scrub answer null; an unknown OSD is 500 "no such OSD 'N'".
//   - The cluster log pages like the syslog (start/limit, oldest first, `total`).

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type cephDaemon struct {
	Kind    string // mon | mgr | mds
	ID      string
	Host    string
	Running bool
	Version string // running version ("20.2.5")
	Nonce   int
}

type cephOSD struct {
	ID          int
	Host        string
	Dev         string
	DB, WAL     string
	Class       string
	Up, In      bool
	Reweight    float64
	Size        int64
	Version     string
	Encrypted   bool
	Created     time.Time
	LastScrub   time.Time
	DeepScrub   time.Time
	DBSize      int64
	WALSize     int64
	MemUsage    int64
	PID         int
	CrushWeight float64
}

type cephMute struct {
	Code    string
	Until   time.Time // zero: no expiry
	Sticky  bool
	Summary string
}

type cephPool struct {
	ID          int
	Name        string
	Size        int
	MinSize     int
	PGs         int
	PGMin       int // 0: unset
	Autoscale   string
	Rule        string
	App         string
	AppRole     string // cephfs: data | metadata
	Type        string // replicated | erasure
	Profile     string // erasure code profile (erasure pools)
	Data        int64  // logical bytes
	TargetSize  int64
	TargetRatio float64
}

type cephFS struct {
	Name, Data, Meta string
}

type cephLogLine struct {
	T   time.Time
	Msg string
}

type cephCfgEntry struct {
	Section, Name, Value, Level, Mask string
	Runtime                           bool
}

type cephState struct {
	FSID      string
	Installed map[string]string // node → installed ceph version
	Daemons   []*cephDaemon
	ActiveMgr string
	OSDs      []*cephOSD
	Flags     map[string]bool
	Mutes     []*cephMute
	Pools     []*cephPool
	FS        []*cephFS
	Rules     []string
	DB        []*cephCfgEntry
	LogStart  time.Time
	Log       []cephLogLine
	RecoverAt time.Time // start of the current recovery
	RecoverTo time.Time // end of it
	Seq       int
	Network   string
}

var cephFlagDesc = []struct{ name, desc string }{
	{"noautoscale", "The PG autoscaler does not change the number of PGs of any pool."},
	{"nobackfill", "Backfilling of PGs is suspended."},
	{"nodeep-scrub", "Deep Scrubbing is disabled."},
	{"nodown", "OSD failure reports are being ignored, such that the monitors will not mark OSDs down."},
	{"noin", "OSDs that were previously marked out will not be marked back in when they start."},
	{"noout", "OSDs will not automatically be marked out after the configured interval."},
	{"norebalance", "Rebalancing of PGs is suspended."},
	{"norecover", "Recovery of PGs is suspended."},
	{"noscrub", "Scrubbing is disabled."},
	{"notieragent", "Cache tiering activity is suspended."},
	{"noup", "OSDs are not allowed to start."},
	{"pause", "Pauses read and writes."},
}

func (s *Server) cephFlagNames() []string {
	var out []string
	for _, f := range cephFlagDesc {
		if f.name == "noautoscale" && !s.atLeast("9.3") {
			continue
		}
		out = append(out, f.name)
	}
	return out
}

// cephRelease names the release of a version ("20.2.5" → tentacle).
func cephRelease(v string) string {
	switch {
	case strings.HasPrefix(v, "21."):
		return "umbrella"
	case strings.HasPrefix(v, "20."):
		return "tentacle"
	case strings.HasPrefix(v, "19."):
		return "squid"
	case strings.HasPrefix(v, "18."):
		return "reef"
	}
	return "quincy"
}

func cephCommit(v string) string {
	sum := sha1.Sum([]byte("ceph-" + v))
	return hex.EncodeToString(sum[:])
}

func cephFullVersion(v string) string {
	return fmt.Sprintf("ceph version %s (%s) %s (stable - None)", v, cephCommit(v), cephRelease(v))
}

// cephInstalledVersion is the version a fresh install of this PVE release gets.
func (s *Server) cephInstalledVersion() string {
	if s.atLeast("9.2") {
		return "20.2.5"
	}
	return "19.2.3"
}

func olderPatch(v string) string {
	i := strings.LastIndex(v, ".")
	p, _ := strconv.Atoi(v[i+1:])
	if p > 0 {
		p--
	}
	return fmt.Sprintf("%s.%d", v[:i], p)
}

// ceph returns the cluster's Ceph state, built on first use when the scenario has Ceph storage.
func (s *Server) ceph() *cephState {
	if s.st.ceph != nil || !s.cephInstalled() {
		return s.st.ceph
	}
	now := s.clock.Now()
	names := s.sortedNodeNames()
	c := &cephState{
		FSID:      "8f5a1c2e-3b4d-4e6f-9a0b-1c2d3e4f5a6b",
		Installed: map[string]string{},
		Flags:     map[string]bool{},
		LogStart:  now.Add(-time.Hour),
	}
	ver := s.cephInstalledVersion()
	for i, name := range names {
		n := s.st.nodeByName[name]
		c.Installed[name] = ver
		if i < 3 {
			c.Daemons = append(c.Daemons,
				&cephDaemon{Kind: "mon", ID: name, Host: name, Running: true, Version: ver},
				&cephDaemon{Kind: "mgr", ID: name, Host: name, Running: true, Version: ver},
				&cephDaemon{Kind: "mds", ID: name, Host: name, Running: true, Version: ver, Nonce: 1100000000 + n.ID*37},
			)
		}
		if i == 0 {
			c.ActiveMgr = name
			ip := strings.Split(n.IP, ".")
			c.Network = strings.Join(ip[:3], ".") + ".0/24"
		}
		for _, d := range s.disksOf(n).Disks {
			if d.OSD < 0 {
				continue
			}
			o := &cephOSD{ID: d.OSD, Host: name, Dev: d.Dev, Class: diskClass(d), Up: true, In: true, Reweight: 1, Size: d.Size,
				Version: ver, Created: now.Add(-60 * 24 * time.Hour), LastScrub: now.Add(-20 * time.Hour), DeepScrub: now.Add(-5 * 24 * time.Hour),
				MemUsage: 2_400_000_000 + int64(d.OSD)*13_000_000, PID: 1500 + d.OSD*7}
			o.CrushWeight = crushWeight(o.Size)
			if i == len(names)-1 {
				o.Version = olderPatch(ver) // restarted before the last update: outdated
			}
			c.OSDs = append(c.OSDs, o)
		}
	}
	c.Pools = []*cephPool{
		{ID: 1, Name: "vm", Size: 3, MinSize: 2, PGs: 128, Autoscale: "on", Rule: "replicated_rule", App: "rbd", Type: "replicated", Data: 470 * gib},
		{ID: 2, Name: "cephfs_data", Size: 3, MinSize: 2, PGs: 32, Autoscale: "on", Rule: "replicated_rule", App: "cephfs", AppRole: "data", Type: "replicated", Data: 85 * gib},
		{ID: 3, Name: "cephfs_metadata", Size: 3, MinSize: 2, PGs: 16, PGMin: 16, Autoscale: "on", Rule: "replicated_rule", App: "cephfs", AppRole: "metadata", Type: "replicated", Data: 210 * 1024 * 1024},
		{ID: 4, Name: "fast", Size: 1, MinSize: 1, PGs: 32, Autoscale: "warn", Rule: "replicated_rule", App: "rbd", Type: "replicated", Data: 12 * gib},
		{ID: 5, Name: ".mgr", Size: 3, MinSize: 2, PGs: 1, PGMin: 1, Autoscale: "on", Rule: "replicated_rule", App: "mgr", Type: "replicated", Data: 594199},
	}
	c.FS = []*cephFS{{Name: "cephfs", Data: "cephfs_data", Meta: "cephfs_metadata"}}
	c.Rules = []string{"replicated_rule"}
	c.DB = []*cephCfgEntry{
		{Section: "mon", Name: "auth_allow_insecure_global_id_reclaim", Value: "false", Level: "advanced", Runtime: true},
		{Section: "osd", Name: "osd_memory_target", Value: "6442450944", Level: "basic", Mask: "class:hdd", Runtime: true},
	}
	for _, o := range c.OSDs {
		c.DB = append(c.DB, &cephCfgEntry{Section: fmt.Sprintf("osd.%d", o.ID), Name: "osd_mclock_max_capacity_iops_" + mclockKind(o.Class),
			Value: fmt.Sprintf("%.6f", 11000+float64(o.ID)*431.277), Level: "basic", Runtime: true})
	}
	s.st.ceph = c
	return c
}

func diskClass(d *mDisk) string {
	switch d.Type {
	case "nvme":
		return "nvme"
	case "hdd":
		return "hdd"
	}
	return "ssd"
}

func mclockKind(class string) string {
	if class == "hdd" {
		return "hdd"
	}
	return "ssd"
}

// crushWeight is the size in TiB, as Ceph sets it for a new OSD.
func crushWeight(size int64) float64 {
	return math.Round(float64(size)/float64(tib)*100000) / 100000
}

func (c *cephState) daemon(kind, id string) *cephDaemon {
	for _, d := range c.Daemons {
		if d.Kind == kind && d.ID == id {
			return d
		}
	}
	return nil
}

func (c *cephState) daemons(kind string) []*cephDaemon {
	var out []*cephDaemon
	for _, d := range c.Daemons {
		if d.Kind == kind {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (c *cephState) osd(id int) *cephOSD {
	for _, o := range c.OSDs {
		if o.ID == id {
			return o
		}
	}
	return nil
}

func (s *Server) cephUp(d *cephDaemon) bool {
	n := s.st.nodeByName[d.Host]
	return d.Running && n != nil && n.Online
}

func (s *Server) osdUp(o *cephOSD) bool {
	n := s.st.nodeByName[o.Host]
	return o.Up && n != nil && n.Online
}

func (c *cephState) log(t time.Time, msg string) {
	c.Log = append(c.Log, cephLogLine{T: t, Msg: msg})
}

// recover starts a recovery/backfill phase after the OSD set changed.
func (s *Server) cephRecover() {
	c := s.st.ceph
	now := s.clock.Now()
	c.RecoverAt, c.RecoverTo = now, now.Add(30*time.Second)
}

// cephReady answers 500 like PVE when Ceph is not installed on the cluster.
func (c *ctx) cephReady() (*cephState, *apiError) {
	cs := c.s.ceph()
	node := c.vars["node"]
	if node == "" {
		node = c.s.apiNode()
	}
	if c.s.cephPkg(node) == "" {
		return nil, internalErr("binary not installed: /usr/bin/ceph-mon")
	}
	if cs == nil {
		return nil, internalErr("pveceph configuration not initialized")
	}
	c.s.cephExpire()
	return cs, nil
}

// cephPkg is the Ceph version installed on a node ("" = not installed).
func (s *Server) cephPkg(node string) string {
	if c := s.ceph(); c != nil && c.Installed[node] != "" {
		return c.Installed[node]
	}
	return s.st.cephPkgs[node]
}

func (s *Server) cephExpire() {
	c := s.st.ceph
	now := s.clock.Now()
	keep := c.Mutes[:0]
	for _, m := range c.Mutes {
		if m.Until.IsZero() || m.Until.After(now) {
			keep = append(keep, m)
		}
	}
	c.Mutes = keep
}

func (c *ctx) cephAudit() (*cephState, *apiError) {
	if err := c.requireAny("/", "Sys.Audit", "Datastore.Audit"); err != nil {
		return nil, err
	}
	return c.cephReady()
}

func (c *ctx) cephModify() (*cephState, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	return c.cephReady()
}

// --- health ---

type cephCheck struct {
	Code, Severity, Message string
	Count                   int
	Detail                  []string
	Blocks                  map[string]int
}

var blocksAll = map[string]int{"mon": 1, "mgr": 1, "mds": 1, "osd": 1}
var blocksNone = map[string]int{"mon": 0, "mgr": 0, "mds": 0, "osd": 0}

// pgState sums the placement groups by state.
func (s *Server) cephPGs() (states map[string]int, degraded, total int64) {
	c := s.st.ceph
	num := 0
	for _, p := range c.Pools {
		num += p.PGs
	}
	hosts := map[string]bool{}
	for _, o := range c.OSDs {
		if s.osdUp(o) && o.In {
			hosts[o.Host] = true
		}
	}
	objects := int64(0)
	for _, p := range c.Pools {
		objects += p.Data / (4 << 20)
	}
	total = objects * 3
	states = map[string]int{}
	h := len(hosts)
	now := s.clock.Now()
	switch {
	case h < 2:
		states["undersized+degraded+peered"] = num
		degraded = objects * int64(3-h)
	case h < 3:
		states["active+undersized+degraded"] = num
		degraded = objects
	case now.Before(c.RecoverTo):
		left := c.RecoverTo.Sub(now).Seconds() / c.RecoverTo.Sub(c.RecoverAt).Seconds()
		busy := int(math.Ceil(float64(num) / 4 * left))
		if busy < 1 {
			busy = 1
		}
		states["active+recovering+degraded"] = busy
		states["active+clean"] = num - busy
		degraded = int64(float64(objects) * left / 3)
	default:
		states["active+clean"] = num
	}
	return states, degraded, total
}

func (s *Server) cephChecks() []cephCheck {
	c := s.st.ceph
	var out []cephCheck
	if f := s.cephSetFlags(); len(f) > 0 {
		out = append(out, cephCheck{Code: "OSDMAP_FLAGS", Severity: "HEALTH_WARN", Message: strings.Join(f, ",") + " flag(s) set", Count: len(f), Blocks: blocksNone})
	}
	var down []string
	hostDown := map[string]int{}
	hostAll := map[string]int{}
	for _, o := range c.OSDs {
		hostAll[o.Host]++
		if !s.osdUp(o) {
			down = append(down, fmt.Sprintf("osd.%d (root=default,host=%s) is down", o.ID, o.Host))
			hostDown[o.Host]++
		}
	}
	if len(down) > 0 {
		out = append(out, cephCheck{Code: "OSD_DOWN", Severity: "HEALTH_WARN", Message: fmt.Sprintf("%d osds down", len(down)), Count: len(down), Detail: down, Blocks: blocksAll})
	}
	var hd []string
	for _, h := range sortedKeys(hostDown) {
		if hostDown[h] == hostAll[h] {
			hd = append(hd, fmt.Sprintf("host %s (root=default) (%d osds) is down", h, hostAll[h]))
		}
	}
	if len(hd) > 0 {
		out = append(out, cephCheck{Code: "OSD_HOST_DOWN", Severity: "HEALTH_WARN", Message: fmt.Sprintf("%d host (%d osds) down", len(hd), len(down)), Count: len(hd), Detail: hd, Blocks: blocksAll})
	}
	mons := c.daemons("mon")
	var monDown, quorum []string
	for _, m := range mons {
		if s.cephUp(m) {
			quorum = append(quorum, m.ID)
		} else {
			monDown = append(monDown, fmt.Sprintf("mon.%s (rank %d) addr %s is down (out of quorum)", m.ID, s.monRank(m), s.monAddrs(m)))
		}
	}
	if len(monDown) > 0 {
		out = append(out, cephCheck{Code: "MON_DOWN", Severity: "HEALTH_WARN",
			Message: fmt.Sprintf("%d/%d mons down, quorum %s", len(monDown), len(mons), strings.Join(quorum, ",")), Count: len(monDown), Detail: monDown, Blocks: blocksAll})
	}
	if s.activeMgr() == nil {
		out = append(out, cephCheck{Code: "MGR_DOWN", Severity: "HEALTH_WARN", Message: "no active mgr", Count: 1, Blocks: map[string]int{"mon": 0, "mgr": 0, "mds": 0, "osd": 1}})
	}
	roles := s.mdsRoles()
	var offline []string
	for _, fs := range c.FS {
		if roles.active[fs.Name] == nil {
			offline = append(offline, fmt.Sprintf("fs %s is offline because no MDS is active for it.", fs.Name))
		}
	}
	if len(offline) > 0 {
		out = append(out, cephCheck{Code: "MDS_ALL_DOWN", Severity: "HEALTH_ERR", Message: fmt.Sprintf("%d filesystem is offline", len(offline)), Count: len(offline), Detail: offline, Blocks: blocksAll})
	}
	if n := len(c.OSDs); n < 3 {
		out = append(out, cephCheck{Code: "TOO_FEW_OSDS", Severity: "HEALTH_WARN", Message: fmt.Sprintf("OSD count %d < osd_pool_default_size 3", n), Count: 1, Blocks: blocksNone})
	}
	states, deg, total := s.cephPGs()
	if deg > 0 {
		pgs := 0
		for k, v := range states {
			if strings.Contains(k, "degraded") {
				pgs += v
			}
		}
		msg := fmt.Sprintf("Degraded data redundancy: %d/%d objects degraded (%.3f%%), %d pgs degraded", deg, total, float64(deg)/float64(total)*100, pgs)
		if n := states["active+undersized+degraded"] + states["undersized+degraded+peered"]; n > 0 {
			msg += fmt.Sprintf(", %d pgs undersized", n)
		}
		out = append(out, cephCheck{Code: "PG_DEGRADED", Severity: "HEALTH_WARN", Message: msg, Count: pgs, Blocks: blocksAll})
	}
	if n := states["undersized+degraded+peered"]; n > 0 {
		out = append(out, cephCheck{Code: "PG_AVAILABILITY", Severity: "HEALTH_WARN", Message: fmt.Sprintf("Reduced data availability: %d pgs inactive", n), Count: n, Blocks: blocksAll})
	}
	var solo []string
	for _, p := range c.Pools {
		if p.Size == 1 {
			solo = append(solo, fmt.Sprintf("pool '%s' has no replicas configured", p.Name))
		}
	}
	if len(solo) > 0 {
		out = append(out, cephCheck{Code: "POOL_NO_REDUNDANCY", Severity: "HEALTH_WARN", Message: fmt.Sprintf("%d pool(s) have no replicas configured", len(solo)), Count: len(solo), Detail: solo, Blocks: blocksNone})
	}
	return out
}

func (s *Server) cephSetFlags() []string {
	var out []string
	for _, f := range s.cephFlagNames() {
		if s.st.ceph.Flags[f] {
			out = append(out, f)
		}
	}
	return out
}

func (c *cephState) mute(code string) *cephMute {
	for _, m := range c.Mutes {
		if m.Code == code {
			return m
		}
	}
	return nil
}

// cephHealth is the health object of the status, and the status itself.
func (s *Server) cephHealth() map[string]any {
	c := s.st.ceph
	checks := map[string]any{}
	status := "HEALTH_OK"
	rank := map[string]int{"HEALTH_OK": 0, "HEALTH_WARN": 1, "HEALTH_ERR": 2}
	mutes := []map[string]any{}
	for _, k := range s.cephChecks() {
		m := c.mute(k.Code)
		var detail []map[string]any
		for _, d := range k.Detail {
			detail = append(detail, map[string]any{"message": d})
		}
		if detail == nil {
			detail = []map[string]any{}
		}
		e := map[string]any{"severity": k.Severity, "summary": map[string]any{"message": k.Message, "count": k.Count}, "detail": detail, "muted": m != nil}
		if s.atLeast("9.3") {
			e["blocks-restart"] = k.Blocks
		}
		checks[k.Code] = e
		if m != nil {
			mm := map[string]any{"code": k.Code, "summary": k.Message, "count": k.Count, "sticky": m.Sticky}
			if !m.Until.IsZero() {
				mm["ttl"] = m.Until.Format("2006-01-02T15:04:05.000000-0700")
			}
			mutes = append(mutes, mm)
			continue
		}
		if rank[k.Severity] > rank[status] {
			status = k.Severity
		}
	}
	return map[string]any{"status": status, "checks": checks, "mutes": mutes}
}

func (s *Server) activeMgr() *cephDaemon {
	c := s.st.ceph
	if d := c.daemon("mgr", c.ActiveMgr); d != nil && s.cephUp(d) {
		return d
	}
	for _, d := range c.daemons("mgr") {
		if s.cephUp(d) {
			c.ActiveMgr = d.ID
			return d
		}
	}
	return nil
}

type mdsRoleMap struct {
	active map[string]*cephDaemon // file system → its active MDS
	fsOf   map[*cephDaemon]string // active MDS → file system
}

// mdsRoles gives each file system (by name) the first running MDS (by ID) that is still free;
// the others are standby.
func (s *Server) mdsRoles() mdsRoleMap {
	r := mdsRoleMap{active: map[string]*cephDaemon{}, fsOf: map[*cephDaemon]string{}}
	var free []*cephDaemon
	for _, d := range s.st.ceph.daemons("mds") {
		if s.cephUp(d) {
			free = append(free, d)
		}
	}
	fs := append([]*cephFS(nil), s.st.ceph.FS...)
	sort.Slice(fs, func(i, j int) bool { return fs[i].Name < fs[j].Name })
	for _, f := range fs {
		if len(free) == 0 {
			break
		}
		r.active[f.Name], r.fsOf[free[0]] = free[0], f.Name
		free = free[1:]
	}
	return r
}

func (s *Server) monRank(m *cephDaemon) int {
	for i, d := range s.st.ceph.daemons("mon") {
		if d == m {
			return i
		}
	}
	return -1
}

func (s *Server) hostIP(host string) string {
	if n := s.st.nodeByName[host]; n != nil {
		return n.IP
	}
	return host
}

func (s *Server) monAddrs(m *cephDaemon) string {
	ip := s.hostIP(m.Host)
	return fmt.Sprintf("[v2:%s:3300/0,v1:%s:6789/0]", ip, ip)
}

// rates vary slowly with the clock so the dashboard's graphs move.
func (s *Server) cephRates() (rb, wb, ro, wo int64) {
	t := float64(s.clock.Now().Unix())
	rb = int64(18e6 + 12e6*math.Sin(t/47))
	wb = int64(6e6 + 4e6*math.Sin(t/31+1))
	ro = int64(420 + 300*math.Sin(t/53))
	wo = int64(160 + 110*math.Sin(t/29+2))
	return
}

func (s *Server) cephStatus() map[string]any {
	c := s.st.ceph
	now := s.clock.Now()
	var used, total int64
	inOSD, upOSD := 0, 0
	for _, o := range c.OSDs {
		if o.In {
			inOSD++
			total += o.Size
		}
		if s.osdUp(o) {
			upOSD++
		}
	}
	var data int64
	for _, p := range c.Pools {
		data += p.Data
		used += p.Data * int64(p.Size)
	}
	used += int64(len(c.OSDs)) * 1_100_000_000 // BlueStore overhead
	states, deg, objTotal := s.cephPGs()
	var byState []map[string]any
	num := 0
	for _, k := range sortedKeys(states) {
		if states[k] > 0 {
			byState = append(byState, map[string]any{"state_name": k, "count": states[k]})
			num += states[k]
		}
	}
	rb, wb, ro, wo := s.cephRates()
	pgmap := map[string]any{"pgs_by_state": byState, "num_pgs": num, "num_pools": len(c.Pools), "num_objects": objTotal / 3,
		"data_bytes": data, "bytes_used": used, "bytes_avail": total - used, "bytes_total": total,
		"read_bytes_sec": rb, "write_bytes_sec": wb, "read_op_per_sec": ro, "write_op_per_sec": wo}
	progress := map[string]any{}
	if deg > 0 {
		pgmap["degraded_objects"], pgmap["degraded_total"], pgmap["degraded_ratio"] = deg, objTotal, float64(deg)/float64(objTotal)
	}
	if now.Before(c.RecoverTo) && states["active+recovering+degraded"] > 0 {
		pgmap["recovering_objects_per_sec"], pgmap["recovering_bytes_per_sec"] = 37, int64(152e6)
		done := now.Sub(c.RecoverAt).Seconds() / c.RecoverTo.Sub(c.RecoverAt).Seconds()
		progress["4b2f6c1e-9d3a-4f7e-8a1b-2c3d4e5f6a7b"] = map[string]any{
			"message":  fmt.Sprintf("Global Recovery Event (%ds)\n      [%s%s] ", int(now.Sub(c.RecoverAt).Seconds()), strings.Repeat("=", int(done*28)), strings.Repeat(".", 28-int(done*28))),
			"progress": done, "add_to_ceph_s": true,
		}
	}
	var quorum []int
	var quorumNames []string
	var mons []map[string]any
	for i, m := range c.daemons("mon") {
		ip := s.hostIP(m.Host)
		mons = append(mons, map[string]any{"name": m.ID, "rank": i, "addr": ip + ":6789/0", "public_addr": ip + ":6789/0",
			"public_addrs": map[string]any{"addrvec": []map[string]any{{"type": "v2", "addr": ip + ":3300", "nonce": 0}, {"type": "v1", "addr": ip + ":6789", "nonce": 0}}}})
		if s.cephUp(m) {
			quorum = append(quorum, i)
			quorumNames = append(quorumNames, m.ID)
		}
	}
	mgrmap := map[string]any{"available": false, "active_name": "", "standbys": []map[string]any{}, "modules": []string{"iostat", "nfs", "restful"}}
	if a := s.activeMgr(); a != nil {
		var sb []map[string]any
		for _, d := range c.daemons("mgr") {
			if d != a && s.cephUp(d) {
				sb = append(sb, map[string]any{"name": d.ID, "gid": 234100 + len(sb)})
			}
		}
		if sb == nil {
			sb = []map[string]any{}
		}
		mgrmap["available"], mgrmap["active_name"], mgrmap["active_addr"], mgrmap["standbys"] = true, a.ID, s.hostIP(a.Host)+":6801/2478329770", sb
	}
	roles := s.mdsRoles()
	byRank := []map[string]any{}
	standby := 0
	for i, f := range c.FS {
		if a := roles.active[f.Name]; a != nil {
			byRank = append(byRank, map[string]any{"filesystem_id": i + 1, "rank": 0, "name": a.ID, "status": "up:active", "gid": 234123 + i})
		}
	}
	for _, d := range c.daemons("mds") {
		if s.cephUp(d) && roles.fsOf[d] == "" {
			standby++
		}
	}
	fsmap := map[string]any{"epoch": 30, "id": 1, "up": len(byRank), "in": len(c.FS), "max": 1, "by_rank": byRank, "up:standby": standby}
	return map[string]any{
		"fsid": c.FSID, "health": s.cephHealth(), "election_epoch": 36, "quorum": quorum, "quorum_names": quorumNames,
		"quorum_age": int(now.Sub(c.LogStart).Seconds()),
		"monmap":     map[string]any{"epoch": 3, "fsid": c.FSID, "min_mon_release_name": cephRelease(s.cephInstalledVersion()), "mons": mons},
		"osdmap":     map[string]any{"epoch": 500 + c.Seq, "num_osds": len(c.OSDs), "num_up_osds": upOSD, "num_in_osds": inOSD, "num_remapped_pgs": 0},
		"pgmap":      pgmap, "fsmap": fsmap, "mgrmap": mgrmap, "progress_events": progress,
		"servicemap": map[string]any{"epoch": 334, "modified": now.Format(time.RFC3339Nano), "services": map[string]any{}},
	}
}

func handleCephStatus(c *ctx) (any, *apiError) {
	if c.vars["node"] != "" {
		if _, err := c.node(); err != nil {
			return nil, err
		}
	}
	if _, err := c.cephAudit(); err != nil {
		return nil, err
	}
	return c.s.cephStatus(), nil
}

// --- metadata ---

func (s *Server) daemonMeta(d *cephDaemon) map[string]any {
	n := s.st.nodeByName[d.Host]
	m := map[string]any{
		"name": d.ID, "hostname": d.Host, "ceph_version": cephFullVersion(d.Version), "ceph_version_short": d.Version,
		"ceph_release": cephRelease(d.Version), "arch": "x86_64", "os": "Linux", "distro": "debian", "distro_version": "13",
		"distro_description": "Debian GNU/Linux 13 (trixie)", "kernel_version": s.ver.kernel, "cpu": n.CPUModel,
		"mem_total_kb": strconv.FormatInt(n.MemTotal/1024, 10), "mem_swap_kb": "0", "service": true, "direxists": true,
	}
	ip := s.hostIP(d.Host)
	switch d.Kind {
	case "mon":
		m["addrs"] = s.monAddrs(d)
		m["ceph_version_when_created"] = cephFullVersion(s.cephInstalledVersion())
	case "mgr":
		m["addr"], m["addrs"] = ip, ip+":0/2624990550"
	case "mds":
		m["addr"] = fmt.Sprintf("[v2:%s:6800/%d,v1:%s:6801/%d]", ip, d.Nonce, ip, d.Nonce)
	}
	return m
}

func (s *Server) osdAddr(o *cephOSD, port int) string {
	ip := s.hostIP(o.Host)
	nonce := 169062283 + o.ID*1013
	return fmt.Sprintf("[v2:%s:%d/%d,v1:%s:%d/%d]", ip, port, nonce, ip, port+1, nonce)
}

func (s *Server) osdMeta(o *cephOSD) map[string]any {
	n := s.st.nodeByName[o.Host]
	dev := strings.TrimPrefix(o.Dev, "/dev/")
	return map[string]any{
		"id": o.ID, "hostname": o.Host, "ceph_version": cephFullVersion(o.Version), "ceph_version_short": o.Version,
		"ceph_release": cephRelease(o.Version), "osd_objectstore": "bluestore", "osd_data": fmt.Sprintf("/var/lib/ceph/osd/ceph-%d", o.ID),
		"default_device_class": o.Class, "bluestore_bdev_dev_node": "/dev/dm-0", "bluestore_bdev_size": strconv.FormatInt(o.Size, 10),
		"bluefs_dedicated_db": boolStr(o.DB != ""), "bluefs_dedicated_wal": boolStr(o.WAL != ""), "rotational": boolStr(o.Class == "hdd"),
		"device_ids": dev + "=" + strings.ReplaceAll(dev, "/", "_"), "devices": dev, "front_addr": s.osdAddr(o, 6802), "back_addr": s.osdAddr(o, 6804),
		"hb_front_addr": s.osdAddr(o, 6806), "hb_back_addr": s.osdAddr(o, 6808), "arch": "x86_64", "os": "Linux", "distro": "debian",
		"distro_description": "Debian GNU/Linux 13 (trixie)", "kernel_version": s.ver.kernel, "cpu": n.CPUModel,
		"mem_total_kb": strconv.FormatInt(n.MemTotal/1024, 10), "created_at": o.Created.UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func handleCephMetadata(c *ctx) (any, *apiError) {
	cs, err := c.cephAudit()
	if err != nil {
		return nil, err
	}
	scope, err := c.enumParam("scope", "all", "all", "versions")
	if err != nil {
		return nil, err
	}
	nodes := map[string]any{}
	for _, name := range sortedKeys(cs.Installed) {
		v := cs.Installed[name]
		nodes[name] = map[string]any{"buildcommit": cephCommit(v), "version": map[string]any{"str": v, "parts": strings.Split(v, ".")}}
	}
	if scope == "versions" {
		return map[string]any{"node": nodes}, nil
	}
	out := map[string]any{"node": nodes}
	for _, kind := range []string{"mon", "mgr", "mds"} {
		m := map[string]any{}
		for _, d := range cs.daemons(kind) {
			m[d.ID+"@"+d.Host] = c.s.daemonMeta(d)
		}
		out[kind] = m
	}
	var osds []map[string]any
	for _, o := range cs.sortedOSDs() {
		osds = append(osds, c.s.osdMeta(o))
	}
	if osds == nil {
		osds = []map[string]any{}
	}
	out["osd"] = osds
	return out, nil
}

func (c *cephState) sortedOSDs() []*cephOSD {
	out := append([]*cephOSD(nil), c.OSDs...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// --- flags and mutes ---

func handleCephFlags(c *ctx) (any, *apiError) {
	cs, err := c.cephReady()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, f := range cephFlagDesc {
		if f.name == "noautoscale" && !c.s.atLeast("9.3") {
			continue
		}
		out = append(out, map[string]any{"name": f.name, "description": f.desc, "value": boolInt(cs.Flags[f.name])})
	}
	return out, nil
}

func handleCephSetFlags(c *ctx) (any, *apiError) {
	cs, err := c.cephModify()
	if err != nil {
		return nil, err
	}
	allowed := c.s.cephFlagNames()
	set := map[string]bool{}
	for k := range c.params {
		if !contains(allowed, k) {
			return nil, paramErr1(k, "property is not defined in schema and the schema does not allow additional properties")
		}
		v, err := c.boolParam(k)
		if err != nil {
			return nil, err
		}
		set[k] = v
	}
	var lines []taskLine
	for _, f := range allowed {
		if v, ok := set[f]; ok {
			word := "set"
			if !v {
				word = "unset"
			}
			lines = append(lines, taskLine{0, word + " " + f})
		}
	}
	t := c.s.startTask(c.s.apiNode(), "cephsetflags", "", c.who.authID(), time.Second, lines, func() string {
		for f, v := range set {
			if cs.Flags[f] != v {
				cs.Flags[f] = v
				cs.Seq++
			}
		}
		return "OK"
	})
	return t.UPID, nil
}

func (c *ctx) cephFlagVar() (string, *apiError) {
	f := c.vars["flag"]
	if !contains(c.s.cephFlagNames(), f) {
		return "", paramErr1("flag", fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", f, strings.Join(c.s.cephFlagNames(), ", ")))
	}
	return f, nil
}

func handleCephFlag(c *ctx) (any, *apiError) {
	cs, err := c.cephReady()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	f, err := c.cephFlagVar()
	if err != nil {
		return nil, err
	}
	return boolInt(cs.Flags[f]), nil
}

func handleCephSetFlag(c *ctx) (any, *apiError) {
	cs, err := c.cephModify()
	if err != nil {
		return nil, err
	}
	f, err := c.cephFlagVar()
	if err != nil {
		return nil, err
	}
	if !c.has("value") {
		return nil, paramErr1("value", "property is missing and it is not optional")
	}
	v, err := c.boolParam("value")
	if err != nil {
		return nil, err
	}
	if cs.Flags[f] != v {
		cs.Flags[f] = v
		cs.Seq++
	}
	return nil, nil
}

var ttlRe = regexp.MustCompile(`^\d+[ \t]*(s|sec|seconds?|m|min|minutes?|h|hr|hours?|d|days?|w|wk|weeks?|mo|months?|y|yr|years?)([ \t]*\d+[ \t]*(s|sec|seconds?|m|min|minutes?|h|hr|hours?|d|days?|w|wk|weeks?|mo|months?|y|yr|years?))*$`)
var ttlPartRe = regexp.MustCompile(`(\d+)[ \t]*([a-z]+)`)
var muteCodeRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)

func parseTTL(v string) time.Duration {
	var d time.Duration
	for _, m := range ttlPartRe.FindAllStringSubmatch(v, -1) {
		n, _ := strconv.Atoi(m[1])
		unit := time.Second
		switch {
		case m[2] == "mo" || strings.HasPrefix(m[2], "month"):
			unit = 30 * 24 * time.Hour
		case strings.HasPrefix(m[2], "m"):
			unit = time.Minute
		case strings.HasPrefix(m[2], "h"):
			unit = time.Hour
		case strings.HasPrefix(m[2], "d"):
			unit = 24 * time.Hour
		case strings.HasPrefix(m[2], "w"):
			unit = 7 * 24 * time.Hour
		case strings.HasPrefix(m[2], "y"):
			unit = 365 * 24 * time.Hour
		}
		d += time.Duration(n) * unit
	}
	return d
}

func (s *Server) cephV93(c *ctx) *apiError {
	if !s.atLeast("9.3") {
		return errf(http.StatusNotImplemented, "Method '%s %s' not implemented", c.r.Method, c.r.URL.Path)
	}
	return nil
}

func handleCephMutes(c *ctx) (any, *apiError) {
	if err := c.s.cephV93(c); err != nil {
		return nil, err
	}
	cs, err := c.cephAudit()
	if err != nil {
		return nil, err
	}
	msg := map[string]string{}
	for _, k := range c.s.cephChecks() {
		msg[k.Code] = k.Message
	}
	out := []map[string]any{}
	for _, m := range cs.Mutes {
		e := map[string]any{"code": m.Code, "summary": msg[m.Code], "sticky": boolInt(m.Sticky)}
		if m.Sticky {
			e["summary"] = ""
		}
		if !m.Until.IsZero() {
			e["ttl"] = m.Until.Format("2006-01-02T15:04:05.000000-0700")
		}
		out = append(out, e)
	}
	return out, nil
}

func handleCephMute(c *ctx) (any, *apiError) {
	if err := c.s.cephV93(c); err != nil {
		return nil, err
	}
	cs, err := c.cephModify()
	if err != nil {
		return nil, err
	}
	code := c.vars["code"]
	if !muteCodeRe.MatchString(code) || len(code) > 64 {
		return nil, paramErr1("code", "value does not match the regex pattern")
	}
	if !c.has("value") {
		return nil, paramErr1("value", "property is missing and it is not optional")
	}
	on, err := c.boolParam("value")
	if err != nil {
		return nil, err
	}
	ttl := c.str("ttl")
	if ttl != "" && !ttlRe.MatchString(ttl) {
		return nil, paramErr1("ttl", "value does not match the regex pattern")
	}
	sticky, err := c.boolParam("sticky")
	if err != nil {
		return nil, err
	}
	if !on {
		keep := cs.Mutes[:0]
		for _, m := range cs.Mutes {
			if m.Code != code {
				keep = append(keep, m)
			}
		}
		cs.Mutes = keep
		return nil, nil
	}
	found := false
	for _, k := range c.s.cephChecks() {
		if k.Code == code {
			found = true
		}
	}
	if !found {
		return nil, paramErr1("code", fmt.Sprintf("cannot mute '%s', ceph does not currently report it", code))
	}
	m := cs.mute(code)
	if m == nil {
		m = &cephMute{Code: code}
		cs.Mutes = append(cs.Mutes, m)
	}
	m.Sticky, m.Until = sticky, time.Time{}
	if ttl != "" {
		m.Until = c.s.clock.Now().Add(parseTTL(ttl))
	}
	return nil, nil
}

// --- daemons ---

var cephIDRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?$`)

func (c *ctx) cephNode() (*node, *cephState, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, nil, err
	}
	cs, err := c.cephReady()
	return n, cs, err
}

func (s *Server) daemonList(kind string) []map[string]any {
	c := s.st.ceph
	out := []map[string]any{}
	activeMgr, roles := s.activeMgr(), s.mdsRoles()
	for _, d := range c.daemons(kind) {
		up := s.cephUp(d)
		e := map[string]any{"name": d.ID, "host": d.Host, "service": true, "direxists": true,
			"ceph_version": cephFullVersion(d.Version), "ceph_version_short": d.Version}
		ip := s.hostIP(d.Host)
		switch kind {
		case "mon":
			e["addr"], e["rank"], e["quorum"], e["state"] = ip+":6789/0", s.monRank(d), boolInt(up), "running"
			if !up {
				e["state"] = "stopped"
			}
		case "mgr":
			e["addr"], e["state"] = ip, "standby"
			if !up {
				e["state"] = "stopped"
			} else if d == activeMgr {
				e["state"] = "active"
			}
		case "mds":
			e["standby_replay"] = false
			switch {
			case !up:
				e["state"], e["addr"] = "stopped", d.Host
			case roles.fsOf[d] != "":
				e["state"], e["rank"], e["fs_name"], e["addr"] = "up:active", 0, roles.fsOf[d], fmt.Sprintf("%s:6801/%d", ip, d.Nonce)
			default:
				e["state"], e["rank"], e["addr"] = "up:standby", -1, fmt.Sprintf("%s:6801/%d", ip, d.Nonce)
			}
		}
		out = append(out, e)
	}
	return out
}

func handleCephDaemons(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if _, err := c.node(); err != nil {
			return nil, err
		}
		if _, err := c.cephAudit(); err != nil {
			return nil, err
		}
		return c.s.daemonList(kind), nil
	}
}

var daemonTitle = map[string]string{"mon": "Ceph cluster monitor daemon", "mgr": "Ceph cluster manager daemon",
	"mds": "Ceph metadata server daemon", "osd": "Ceph object storage daemon"}

func (s *Server) cephJournal(n *node, unit, msg string) {
	ns := s.sysOf(n)
	ns.Journal = append(ns.Journal, jEntry{T: s.clock.Now().UnixMicro(), ID: "systemd", PID: 1, Unit: unit, Msg: msg, P: 6, Boot: 1})
}

// cephBootJournal: every daemon of a node started with it.
func (s *Server) cephBootJournal(n *node, boot time.Time) []jEntry {
	c := s.ceph()
	if c == nil {
		return nil
	}
	var out []jEntry
	add := func(i int, unit, title string) {
		out = append(out, jEntry{T: boot.Add(8*time.Second + time.Duration(i)*50*time.Millisecond).UnixMicro(), ID: "systemd", PID: 1,
			Unit: unit, Msg: fmt.Sprintf("Started %s - %s.", unit, title), P: 6, Boot: 1})
	}
	i := 0
	for _, d := range c.Daemons {
		if d.Host == n.Name {
			add(i, fmt.Sprintf("ceph-%s@%s.service", d.Kind, d.ID), fmt.Sprintf("%s %s", daemonTitle[d.Kind], d.ID))
			i++
		}
	}
	for _, o := range c.OSDs {
		if o.Host == n.Name {
			add(i, fmt.Sprintf("ceph-osd@%d.service", o.ID), fmt.Sprintf("%s osd.%d", daemonTitle["osd"], o.ID))
			i++
		}
	}
	return out
}

func handleCephCreateMon(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	id := c.vars["monid"]
	if id == "" {
		id = n.Name
	}
	if !cephIDRe.MatchString(id) {
		return nil, paramErr1("monid", "value does not match the regex pattern")
	}
	addr := n.IP
	if a := c.str("mon-address"); a != "" {
		addr = strings.Split(a, ",")[0]
	}
	for _, d := range cs.daemons("mon") {
		if d.Host == n.Name || c.s.hostIP(d.Host) == addr {
			return nil, internalErr("monitor address '%s' already in use", addr)
		}
		if d.ID == id {
			return nil, internalErr("monitor '%s' already exists", id)
		}
	}
	lines := []taskLine{
		{0, "creating new monitor keyring"},
		{time.Second, "creating /etc/pve/priv/ceph.mon.keyring"},
		{2 * time.Second, fmt.Sprintf("monmaptool: monmap file /tmp/monmap\nmonmaptool: set fsid to %s", cs.FSID)},
		{3 * time.Second, fmt.Sprintf("Created symlink '/etc/systemd/system/ceph-mon.target.wants/ceph-mon@%s.service' -> '/usr/lib/systemd/system/ceph-mon@.service'.", id)},
	}
	t := c.s.startTask(n.Name, "cephcreatemon", "mon."+id, c.who.authID(), 4*time.Second, lines, func() string {
		cs.Daemons = append(cs.Daemons, &cephDaemon{Kind: "mon", ID: id, Host: n.Name, Running: true, Version: cs.Installed[n.Name]})
		c.s.cephJournal(n, fmt.Sprintf("ceph-mon@%s.service", id), fmt.Sprintf("Started ceph-mon@%s.service - %s %s.", id, daemonTitle["mon"], id))
		cs.log(c.s.clock.Now(), fmt.Sprintf("mon.%s calling monitor election", id))
		return "OK"
	})
	return t.UPID, nil
}

func handleCephDestroyMon(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	id := c.vars["monid"]
	d := cs.daemon("mon", id)
	if d == nil || d.Host != n.Name {
		return nil, internalErr("monitor filesystem '/var/lib/ceph/mon/ceph-%s' does not exist on this node", id)
	}
	if len(cs.daemons("mon")) <= 1 {
		return nil, internalErr("can't remove last monitor")
	}
	lines := []taskLine{{0, fmt.Sprintf("Removed '/etc/systemd/system/ceph-mon.target.wants/ceph-mon@%s.service'.", id)}}
	t := c.s.startTask(n.Name, "cephdestroymon", "mon."+id, c.who.authID(), 3*time.Second, lines, func() string {
		c.s.removeDaemon(d)
		c.s.cephJournal(n, fmt.Sprintf("ceph-mon@%s.service", id), fmt.Sprintf("Stopped ceph-mon@%s.service - %s %s.", id, daemonTitle["mon"], id))
		return "OK"
	})
	return t.UPID, nil
}

func (s *Server) removeDaemon(d *cephDaemon) {
	c := s.st.ceph
	for i, x := range c.Daemons {
		if x == d {
			c.Daemons = append(c.Daemons[:i], c.Daemons[i+1:]...)
			return
		}
	}
}

func handleCephCreateMgr(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, cs, err := c.cephNode()
		if err != nil {
			return nil, err
		}
		if err := c.require("/", "Sys.Modify"); err != nil {
			return nil, err
		}
		key := "id"
		if kind == "mds" {
			key = "name"
		}
		id := c.vars[key]
		if id == "" {
			id = n.Name
		}
		if !cephIDRe.MatchString(id) {
			return nil, paramErr1(key, "value does not match the regex pattern")
		}
		if kind == "mds" {
			if _, err := c.boolParam("hotstandby"); err != nil {
				return nil, err
			}
		}
		exists := cs.daemon(kind, id)
		typ := "cephcreate" + kind
		user := c.who.authID()
		if exists != nil {
			msg := fmt.Sprintf("ceph manager directory '/var/lib/ceph/mgr/ceph-%s' already exists", id)
			if kind == "mds" {
				msg = fmt.Sprintf("MDS '%s' already referenced in ceph config, abort!", id)
			}
			return c.s.failTask(n.Name, typ, kind+"."+id, user, time.Second, msg).UPID, nil
		}
		var lines []taskLine
		if kind == "mds" {
			lines = []taskLine{{0, fmt.Sprintf("creating MDS directory '/var/lib/ceph/mds/ceph-%s'", id)},
				{time.Second, fmt.Sprintf("creating keys for 'mds.%s'", id)}, {2 * time.Second, fmt.Sprintf("setting ceph as owner for service directory")},
				{2 * time.Second, fmt.Sprintf("enabling service 'ceph-mds@%s.service'", id)}, {3 * time.Second, fmt.Sprintf("starting service 'ceph-mds@%s.service'", id)}}
		} else {
			lines = []taskLine{{0, fmt.Sprintf("creating manager directory '/var/lib/ceph/mgr/ceph-%s'", id)},
				{time.Second, fmt.Sprintf("creating keys for 'mgr.%s'", id)}, {2 * time.Second, "setting owner for directory"},
				{2 * time.Second, fmt.Sprintf("enabling service 'ceph-mgr@%s.service'", id)}, {3 * time.Second, fmt.Sprintf("starting service 'ceph-mgr@%s.service'", id)}}
		}
		t := c.s.startTask(n.Name, typ, kind+"."+id, user, 4*time.Second, lines, func() string {
			cs.Daemons = append(cs.Daemons, &cephDaemon{Kind: kind, ID: id, Host: n.Name, Running: true, Version: cs.Installed[n.Name], Nonce: 1200000000 + len(cs.Daemons)*7919})
			if kind == "mgr" && cs.pool(".mgr") == nil {
				cs.Pools = append(cs.Pools, &cephPool{ID: cs.nextPoolID(), Name: ".mgr", Size: 3, MinSize: 2, PGs: 1, PGMin: 1, Autoscale: "on", Rule: "replicated_rule", App: "mgr", Type: "replicated", Data: 594199})
			}
			c.s.cephJournal(n, fmt.Sprintf("ceph-%s@%s.service", kind, id), fmt.Sprintf("Started ceph-%s@%s.service - %s %s.", kind, id, daemonTitle[kind], id))
			return "OK"
		})
		return t.UPID, nil
	}
}

func handleCephDestroyMgr(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, cs, err := c.cephNode()
		if err != nil {
			return nil, err
		}
		if err := c.require("/", "Sys.Modify"); err != nil {
			return nil, err
		}
		key := "id"
		if kind == "mds" {
			key = "name"
		}
		id := c.vars[key]
		d := cs.daemon(kind, id)
		typ := "cephdestroy" + kind
		user := c.who.authID()
		if kind == "mgr" && (d == nil || d.Host != n.Name) {
			return c.s.failTask(n.Name, typ, "mgr."+id, user, time.Second, fmt.Sprintf("ceph manager directory '/var/lib/ceph/mgr/ceph-%s' not found", id)).UPID, nil
		}
		lines := []taskLine{{0, fmt.Sprintf("stopping service 'ceph-%s@%s.service'", kind, id)}}
		if d == nil || d.Host != n.Name {
			lines = append(lines, taskLine{0, fmt.Sprintf("cannot cleanup MDS %s directory, '/var/lib/ceph/mds/ceph-%s' not found", id, id)})
		} else {
			lines = append(lines, taskLine{time.Second, fmt.Sprintf("removing %s directory '/var/lib/ceph/%s/ceph-%s'", map[string]string{"mgr": "manager", "mds": "MDS"}[kind], kind, id)})
		}
		lines = append(lines, taskLine{time.Second, fmt.Sprintf("removing ceph auth for '%s.%s'", kind, id)})
		t := c.s.startTask(n.Name, typ, kind+"."+id, user, 2*time.Second, lines, func() string {
			if d != nil && d.Host == n.Name {
				c.s.removeDaemon(d)
				c.s.cephJournal(n, fmt.Sprintf("ceph-%s@%s.service", kind, id), fmt.Sprintf("Stopped ceph-%s@%s.service - %s %s.", kind, id, daemonTitle[kind], id))
			}
			return "OK"
		})
		return t.UPID, nil
	}
}

var serviceRe = regexp.MustCompile(`^(ceph|mon|mds|osd|mgr)(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)?$`)

// handleCephService runs start, stop or restart for the matching daemons of the handling node.
func handleCephService(action string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, _, err := c.cephNode()
		if err != nil {
			return nil, err
		}
		if err := c.require("/", "Sys.Modify"); err != nil {
			return nil, err
		}
		svc := c.str("service")
		if svc == "" {
			svc = "ceph.target"
		} else if !serviceRe.MatchString(svc) {
			return nil, paramErr1("service", "value does not match the regex pattern")
		}
		kind, id, _ := strings.Cut(strings.TrimSuffix(svc, ".target"), ".")
		typ := map[string]string{"start": "srvstart", "stop": "srvstop", "restart": "srvrestart"}[action]
		t := c.s.startTask(n.Name, typ, svc, c.who.authID(), time.Second, nil, func() string {
			c.s.cephServiceAction(n, kind, id, action)
			return "OK"
		})
		return t.UPID, nil
	}
}

// cephServiceAction applies an action to the daemons of node n that match kind (ceph = all) and id.
func (s *Server) cephServiceAction(n *node, kind, id, action string) {
	cs := s.st.ceph
	now := s.clock.Now()
	word := map[string]string{"start": "Started", "stop": "Stopped", "restart": "Started"}[action]
	for _, d := range cs.Daemons {
		if d.Host != n.Name || kind != "ceph" && d.Kind != kind || id != "" && d.ID != id {
			continue
		}
		d.Running = action != "stop"
		if action == "restart" || action == "start" {
			d.Version = cs.Installed[n.Name]
		}
		unit := fmt.Sprintf("ceph-%s@%s.service", d.Kind, d.ID)
		s.cephJournal(n, unit, fmt.Sprintf("%s %s - %s %s.", word, unit, daemonTitle[d.Kind], d.ID))
	}
	for _, o := range cs.OSDs {
		if o.Host != n.Name || kind != "ceph" && kind != "osd" || id != "" && strconv.Itoa(o.ID) != id {
			continue
		}
		was := o.Up
		o.Up = action != "stop" && !cs.Flags["noup"]
		if action != "stop" {
			o.Version = cs.Installed[n.Name]
			o.PID += 97
		}
		unit := fmt.Sprintf("ceph-osd@%d.service", o.ID)
		s.cephJournal(n, unit, fmt.Sprintf("%s %s - %s osd.%d.", word, unit, daemonTitle["osd"], o.ID))
		if was != o.Up {
			cs.Seq++
			if o.Up {
				cs.log(now, fmt.Sprintf("osd.%d %s boot", o.ID, s.osdAddr(o, 6802)))
				s.cephRecover()
			} else {
				cs.log(now, fmt.Sprintf("osd.%d marked itself down and dead", o.ID))
			}
		}
	}
}

// --- OSDs ---

func (s *Server) osdTree() map[string]any {
	cs := s.st.ceph
	hosts := map[string][]*cephOSD{}
	for _, o := range cs.sortedOSDs() {
		hosts[o.Host] = append(hosts[o.Host], o)
	}
	var used, total int64
	for _, p := range cs.Pools {
		used += p.Data * int64(p.Size)
	}
	for _, o := range cs.OSDs {
		if o.In {
			total += o.Size
		}
	}
	states, _, _ := s.cephPGs()
	num := 0
	for _, v := range states {
		num += v
	}
	var children []map[string]any
	for i, name := range s.sortedNodeNames() {
		list := hosts[name]
		if len(list) == 0 {
			continue
		}
		var kids []map[string]any
		for _, o := range list {
			st := "up"
			if !s.osdUp(o) {
				st = "down"
			}
			var u int64
			pgs := 0
			if o.In && total > 0 {
				u = int64(float64(used)*float64(o.Size)/float64(total)) + 1_100_000_000
				pgs = num * 3 / max(1, len(cs.OSDs))
			}
			var dbdev, waldev any
			if o.DB != "" {
				dbdev = "/dev/dm-1"
			}
			if o.WAL != "" {
				waldev = "/dev/dm-2"
			}
			rw := 0.0
			if o.In {
				rw = o.Reweight
			}
			lat := 2 + o.ID%5
			if o.Class == "hdd" {
				lat = 12 + o.ID%9
			}
			kids = append(kids, map[string]any{
				"id": strconv.Itoa(o.ID), "name": fmt.Sprintf("osd.%d", o.ID), "type": "osd", "leaf": 1, "host": o.Host,
				"status": st, "in": boolInt(o.In), "reweight": rw, "crush_weight": o.CrushWeight, "device_class": o.Class,
				"bytes_used": u, "total_space": o.Size, "percent_used": float64(u) / float64(o.Size) * 100, "pgs": pgs,
				"apply_latency_ms": lat, "commit_latency_ms": lat, "osdtype": "bluestore", "blfsdev": "/dev/dm-0", "dbdev": dbdev, "waldev": waldev,
				"ceph_version": cephFullVersion(o.Version), "ceph_version_short": o.Version,
			})
		}
		children = append(children, map[string]any{"id": strconv.Itoa(-3 - 2*i), "name": name, "type": "host", "leaf": 0,
			"reweight": -1, "pgs": 0, "version": cs.Installed[name], "children": kids})
	}
	if children == nil {
		children = []map[string]any{}
	}
	flags := []string{"sortbitwise", "recovery_deletes", "purged_snapdirs", "pglog_hardlimit"}
	flags = append(flags, s.cephSetFlags()...)
	return map[string]any{"flags": strings.Join(flags, ","), "root": map[string]any{"leaf": 0, "children": []map[string]any{
		{"id": "-1", "name": "default", "type": "root", "leaf": 0, "reweight": -1, "pgs": 0, "children": children}}}}
}

func handleCephOSDs(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if _, err := c.cephAudit(); err != nil {
		return nil, err
	}
	return c.s.osdTree(), nil
}

func (c *ctx) osdVar() (*cephOSD, int, *apiError) {
	raw := c.vars["osdid"]
	id, err := strconv.Atoi(raw)
	if err != nil {
		return nil, 0, paramErr1("osdid", fmt.Sprintf("type check ('integer') failed - got '%s'", raw))
	}
	return c.s.st.ceph.osd(id), id, nil
}

func handleOSDIndex(c *ctx) (any, *apiError) {
	if _, _, err := c.cephNode(); err != nil {
		return nil, err
	}
	if _, _, err := c.osdVar(); err != nil {
		return nil, err
	}
	return index("name", "metadata", "lv-info"), nil
}

func handleOSDMetadata(c *ctx) (any, *apiError) {
	if _, _, err := c.cephNode(); err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	o, id, err := c.osdVar()
	if err != nil {
		return nil, err
	}
	if o == nil {
		return nil, internalErr("error with 'osd metadata': mon_cmd failed - osd.%d does not exist", id)
	}
	devs := []map[string]any{{"device": "block", "type": o.Class, "size": o.Size, "dev_node": "/dev/dm-0",
		"physical_device": strings.TrimPrefix(o.Dev, "/dev/"), "support_discard": o.Class != "hdd"}}
	if o.DB != "" {
		devs = append(devs, map[string]any{"device": "db", "type": "nvme", "size": o.DBSize, "dev_node": "/dev/dm-1",
			"physical_device": strings.TrimPrefix(o.DB, "/dev/"), "support_discard": true})
	}
	if o.WAL != "" {
		devs = append(devs, map[string]any{"device": "wal", "type": "nvme", "size": o.WALSize, "dev_node": "/dev/dm-2",
			"physical_device": strings.TrimPrefix(o.WAL, "/dev/"), "support_discard": true})
	}
	return map[string]any{"osd": map[string]any{
		"id": o.ID, "hostname": o.Host, "version": fmt.Sprintf("%s (%s)", o.Version, cephRelease(o.Version)), "pid": o.PID,
		"mem_usage": o.MemUsage, "front_addr": c.s.osdAddr(o, 6802), "back_addr": c.s.osdAddr(o, 6804),
		"hb_front_addr": c.s.osdAddr(o, 6806), "hb_back_addr": c.s.osdAddr(o, 6808),
		"osd_data": fmt.Sprintf("/var/lib/ceph/osd/ceph-%d", o.ID), "osd_objectstore": "bluestore", "encrypted": boolInt(o.Encrypted),
	}, "devices": devs}, nil
}

func handleOSDLvInfo(c *ctx) (any, *apiError) {
	if _, _, err := c.cephNode(); err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	o, id, err := c.osdVar()
	if err != nil {
		return nil, err
	}
	typ, err := c.enumParam("type", "block", "block", "db", "wal")
	if err != nil {
		return nil, err
	}
	if o == nil || typ == "db" && o.DB == "" || typ == "wal" && o.WAL == "" {
		return nil, internalErr("volume type '%s' not found for OSD %d", typ, id)
	}
	size := map[string]int64{"block": o.Size, "db": o.DBSize, "wal": o.WALSize}[typ]
	vg := fmt.Sprintf("ceph-%08x-77a0-48ff-b8b8-%012x", 0x376b643b+o.ID, 0x0b6aacf9bd97+int64(len(typ)))
	lv := fmt.Sprintf("osd-%s-%08x-c341-41c7-a66e-a1aedbfcb2da", typ, 0x5e62f3b2+o.ID)
	return map[string]any{"lv_name": lv, "vg_name": vg, "lv_uuid": fmt.Sprintf("CwdIx9-j7XH-kzWP-pZlh-z9M6-5c1E-PHKE%02d", o.ID),
		"lv_size": size, "lv_path": "/dev/" + vg + "/" + lv, "creation_time": o.Created.Format("2006-01-02 15:04:05 -0700")}, nil
}

func (c *ctx) osdAny() (*cephOSD, *apiError) {
	if _, _, err := c.cephNode(); err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	o, id, err := c.osdVar()
	if err != nil {
		return nil, err
	}
	if o == nil {
		return nil, internalErr("no such OSD '%d'", id)
	}
	return o, nil
}

func handleOSDInOut(in bool) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		o, err := c.osdAny()
		if err != nil {
			return nil, err
		}
		cs := c.s.st.ceph
		if o.In != in {
			o.In = in
			o.Reweight = 1
			cs.Seq++
			word := "out"
			if in {
				word = "in"
			}
			cs.log(c.s.clock.Now(), fmt.Sprintf("osd.%d marked %s by client.admin", o.ID, word))
			c.s.cephRecover()
		}
		return nil, nil
	}
}

func handleOSDScrub(c *ctx) (any, *apiError) {
	o, err := c.osdAny()
	if err != nil {
		return nil, err
	}
	deep, err := c.boolParam("deep")
	if err != nil {
		return nil, err
	}
	now := c.s.clock.Now()
	word := "scrub"
	if deep {
		word = "deep-scrub"
		o.DeepScrub = now
	}
	o.LastScrub = now
	c.s.st.ceph.log(now, fmt.Sprintf("osd.%d instructed to %s", o.ID, word))
	return nil, nil
}

func (c *ctx) cephRoot() *apiError {
	if c.who.UserID != "root@pam" || c.who.TokenName != "" {
		return errf(http.StatusForbidden, "Permission check failed (user != root@pam)")
	}
	return nil
}

func (s *Server) findDisk(n *node, dev string) *mDisk {
	for _, d := range s.disksOf(n).Disks {
		if d.Dev == dev {
			return d
		}
	}
	return nil
}

func handleCreateOSD(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.cephRoot(); err != nil {
		return nil, err
	}
	dev := c.str("dev")
	if dev == "" {
		return nil, paramErr1("dev", "property is missing and it is not optional")
	}
	per, err := c.intParam("osds-per-device", 0)
	if err != nil {
		return nil, err
	}
	if c.has("osds-per-device") && per < 1 {
		return nil, paramErr1("osds-per-device", "value must have a minimum value of 1")
	}
	if per > 0 && (c.str("db_dev") != "" || c.str("wal_dev") != "") {
		return nil, paramErr1("osds-per-device", "option conflicts with 'db_dev' and 'wal_dev'")
	}
	enc, err := c.boolParam("encrypted")
	if err != nil {
		return nil, err
	}
	sizeOf := func(name string, min float64) (float64, *apiError) {
		v := c.str(name)
		if v == "" {
			return 0, nil
		}
		f, e := strconv.ParseFloat(v, 64)
		if e != nil {
			return 0, paramErr1(name, fmt.Sprintf("type check ('number') failed - got '%s'", v))
		}
		if f < min {
			return 0, paramErr1(name, fmt.Sprintf("value must have a minimum value of %g", min))
		}
		return f, nil
	}
	dbSize, err := sizeOf("db_dev_size", 1)
	if err != nil {
		return nil, err
	}
	walSize, err := sizeOf("wal_dev_size", 0.5)
	if err != nil {
		return nil, err
	}
	main := c.s.findDisk(n, dev)
	if main == nil {
		return nil, internalErr("not a valid block device")
	}
	if main.inUse() {
		return nil, internalErr("device '%s' is already in use", dev)
	}
	var dbDisk, walDisk *mDisk
	for _, x := range []struct {
		name string
		to   **mDisk
	}{{"db_dev", &dbDisk}, {"wal_dev", &walDisk}} {
		v := c.str(x.name)
		if v == "" {
			continue
		}
		d := c.s.findDisk(n, v)
		if d == nil {
			return nil, internalErr("not a valid block device")
		}
		if d == main || d.OSD >= 0 || d.Used != "" && d.Used != "LVM" {
			return nil, internalErr("device '%s' is already in use", v)
		}
		*x.to = d
	}
	class := c.str("crush-device-class")
	if class == "" {
		class = diskClass(main)
	}
	count := max(per, 1)
	lines := []taskLine{{0, fmt.Sprintf("create OSD on %s (bluestore)", dev)}}
	if enc {
		lines = append(lines, taskLine{0, "using encryption"})
	}
	if dbDisk != nil {
		if dbSize == 0 {
			dbSize = math.Round(float64(main.Size)/float64(gib)*0.1*100) / 100
		}
		lines = append(lines, taskLine{0, fmt.Sprintf("creating block.db on '%s'", dbDisk.Dev)}, taskLine{0, fmt.Sprintf("using '%s' for block.db", dbDisk.Dev)})
	}
	if walDisk != nil {
		if walSize == 0 {
			walSize = math.Round(float64(main.Size)/float64(gib)*0.01*100) / 100
		}
		lines = append(lines, taskLine{0, fmt.Sprintf("creating block.wal on '%s'", walDisk.Dev)}, taskLine{0, fmt.Sprintf("using '%s' for block.wal", walDisk.Dev)})
	}
	lines = append(lines, taskLine{time.Second, "wiping block device " + dev},
		taskLine{2 * time.Second, "Running command: /bin/ceph-authtool --gen-print-key"},
		taskLine{3 * time.Second, "--> ceph-volume lvm create successful for: " + dev})
	t := c.s.startTask(n.Name, "cephcreateosd", strings.TrimPrefix(dev, "/dev/"), "root@pam", 4*time.Second, lines, func() string {
		if main.inUse() {
			return fmt.Sprintf("device '%s' is already in use", dev)
		}
		now := c.s.clock.Now()
		for i := 0; i < count; i++ {
			id := 0
			for cs.osd(id) != nil {
				id++
			}
			o := &cephOSD{ID: id, Host: n.Name, Dev: dev, Class: class, Up: !cs.Flags["noup"], In: !cs.Flags["noin"], Reweight: 1,
				Size: main.Size / int64(count), Version: cs.Installed[n.Name], Encrypted: enc, Created: now, MemUsage: 180_000_000, PID: 4000 + id*3}
			o.CrushWeight = crushWeight(o.Size)
			if dbDisk != nil {
				o.DB, o.DBSize = dbDisk.Dev, int64(dbSize*float64(gib))
			}
			if walDisk != nil {
				o.WAL, o.WALSize = walDisk.Dev, int64(walSize*float64(gib))
			}
			cs.OSDs = append(cs.OSDs, o)
			if i == 0 {
				main.OSD = id
			}
			c.s.cephJournal(n, fmt.Sprintf("ceph-osd@%d.service", id), fmt.Sprintf("Started ceph-osd@%d.service - %s osd.%d.", id, daemonTitle["osd"], id))
			cs.log(now, fmt.Sprintf("osd.%d %s boot", id, c.s.osdAddr(o, 6802)))
		}
		main.Used = "LVM"
		for _, d := range []*mDisk{dbDisk, walDisk} {
			if d != nil {
				d.Used = "LVM"
			}
		}
		cs.Seq++
		c.s.cephRecover()
		return "OK"
	})
	return t.UPID, nil
}

func handleDestroyOSD(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.cephRoot(); err != nil {
		return nil, err
	}
	o, id, err := c.osdVar()
	if err != nil {
		return nil, err
	}
	cleanup, err := c.boolParam("cleanup")
	if err != nil {
		return nil, err
	}
	if o == nil || o.Host != n.Name {
		return nil, internalErr("OSD osd.%d does not belong to node %s!", id, n.Name)
	}
	if o.In {
		return nil, internalErr("osd is in use (in == 1)")
	}
	if c.s.osdUp(o) {
		return nil, internalErr("osd is still running (up == 1)")
	}
	lines := []taskLine{{0, fmt.Sprintf("destroy OSD osd.%d", id)}, {0, fmt.Sprintf("Remove osd.%d from the CRUSH map", id)},
		{0, fmt.Sprintf("Remove the osd.%d authentication key.", id)}, {0, fmt.Sprintf("Remove OSD osd.%d", id)}}
	if cleanup {
		lines = append(lines, taskLine{time.Second, "--> Zapping: " + o.Dev}, taskLine{2 * time.Second, fmt.Sprintf("--> Zapping successful for OSD: %d", id)})
	}
	t := c.s.startTask(n.Name, "cephdestroyosd", strconv.Itoa(id), "root@pam", 3*time.Second, lines, func() string {
		for i, x := range cs.OSDs {
			if x == o {
				cs.OSDs = append(cs.OSDs[:i], cs.OSDs[i+1:]...)
				break
			}
		}
		rest := false
		for _, x := range cs.OSDs {
			if x.Host == n.Name && x.Dev == o.Dev {
				rest = true
			}
		}
		if d := c.s.findDisk(n, o.Dev); d != nil && !rest {
			d.OSD = -1
			if cleanup {
				d.Used = ""
				vgs := c.s.disksOf(n).VGs[:0]
				for _, vg := range c.s.disksOf(n).VGs {
					if !(strings.HasPrefix(vg.Name, "ceph-") && contains(vg.PVs, o.Dev)) {
						vgs = append(vgs, vg)
					}
				}
				c.s.disksOf(n).VGs = vgs
			}
		}
		if cleanup {
			for _, dev := range []string{o.DB, o.WAL} {
				shared := false
				for _, x := range cs.OSDs {
					if x.Host == n.Name && (x.DB == dev || x.WAL == dev) {
						shared = true
					}
				}
				if d := c.s.findDisk(n, dev); dev != "" && d != nil && !shared && d.OSD < 0 {
					d.Used = ""
				}
			}
		}
		cs.Seq++
		return "OK"
	})
	return t.UPID, nil
}

// --- safety ---

func handleCmdSafety(c *ctx) (any, *apiError) {
	if _, _, err := c.cephNode(); err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	svc, err := c.enumParam("service", "", "osd", "mon", "mds")
	if err != nil {
		return nil, err
	}
	action, err := c.enumParam("action", "", "stop", "destroy")
	if err != nil {
		return nil, err
	}
	id := c.str("id")
	if id == "" {
		return nil, paramErr1("id", "property is missing and it is not optional")
	}
	cs := c.s.st.ceph
	switch svc {
	case "osd":
		var ids []int
		for _, part := range strings.Split(id, ",") {
			n, e := strconv.Atoi(strings.TrimSpace(part))
			if e != nil {
				return nil, internalErr("invalid OSD id '%s'", part)
			}
			ids = append(ids, n)
		}
		if action == "destroy" {
			pgs := 0
			tree := c.s.osdTree()
			for _, h := range tree["root"].(map[string]any)["children"].([]map[string]any)[0]["children"].([]map[string]any) {
				for _, o := range h["children"].([]map[string]any) {
					for _, x := range ids {
						if o["id"] == strconv.Itoa(x) {
							pgs += o["pgs"].(int)
						}
					}
				}
			}
			if pgs > 0 {
				return map[string]any{"safe": false, "status": fmt.Sprintf("OSD(s) %s have %d pgs currently mapped to them. ", id, pgs)}, nil
			}
			return map[string]any{"safe": true}, nil
		}
		hosts := map[string]bool{}
		for _, o := range cs.OSDs {
			if c.s.osdUp(o) && o.In && !containsInt(ids, o.ID) {
				hosts[o.Host] = true
			}
		}
		if len(hosts) < 2 {
			return map[string]any{"safe": false, "status": fmt.Sprintf("OSD(s) %s can not be stopped: placement groups would become inactive", id)}, nil
		}
		return map[string]any{"safe": true}, nil
	case "mon":
		var rest []string
		total := 0
		for _, m := range cs.daemons("mon") {
			total++
			if m.ID != id && c.s.cephUp(m) {
				rest = append(rest, m.ID)
			}
		}
		if len(rest)*2 <= total-boolToInt(action == "destroy") {
			return map[string]any{"safe": false, "status": fmt.Sprintf("stopping mon.%s would break quorum (only %s would stay up)", id, strings.Join(rest, ","))}, nil
		}
		if action == "destroy" {
			return map[string]any{"safe": true, "status": fmt.Sprintf("safe to remove mon.%s", id)}, nil
		}
		return map[string]any{"safe": true, "status": fmt.Sprintf("quorum should be preserved (%s) after stopping [%s]", strings.Join(rest, ","), id)}, nil
	}
	roles := c.s.mdsRoles()
	if d := cs.daemon("mds", id); d != nil && roles.fsOf[d] != "" {
		others := 0
		for _, x := range cs.daemons("mds") {
			if x != d && c.s.cephUp(x) && roles.fsOf[x] == "" {
				others++
			}
		}
		if others == 0 {
			return map[string]any{"safe": false, "status": fmt.Sprintf("stopping [%s] would take file system %s offline: no standby MDS", id, roles.fsOf[d])}, nil
		}
	}
	return map[string]any{"safe": true, "status": fmt.Sprintf("should be safe to stop [%s]", id)}, nil
}

func containsInt(l []int, v int) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- bulk restart (9.3) ---

func (s *Server) cephBlocking(kind string) (codes []string, fatal bool) {
	cs := s.st.ceph
	for _, k := range s.cephChecks() {
		if cs.mute(k.Code) != nil {
			continue
		}
		if k.Severity == "HEALTH_ERR" {
			fatal = true
			codes = append(codes, k.Code)
		} else if k.Blocks[kind] == 1 {
			codes = append(codes, k.Code)
		}
	}
	return codes, fatal
}

type bulkItem struct {
	host, name string
	apply      func()
}

func (s *Server) runBulk(c *ctx, nodeName, id, kind string, items []bulkItem, header string, dry, force bool, noout bool) string {
	user := c.who.authID()
	cs := s.st.ceph
	if len(items) == 0 {
		return ""
	}
	if dry {
		lines := []taskLine{{0, "[DRY-RUN] " + header}}
		for i, it := range items {
			lines = append(lines, taskLine{0, fmt.Sprintf("  [%d/%d] %s", i+1, len(items), it.name)})
		}
		lines = append(lines, taskLine{0, "[DRY-RUN] no daemons were restarted"})
		return s.startTask(nodeName, "srvrestart", id, user, time.Second, lines, nil).UPID
	}
	if codes, fatal := s.cephBlocking(kind); len(codes) > 0 && (fatal || !force) {
		msg := fmt.Sprintf("cluster health blocks a rolling restart of %s daemons: %s", kind, strings.Join(codes, ", "))
		if !fatal {
			msg += " (use 'force' to proceed anyway)"
		}
		return s.failTask(nodeName, "srvrestart", id, user, time.Second, msg).UPID
	}
	lines := []taskLine{{0, header}}
	setNoout := noout && !cs.Flags["noout"]
	if setNoout {
		lines = append(lines, taskLine{0, "setting 'noout' flag"})
	}
	step := 3 * time.Second
	for i, it := range items {
		at := time.Duration(i) * step
		lines = append(lines, taskLine{at, fmt.Sprintf("[%d/%d] restarting %s", i+1, len(items), it.name)},
			taskLine{at + time.Second, fmt.Sprintf("waiting for %s to come back up", it.name)},
			taskLine{at + 2*time.Second, fmt.Sprintf("%s is up", it.name)})
	}
	if setNoout {
		cs.Flags["noout"] = true
		lines = append(lines, taskLine{time.Duration(len(items)) * step, "unsetting 'noout' flag"})
	}
	lines = append(lines, taskLine{time.Duration(len(items)) * step, fmt.Sprintf("restarted %d daemon(s)", len(items))})
	return s.startTask(nodeName, "srvrestart", id, user, time.Duration(len(items))*step+time.Second, lines, func() string {
		for _, it := range items {
			it.apply()
		}
		if setNoout {
			cs.Flags["noout"] = false
		}
		return "OK"
	}).UPID
}

func (s *Server) bulkOSDs(host string, outdated bool) []bulkItem {
	cs := s.st.ceph
	var out []bulkItem
	for _, o := range cs.sortedOSDs() {
		if host != "" && o.Host != host || outdated && o.Version == cs.Installed[o.Host] {
			continue
		}
		o := o
		name := fmt.Sprintf("osd.%d", o.ID)
		if host == "" {
			name = o.Host + ": " + name
		}
		out = append(out, bulkItem{host: o.Host, name: name, apply: func() {
			if n := s.st.nodeByName[o.Host]; n != nil {
				s.cephServiceAction(n, "osd", strconv.Itoa(o.ID), "restart")
			}
		}})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].host < out[j].host })
	return out
}

func (c *ctx) bulkOpts() (dry, force, outdated bool, err *apiError) {
	if dry, err = c.boolParam("dry-run"); err != nil {
		return
	}
	if force, err = c.boolParam("force"); err != nil {
		return
	}
	if outdated, err = c.boolParam("only-outdated"); err != nil {
		return
	}
	var to int
	if to, err = c.intParam("timeout", 600); err != nil {
		return
	}
	if to < 30 || to > 1800 {
		err = paramErr1("timeout", fmt.Sprintf("value must have a minimum value of 30"))
		if to > 1800 {
			err = paramErr1("timeout", "value must have a maximum value of 1800")
		}
	}
	return
}

func handleClusterBulkRestart(c *ctx) (any, *apiError) {
	if err := c.s.cephV93(c); err != nil {
		return nil, err
	}
	cs, err := c.cephModify()
	if err != nil {
		return nil, err
	}
	kind, err := c.enumParam("service-type", "", "mon", "mgr", "mds", "osd")
	if err != nil {
		return nil, err
	}
	dry, force, outdated, err := c.bulkOpts()
	if err != nil {
		return nil, err
	}
	node := c.s.apiNode()
	id := "cluster-" + kind
	var items []bulkItem
	if kind == "osd" {
		items = c.s.bulkOSDs("", outdated)
		if len(items) == 0 {
			msg := "no OSDs found in cluster, nothing to do"
			if outdated {
				msg = "no outdated OSDs found in cluster, nothing to do"
			}
			return c.s.startTask(node, "srvrestart", id, c.who.authID(), time.Second, []taskLine{{0, msg}}, nil).UPID, nil
		}
	} else {
		for _, d := range cs.daemons(kind) {
			d := d
			items = append(items, bulkItem{host: d.Host, name: fmt.Sprintf("%s: %s.%s", d.Host, d.Kind, d.ID), apply: func() {
				if n := c.s.st.nodeByName[d.Host]; n != nil {
					c.s.cephServiceAction(n, d.Kind, d.ID, "restart")
				}
			}})
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].host < items[j].host })
		if len(items) == 0 {
			return c.s.startTask(node, "srvrestart", id, c.who.authID(), time.Second, []taskLine{{0, fmt.Sprintf("no %s daemons found in cluster, nothing to do", kind)}}, nil).UPID, nil
		}
	}
	return c.s.runBulk(c, node, id, kind, items, "planned rolling restart order:", dry, force, kind == "osd"), nil
}

func handleNodeBulkRestart(c *ctx) (any, *apiError) {
	if err := c.s.cephV93(c); err != nil {
		return nil, err
	}
	n, _, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	if _, err := c.enumParam("service-type", "", "osd"); err != nil {
		return nil, err
	}
	dry, force, outdated, err := c.bulkOpts()
	if err != nil {
		return nil, err
	}
	resume, err := c.boolParam("resume")
	if err != nil {
		return nil, err
	}
	noout := true
	if c.has("set-noout") {
		if noout, err = c.boolParam("set-noout"); err != nil {
			return nil, err
		}
	}
	id := n.Name + "-osd"
	user := c.who.authID()
	if resume {
		return c.s.failTask(n.Name, "srvrestart", id, user, time.Second, fmt.Sprintf("no resumable bulk-restart state found for node '%s'", n.Name)).UPID, nil
	}
	items := c.s.bulkOSDs(n.Name, outdated)
	if len(items) == 0 {
		msg := fmt.Sprintf("no OSDs found on node '%s', nothing to do", n.Name)
		if outdated {
			msg = fmt.Sprintf("no outdated OSDs found on node '%s', nothing to do", n.Name)
		}
		return c.s.startTask(n.Name, "srvrestart", id, user, time.Second, []taskLine{{0, msg}}, nil).UPID, nil
	}
	return c.s.runBulk(c, n.Name, id, "osd", items, fmt.Sprintf("planned rolling restart order on '%s':", n.Name), dry, force, noout), nil
}

// --- configuration ---

func (s *Server) cephConf() string {
	cs := s.st.ceph
	var mons []string
	for _, m := range cs.daemons("mon") {
		mons = append(mons, s.hostIP(m.Host))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[global]\n\tauth_client_required = cephx\n\tauth_cluster_required = cephx\n\tauth_service_required = cephx\n")
	fmt.Fprintf(&b, "\tcluster_network = %s\n\tfsid = %s\n\tmon_allow_pool_delete = true\n\tmon_host = %s\n", cs.Network, cs.FSID, strings.Join(mons, " "))
	fmt.Fprintf(&b, "\tms_bind_ipv4 = true\n\tms_bind_ipv6 = false\n\tosd_pool_default_min_size = 2\n\tosd_pool_default_size = 3\n\tpublic_network = %s\n\n", cs.Network)
	b.WriteString("[client]\n\tkeyring = /etc/pve/priv/$cluster.$name.keyring\n\n[client.crash]\n\tkeyring = /etc/pve/ceph/$cluster.$name.keyring\n\n")
	b.WriteString("[mds]\n\tkeyring = /var/lib/ceph/mds/ceph-$id/keyring\n\n")
	for _, d := range cs.daemons("mds") {
		fmt.Fprintf(&b, "[mds.%s]\n\thost = %s\n\n", d.ID, d.Host)
	}
	for _, d := range cs.daemons("mon") {
		fmt.Fprintf(&b, "[mon.%s]\n\tpublic_addr = %s\n\n", d.ID, s.hostIP(d.Host))
	}
	return b.String()
}

// confSections parses ceph.conf into section → key (underscores) → value.
func confSections(raw string) map[string]map[string]string {
	out := map[string]map[string]string{}
	sec := ""
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec = line[1 : len(line)-1]
			out[sec] = map[string]string{}
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && sec != "" {
			out[sec][confKey(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func confKey(k string) string {
	return strings.NewReplacer(" ", "_", "-", "_").Replace(strings.TrimSpace(k))
}

func handleCephCfgIndex(c *ctx) (any, *apiError) {
	if _, _, err := c.cephNode(); err != nil {
		return nil, err
	}
	return index("name", "raw", "db", "value"), nil
}

func handleCephCfgRaw(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if _, err := c.cephAudit(); err != nil {
		return nil, err
	}
	return c.s.cephConf(), nil
}

func handleCephCfgDB(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	cs, err := c.cephAudit()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, e := range cs.DB {
		m := map[string]any{"section": e.Section, "name": e.Name, "value": e.Value, "level": e.Level, "can_update_at_runtime": boolInt(e.Runtime)}
		if c.s.atLeast("9.3") {
			m["mask"] = e.Mask
		}
		out = append(out, m)
	}
	return out, nil
}

var cfgKeysRe = regexp.MustCompile(`^[0-9a-zA-Z_.\-]+:[0-9a-zA-Z_ \-]+(;[0-9a-zA-Z_.\-]+:[0-9a-zA-Z_ \-]+)*$`)

func handleCephCfgValue(c *ctx) (any, *apiError) {
	if _, _, err := c.cephNode(); err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	keys := c.str("config-keys")
	if keys == "" {
		return nil, paramErr1("config-keys", "property is missing and it is not optional")
	}
	if !cfgKeysRe.MatchString(keys) {
		return nil, paramErr1("config-keys", "value does not match the regex pattern")
	}
	conf := confSections(c.s.cephConf())
	out := map[string]any{}
	for _, pair := range strings.Split(keys, ";") {
		sec, key, _ := strings.Cut(pair, ":")
		v, ok := conf[sec][confKey(key)]
		if !ok {
			continue
		}
		m, _ := out[sec].(map[string]any)
		if m == nil {
			m = map[string]any{}
			out[sec] = m
		}
		m[strings.ReplaceAll(confKey(key), "_", "-")] = v
	}
	return out, nil
}

func (s *Server) crushMap() string {
	cs := s.st.ceph
	var b strings.Builder
	b.WriteString("# begin crush map\ntunable choose_local_tries 0\ntunable choose_local_fallback_tries 0\ntunable choose_total_tries 50\n")
	b.WriteString("tunable chooseleaf_descend_once 1\ntunable chooseleaf_vary_r 1\ntunable chooseleaf_stable 1\ntunable straw_calc_version 1\ntunable allowed_bucket_algs 54\n\n# devices\n")
	for _, o := range cs.sortedOSDs() {
		fmt.Fprintf(&b, "device %d osd.%d class %s\n", o.ID, o.ID, o.Class)
	}
	b.WriteString("\n# types\n")
	for i, t := range []string{"osd", "host", "chassis", "rack", "row", "pdu", "pod", "room", "datacenter", "zone", "region", "root"} {
		fmt.Fprintf(&b, "type %d %s\n", i, t)
	}
	b.WriteString("\n# buckets\n")
	var rootItems []string
	var rootW float64
	for i, name := range s.sortedNodeNames() {
		var items []string
		var w float64
		for _, o := range cs.sortedOSDs() {
			if o.Host == name {
				items = append(items, fmt.Sprintf("\titem osd.%d weight %.5f\n", o.ID, o.CrushWeight))
				w += o.CrushWeight
			}
		}
		if items == nil {
			continue
		}
		fmt.Fprintf(&b, "host %s {\n\tid %d\t\t# do not change unnecessarily\n\t# weight %.5f\n\talg straw2\n\thash 0\t# rjenkins1\n%s}\n", name, -3-2*i, w, strings.Join(items, ""))
		rootItems = append(rootItems, fmt.Sprintf("\titem %s weight %.5f\n", name, w))
		rootW += w
	}
	fmt.Fprintf(&b, "root default {\n\tid -1\t\t# do not change unnecessarily\n\t# weight %.5f\n\talg straw2\n\thash 0\t# rjenkins1\n%s}\n\n", rootW, strings.Join(rootItems, ""))
	b.WriteString("# rules\nrule replicated_rule {\n\tid 0\n\ttype replicated\n\tstep take default\n\tstep chooseleaf firstn 0 type host\n\tstep emit\n}\n\n# end crush map\n")
	return b.String()
}

func handleCephCrush(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if _, err := c.cephAudit(); err != nil {
		return nil, err
	}
	return c.s.crushMap(), nil
}

func handleCephRules(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if _, err := c.cephAudit(); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, r := range c.s.st.ceph.Rules {
		out = append(out, map[string]any{"name": r})
	}
	return out, nil
}

// --- log ---

const cephLogStep = 2 * time.Second

// cephLogLines is the cluster log from LogStart to now: a pgmap line every two seconds and the
// events, in time order (lines once listed keep their number).
func (s *Server) cephLogLines() []string {
	cs := s.st.ceph
	now := s.clock.Now()
	mgr := cs.ActiveMgr
	var out []string
	ev := append([]cephLogLine(nil), cs.Log...)
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].T.Before(ev[j].T) })
	k := 0
	seq := 86000
	for t := cs.LogStart; !t.After(now); t = t.Add(cephLogStep) {
		for k < len(ev) && !ev[k].T.After(t) {
			out = append(out, fmt.Sprintf("%s mon.%s (mon.0) %d : cluster [INF] %s", ev[k].T.Format("2006-01-02T15:04:05.000000-0700"), mgr, 3000+k, ev[k].Msg))
			k++
		}
		seq++
		out = append(out, fmt.Sprintf("%s mgr.%s (mgr.234187) %d : cluster [DBG] pgmap v%d: 209 pgs: 209 active+clean; 567 GiB data, 1.7 TiB used, 3.6 TiB / 5.2 TiB avail; 1.3 KiB/s wr, 0 op/s",
			t.Format("2006-01-02T15:04:05.000000-0700"), mgr, seq, seq+16))
	}
	for ; k < len(ev); k++ {
		out = append(out, fmt.Sprintf("%s mon.%s (mon.0) %d : cluster [INF] %s", ev[k].T.Format("2006-01-02T15:04:05.000000-0700"), mgr, 3000+k, ev[k].Msg))
	}
	return out
}

func handleCephLog(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Syslog"); err != nil {
		return nil, err
	}
	if _, err := c.cephReady(); err != nil {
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
	lines := c.s.cephLogLines()
	total := len(lines)
	c.total = &total
	out := []map[string]any{}
	for i := start; i < len(lines) && i < start+limit; i++ {
		out = append(out, map[string]any{"n": i + 1, "t": lines[i]})
	}
	return out, nil
}

// --- pools (list; editing comes with the pool panel) ---

func (s *Server) poolList() []map[string]any {
	cs := s.st.ceph
	var total int64
	for _, o := range cs.OSDs {
		if o.In {
			total += o.Size
		}
	}
	out := []map[string]any{}
	for _, p := range cs.Pools {
		used := p.Data * int64(p.Size)
		var tsize, tratio any
		if p.TargetSize > 0 {
			tsize = p.TargetSize
		}
		if p.TargetRatio > 0 {
			tratio = p.TargetRatio
		}
		var pgmin any
		if p.PGMin > 0 {
			pgmin = p.PGMin
		}
		frac := 0.0
		if total > 0 {
			frac = float64(used) / float64(total)
		}
		out = append(out, map[string]any{
			"pool": p.ID, "pool_name": p.Name, "size": p.Size, "min_size": p.MinSize, "pg_num": p.PGs, "pg_num_final": p.PGs, "pg_num_min": pgmin,
			"pg_autoscale_mode": p.Autoscale, "crush_rule": 0, "crush_rule_name": p.Rule, "type": p.Type,
			"application_metadata": p.appMeta(), "bytes_used": used, "percent_used": frac, "erasure_code_profile": nilIfEmpty(p.Profile),
			"target_size": tsize, "target_size_ratio": tratio,
			"autoscale_status": map[string]any{"pool_name": p.Name, "pool_id": p.ID, "pg_autoscale_mode": p.Autoscale, "pg_num_target": p.PGs,
				"pg_num_final": p.PGs, "would_adjust": false, "raw_used": used, "logical_used": p.Data, "raw_used_rate": p.Size,
				"subtree_capacity": total, "capacity_ratio": frac, "target_bytes": p.TargetSize, "target_ratio": p.TargetRatio, "bias": 1, "bulk": false},
		})
	}
	return out
}

func handleCephPools(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if _, err := c.cephAudit(); err != nil {
		return nil, err
	}
	return c.s.poolList(), nil
}

func handleCephFS(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if _, err := c.cephAudit(); err != nil {
		return nil, err
	}
	cs := c.s.st.ceph
	out := []map[string]any{}
	for _, f := range cs.FS {
		e := map[string]any{"name": f.Name, "metadata_pool": f.Meta, "data_pool": f.Data, "data_pools": []string{f.Data}}
		if p := cs.pool(f.Meta); p != nil {
			e["metadata_pool_id"] = p.ID
		}
		if p := cs.pool(f.Data); p != nil {
			e["data_pool_ids"] = []int{p.ID}
		}
		out = append(out, e)
	}
	return out, nil
}

// --- routes ---

func (s *Server) cephRoutes(r *router) {
	r.add("GET", "/cluster/ceph", func(c *ctx) (any, *apiError) {
		names := []string{"flags", "metadata", "status"}
		if s.atLeast("9.3") {
			names = []string{"flags", "health-mute", "metadata", "restart-bulk", "status"}
		}
		return index("name", names...), nil
	})
	r.add("GET", "/cluster/ceph/status", handleCephStatus)
	r.add("GET", "/cluster/ceph/metadata", handleCephMetadata)
	r.add("GET", "/cluster/ceph/flags", handleCephFlags)
	r.add("PUT", "/cluster/ceph/flags", handleCephSetFlags)
	r.add("GET", "/cluster/ceph/flags/{flag}", handleCephFlag)
	r.add("PUT", "/cluster/ceph/flags/{flag}", handleCephSetFlag)
	r.add("GET", "/cluster/ceph/health-mute", handleCephMutes)
	r.add("PUT", "/cluster/ceph/health-mute/{code}", handleCephMute)
	r.add("POST", "/cluster/ceph/restart-bulk", handleClusterBulkRestart)

	r.add("GET", "/nodes/{node}/ceph", func(c *ctx) (any, *apiError) {
		if _, err := c.node(); err != nil {
			return nil, err
		}
		return index("name", "cmd-safety", "cfg", "crush", "fs", "init", "log", "mds", "mgr", "mon", "osd", "pool", "releases",
			"restart", "restart-bulk", "rules", "start", "status", "stop"), nil
	})
	r.add("GET", "/nodes/{node}/ceph/status", handleCephStatus)
	r.add("GET", "/nodes/{node}/ceph/cfg", handleCephCfgIndex)
	r.add("GET", "/nodes/{node}/ceph/cfg/raw", handleCephCfgRaw)
	r.add("GET", "/nodes/{node}/ceph/cfg/db", handleCephCfgDB)
	r.add("GET", "/nodes/{node}/ceph/cfg/value", handleCephCfgValue)
	r.add("GET", "/nodes/{node}/ceph/crush", handleCephCrush)
	r.add("GET", "/nodes/{node}/ceph/rules", handleCephRules)
	r.add("GET", "/nodes/{node}/ceph/log", handleCephLog)
	r.add("GET", "/nodes/{node}/ceph/cmd-safety", handleCmdSafety)
	r.add("GET", "/nodes/{node}/ceph/pool", handleCephPools)
	r.add("GET", "/nodes/{node}/ceph/fs", handleCephFS)
	s.cephMoreRoutes(r)
	for _, kind := range []string{"mon", "mgr", "mds"} {
		r.add("GET", "/nodes/{node}/ceph/"+kind, handleCephDaemons(kind))
	}
	r.add("POST", "/nodes/{node}/ceph/mon/{monid}", handleCephCreateMon)
	r.add("DELETE", "/nodes/{node}/ceph/mon/{monid}", handleCephDestroyMon)
	r.add("POST", "/nodes/{node}/ceph/mgr/{id}", handleCephCreateMgr("mgr"))
	r.add("DELETE", "/nodes/{node}/ceph/mgr/{id}", handleCephDestroyMgr("mgr"))
	r.add("POST", "/nodes/{node}/ceph/mds/{name}", handleCephCreateMgr("mds"))
	r.add("DELETE", "/nodes/{node}/ceph/mds/{name}", handleCephDestroyMgr("mds"))
	for _, a := range []string{"start", "stop", "restart"} {
		r.add("POST", "/nodes/{node}/ceph/"+a, handleCephService(a))
	}
	r.add("POST", "/nodes/{node}/ceph/restart-bulk", handleNodeBulkRestart)
	r.add("GET", "/nodes/{node}/ceph/osd", handleCephOSDs)
	r.add("POST", "/nodes/{node}/ceph/osd", handleCreateOSD)
	r.add("GET", "/nodes/{node}/ceph/osd/{osdid}", handleOSDIndex)
	r.add("DELETE", "/nodes/{node}/ceph/osd/{osdid}", handleDestroyOSD)
	r.add("GET", "/nodes/{node}/ceph/osd/{osdid}/metadata", handleOSDMetadata)
	r.add("GET", "/nodes/{node}/ceph/osd/{osdid}/lv-info", handleOSDLvInfo)
	r.add("POST", "/nodes/{node}/ceph/osd/{osdid}/in", handleOSDInOut(true))
	r.add("POST", "/nodes/{node}/ceph/osd/{osdid}/out", handleOSDInOut(false))
	r.add("POST", "/nodes/{node}/ceph/osd/{osdid}/scrub", handleOSDScrub)
}
