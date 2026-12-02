package mock

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// tzRe accepts names shaped like zone.tab entries (Area/Location).
var tzRe = regexp.MustCompile(`^(UTC|[A-Z][A-Za-z_-]+(/[A-Z][A-Za-z0-9_+-]+){1,2})$`)

func (c *ctx) node() (*node, *apiError) {
	name := c.vars["node"]
	n := c.s.st.nodeByName[name]
	if n == nil {
		return nil, internalErr("hostname lookup '%s' failed - failed to get address info for: %s: Name or service not known", name, name)
	}
	if !n.Online {
		// the receiving node cannot proxy the call to a node that is down
		return nil, errf(595, "No route to host")
	}
	return n, nil
}

// anyNode resolves {node} even when that node is offline (calls the receiving node handles itself).
func (c *ctx) anyNode() (*node, *apiError) {
	n := c.s.st.nodeByName[c.vars["node"]]
	if n == nil {
		return c.node()
	}
	return n, nil
}

func parseVMID(raw string) (int, *apiError) {
	id, err := strconv.Atoi(raw)
	if err != nil {
		return 0, paramErr1("vmid", fmt.Sprintf("type check ('integer') failed - got '%s'", raw))
	}
	if id < 100 || id > 999999999 {
		return 0, paramErr1("vmid", "value must have a minimum value of 100")
	}
	return id, nil
}

// guest resolves {node}/{vmid} for typ after checking privs (any of them) on
// /vms/<vmid>, in the order PVE does: parameter format, permissions, existence.
func (c *ctx) guest(typ string, anyOf ...string) (*guest, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	vmid, err := parseVMID(c.vars["vmid"])
	if err != nil {
		return nil, err
	}
	if len(anyOf) > 0 {
		if err := c.requireAny("/vms/"+strconv.Itoa(vmid), anyOf...); err != nil {
			return nil, err
		}
	}
	g := c.s.st.guests[vmid]
	if g == nil || g.Type != typ || g.Node != n.Name {
		return nil, internalErr("Configuration file '%s' does not exist", confPath(n.Name, typ, vmid))
	}
	return g, nil
}

func guestKind(g *guest) string {
	if g.Type == "lxc" {
		return "CT"
	}
	return "VM"
}

func (c *ctx) checkLock(g *guest) *apiError {
	if g.Config["lock"] == "" {
		return nil
	}
	if skip, _ := c.boolParam("skiplock"); skip && c.who.UserID == "root@pam" {
		return nil
	}
	return internalErr("%s is locked (%s)", guestKind(g), g.Config["lock"])
}

// --- listing and status ---

func (s *Server) guestListEntry(g *guest, now time.Time) map[string]any {
	netin, netout, dr, dw := s.guestCounters(g, now)
	m := map[string]any{
		"vmid":      g.VMID,
		"name":      g.name(),
		"status":    g.Status,
		"cpus":      guestCPUs(g),
		"cpu":       s.guestCPU(g, now),
		"maxmem":    guestMemBytes(g),
		"mem":       s.guestMem(g, now),
		"maxdisk":   guestDiskSize(g),
		"disk":      0,
		"uptime":    s.guestUptime(g, now),
		"netin":     netin,
		"netout":    netout,
		"diskread":  dr,
		"diskwrite": dw,
	}
	if g.Type == "lxc" {
		m["type"] = "lxc"
		m["maxswap"] = parseSize(g.Config["swap"] + "M")
		m["swap"] = 0 // PVE always reports it (the stock CT summary formats it)
		if g.running() {
			m["disk"] = guestDiskSize(g) * 3 / 10
		}
	} else {
		m["qmpstatus"] = g.QMPStatus
		if g.running() {
			m["pid"] = 10000 + g.VMID%50000
		}
		if s.major >= 9 {
			m["memhost"] = s.guestMem(g, now) * 105 / 100
		}
	}
	if t := g.Config["tags"]; t != "" {
		m["tags"] = t
	}
	if g.isTemplate() {
		m["template"] = 1
	}
	if l := g.Config["lock"]; l != "" {
		m["lock"] = l
	}
	return m
}

func handleGuestList(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, err := c.node()
		if err != nil {
			return nil, err
		}
		now := c.s.clock.Now()
		out := []map[string]any{}
		for _, id := range c.s.sortedVMIDs() {
			g := c.s.st.guests[id]
			if g.Node != n.Name || g.Type != typ || !c.s.canAll(c.who, "/vms/"+strconv.Itoa(id), "VM.Audit") {
				continue
			}
			out = append(out, c.s.guestListEntry(g, now))
		}
		return out, nil
	}
}

func (s *Server) sortedVMIDs() []int {
	ids := make([]int, 0, len(s.st.guests))
	for id := range s.st.guests {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}

func haStatus(g *guest) map[string]any {
	if g.HA == nil {
		return map[string]any{"managed": 0}
	}
	m := map[string]any{"managed": 1, "state": g.HA.State}
	if grp := g.HA.group(); grp != "" {
		m["group"] = grp
	}
	return m
}

func handleGuestStatusCurrent(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Audit")
		if err != nil {
			return nil, err
		}
		m := c.s.guestListEntry(g, c.s.clock.Now())
		m["ha"] = haStatus(g)
		if typ == "qemu" {
			if a := g.Config["agent"]; a != "" && (a == "1" || strings.Contains(a, "enabled=1") || strings.HasPrefix(a, "1,")) {
				m["agent"] = 1
			}
			if g.running() {
				m["running-machine"] = runningMachine(c.s.major, g)
				m["running-qemu"] = map[bool]string{true: "10.1.2", false: "9.2.0"}[c.s.major >= 9]
				m["proxmox-support"] = map[string]any{"pbs-dirty-bitmap": true, "pbs-library-version": "1.5.2", "query-bitmap-info": true, "backup-max-workers": true}
			}
			if strings.HasPrefix(g.Config["vga"], "qxl") {
				m["spice"] = 1
			}
			if _, ok := g.Config["serial0"]; ok {
				m["serial"] = 1
			}
			m["clipboard"] = nil
		}
		return m, nil
	}
}

func runningMachine(major int, g *guest) string {
	base := "pc-i440fx-"
	if strings.Contains(g.Config["machine"], "q35") {
		base = "pc-q35-"
	}
	if major >= 9 {
		return base + "10.1+pve0"
	}
	return base + "9.2+pve1"
}

// --- power actions ---

type powerAction struct {
	name     string
	qemuType string
	lxcType  string
	dur      time.Duration
}

var powerActions = map[string]powerAction{
	"start":    {"start", "qmstart", "vzstart", 2 * time.Second},
	"stop":     {"stop", "qmstop", "vzstop", 1 * time.Second},
	"shutdown": {"shutdown", "qmshutdown", "vzshutdown", 3 * time.Second},
	"reboot":   {"reboot", "qmreboot", "vzreboot", 4 * time.Second},
	"reset":    {"reset", "qmreset", "", 500 * time.Millisecond},
	"suspend":  {"suspend", "qmsuspend", "vzsuspend", 1 * time.Second},
	"resume":   {"resume", "qmresume", "vzresume", 500 * time.Millisecond},
}

func handlePower(typ, action string) handlerFunc {
	pa := powerActions[action]
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.PowerMgmt")
		if err != nil {
			return nil, err
		}
		if l := g.Config["lock"]; l != "" && !(l == "suspended" && (action == "start" || action == "resume")) {
			if err := c.checkLock(g); err != nil {
				return nil, err
			}
		}
		s := c.s
		user := c.who.authID()
		kind := guestKind(g)
		id := strconv.Itoa(g.VMID)
		ttype := pa.qemuType
		if typ == "lxc" {
			ttype = pa.lxcType
		}
		if g.isTemplate() && (action == "start" || action == "reboot" || action == "resume") {
			if typ == "lxc" {
				return nil, internalErr("you can't start a CT if it's a template")
			}
			return nil, internalErr("you can't start a vm if it's a template")
		}

		// HA-managed guests: start/stop/shutdown become HA requests.
		if g.HA != nil && (action == "start" || action == "stop" || action == "shutdown") {
			want := "started"
			if action != "start" {
				want = "stopped"
			}
			htype := "hastart"
			if want == "stopped" {
				htype = "hastop"
			}
			verb := map[string]string{"started": "start", "stopped": "stop"}[want]
			lines := []taskLine{{0, fmt.Sprintf("Requesting HA %s for %s %d", verb, kind, g.VMID)}}
			t := s.startTask(g.Node, htype, id, user, 500*time.Millisecond, lines, func() string {
				g.HA.State = want
				return "OK"
			})
			// The CRM then carries the request out on the node.
			follow := "qmstart"
			if want == "stopped" {
				follow = "qmstop"
			}
			if typ == "lxc" {
				follow = "vz" + strings.TrimPrefix(follow, "qm")
			}
			s.startTaskAt(t.End, g.Node, follow, id, "root@pam", pa.dur, nil, func() string {
				if want == "started" {
					if !g.running() {
						s.doStart(g, s.clock.Now())
					}
				} else {
					s.doStop(g)
				}
				return "OK"
			})
			return t.UPID, nil
		}

		switch action {
		case "start":
			if g.running() && g.Config["lock"] != "suspended" {
				return s.failTask(g.Node, ttype, id, user, 300*time.Millisecond, fmt.Sprintf("%s %d already running", kind, g.VMID)).UPID, nil
			}
			var lines []taskLine
			if typ == "qemu" && hasCloudInit(g) {
				lines = append(lines, taskLine{300 * time.Millisecond, "generating cloud-init ISO"})
			}
			if g.Config["lock"] == "suspended" {
				lines = append(lines, taskLine{200 * time.Millisecond, "resuming VM from saved state"})
			}
			// PVE 9.2+ warns at every start while an EFI disk lacks the 2023 certificates (9.3.1).
			certs := typ == "qemu" && s.major >= 9 && efiNeedsCerts(g.Config["efidisk0"])
			if certs {
				lines = append(lines, taskLine{150 * time.Millisecond, "WARN: EFI disk without 'ms-cert=2023k' option, suggesting that not all UEFI 2023\ncertificates from Microsoft are enrolled yet."})
			}
			return s.startTask(g.Node, ttype, id, user, pa.dur, lines, func() string {
				delete(g.Config, "lock")
				s.doStart(g, s.clock.Now())
				if certs {
					return "WARNINGS: 1"
				}
				return "OK"
			}).UPID, nil
		case "stop":
			// A shutdown task still waiting for the guest holds its lock: overrule aborts it,
			// otherwise the stop cannot get the lock.
			shutdownType := map[string]string{"qemu": "qmshutdown", "lxc": "vzshutdown"}[typ]
			var waiting []*task
			for _, t := range s.st.tasks {
				if !t.Done && t.Type == shutdownType && t.ID == id {
					waiting = append(waiting, t)
				}
			}
			if len(waiting) > 0 {
				if overrule, _ := c.boolParam("overrule-shutdown"); !overrule {
					return s.failTask(g.Node, ttype, id, user, 10*time.Second, fmt.Sprintf("can't lock file '/var/lock/qemu-server/lock-%d.conf' - got timeout", g.VMID)).UPID, nil
				}
				now := s.clock.Now()
				for _, t := range waiting {
					t.End = now
					t.finish = func() string { return "interrupted by signal" }
					t.lines = append(t.lines, taskLine{now.Sub(t.Start), "received interrupt"})
				}
				s.tick()
			}
			var lines []taskLine
			if len(waiting) > 0 {
				lines = []taskLine{{0, fmt.Sprintf("overruling active shutdown tasks (%d)", len(waiting))}}
			}
			return s.startTask(g.Node, ttype, id, user, pa.dur, lines, func() string {
				s.doStop(g)
				return "OK"
			}).UPID, nil
		case "shutdown":
			if !g.running() {
				return s.failTask(g.Node, ttype, id, user, 300*time.Millisecond, fmt.Sprintf("%s %d not running", kind, g.VMID)).UPID, nil
			}
			force, _ := c.boolParam("forceStop")
			if g.IgnoreACPI {
				if !force {
					return s.failTask(g.Node, ttype, id, user, 5*time.Second, "VM quit/powerdown failed - got timeout").UPID, nil
				}
				lines := []taskLine{{4 * time.Second, "VM still running - terminating now with SIGTERM"}}
				return s.startTask(g.Node, ttype, id, user, 5*time.Second, lines, func() string {
					s.doStop(g)
					return "OK"
				}).UPID, nil
			}
			return s.startTask(g.Node, ttype, id, user, pa.dur, nil, func() string {
				s.doStop(g)
				return "OK"
			}).UPID, nil
		case "reboot":
			if !g.running() {
				return s.failTask(g.Node, ttype, id, user, 300*time.Millisecond, fmt.Sprintf("%s %d not running", kind, g.VMID)).UPID, nil
			}
			if g.IgnoreACPI {
				return s.failTask(g.Node, ttype, id, user, 5*time.Second, "VM quit/powerdown failed - got timeout").UPID, nil
			}
			return s.startTask(g.Node, ttype, id, user, pa.dur, nil, func() string {
				s.doStop(g)
				s.doStart(g, s.clock.Now())
				return "OK"
			}).UPID, nil
		case "reset":
			if !g.running() {
				return nil, internalErr("VM %d not running", g.VMID)
			}
			return s.startTask(g.Node, ttype, id, user, pa.dur, nil, func() string {
				g.StartedAt = s.clock.Now()
				return "OK"
			}).UPID, nil
		case "suspend":
			if !g.running() {
				return nil, internalErr("%s %d not running", kind, g.VMID)
			}
			todisk, _ := c.boolParam("todisk")
			if todisk && typ == "qemu" {
				lines := []taskLine{
					{200 * time.Millisecond, "suspending to disk"},
					{1 * time.Second, "saving VM state and RAM"},
				}
				return s.startTask(g.Node, ttype, id, user, 3*time.Second, lines, func() string {
					s.doStop(g)
					g.Config["lock"] = "suspended"
					return "OK"
				}).UPID, nil
			}
			return s.startTask(g.Node, ttype, id, user, pa.dur, nil, func() string {
				g.QMPStatus = "paused"
				return "OK"
			}).UPID, nil
		case "resume":
			if g.Config["lock"] == "suspended" {
				return s.startTask(g.Node, ttype, id, user, pa.dur, nil, func() string {
					delete(g.Config, "lock")
					s.doStart(g, s.clock.Now())
					return "OK"
				}).UPID, nil
			}
			if !g.running() {
				return nil, internalErr("%s %d not running", kind, g.VMID)
			}
			return s.startTask(g.Node, ttype, id, user, pa.dur, nil, func() string {
				g.QMPStatus = "running"
				return "OK"
			}).UPID, nil
		}
		return nil, errf(http.StatusNotImplemented, "unknown action")
	}
}

// startTaskAt registers a task that begins at a later point in time.
func (s *Server) startTaskAt(at time.Time, nodeName, typ, id, user string, dur time.Duration, lines []taskLine, finish func() string) *task {
	t := s.startTask(nodeName, typ, id, user, dur, lines, finish)
	shift := at.Sub(t.Start)
	if shift > 0 {
		t.Start = t.Start.Add(shift)
		t.End = t.End.Add(shift)
		delete(s.st.taskByID, t.UPID)
		t.UPID = formatUPID(nodeName, t.PID, t.PStart+int64(shift/(10*time.Millisecond)), t.Start, typ, id, user)
		t.PStart += int64(shift / (10 * time.Millisecond))
		s.st.taskByID[t.UPID] = t
	}
	return t
}

func (s *Server) doStart(g *guest, at time.Time) {
	s.applyPending(g)
	g.CIImage = nil // the image is regenerated at start
	g.Status = "running"
	g.StartedAt = at
	if g.Type == "qemu" {
		g.QMPStatus = "running"
	}
}

func (s *Server) doStop(g *guest) {
	g.Status = "stopped"
	g.StartedAt = time.Time{}
	if g.Type == "qemu" {
		g.QMPStatus = "stopped"
	}
}

func hasCloudInit(g *guest) bool {
	for k, v := range g.Config {
		if strings.Contains(v, "cloudinit") && (strings.HasPrefix(k, "ide") || strings.HasPrefix(k, "scsi") || strings.HasPrefix(k, "sata")) {
			return true
		}
	}
	return false
}

// --- config ---

func handleGuestConfigGet(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Audit")
		if err != nil {
			return nil, err
		}
		if snap := c.str("snapshot"); snap != "" {
			sn := g.Snapshots[snap]
			if sn == nil {
				return nil, internalErr("snapshot '%s' does not exist", snap)
			}
			return snapshotConfig(g, sn), nil
		}
		current, err := c.boolParam("current")
		if err != nil {
			return nil, err
		}
		conf := g.effectiveConfig()
		if current {
			conf = g.Config
		}
		out := typedConfig(typ, conf)
		out["digest"] = g.configDigest()
		return out, nil
	}
}

func handleGuestPending(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Audit")
		if err != nil {
			return nil, err
		}
		return pendingList(g), nil
	}
}

var controlParams = privSet([]string{"node", "vmid", "digest", "delete", "revert", "force", "skiplock", "background_delay"})

// configPrivs maps a config key to the privilege PVE requires to change it.
func configPriv(typ, key string) string {
	m := idxRe.FindStringSubmatch(key)
	prefix := key
	if m != nil {
		prefix = m[1]
	}
	switch prefix {
	case "cores", "sockets", "vcpus", "cpu", "cpulimit", "cpuunits", "affinity", "numa", "smp":
		return "VM.Config.CPU"
	case "memory", "balloon", "shares", "swap", "hugepages", "keephugepages":
		return "VM.Config.Memory"
	case "net":
		return "VM.Config.Network"
	case "ide", "sata", "scsi", "virtio", "efidisk", "tpmstate", "unused", "rootfs", "mp", "scsihw":
		return "VM.Config.Disk"
	case "cdrom":
		return "VM.Config.CDROM"
	case "ipconfig", "ciuser", "cipassword", "citype", "cicustom", "ciupgrade", "sshkeys", "nameserver", "searchdomain":
		return "VM.Config.Cloudinit"
	case "bios", "machine", "vga", "usb", "hostpci", "serial", "parallel", "audio", "rng", "scsihw_", "watchdog", "tpm", "ivshmem", "virtiofs", "dev":
		return "VM.Config.HWType"
	}
	return "VM.Config.Options"
}

// updateConfig applies a config change request. It is shared by the qemu
// PUT (sync) and POST (async) variants and the lxc PUT.
func (c *ctx) updateConfig(g *guest) *apiError {
	s := c.s
	if d := c.str("digest"); d != "" && d != g.configDigest() {
		// PVE words this differently for VMs and containers (checked on PVE 9.3).
		if g.Type == "qemu" {
			return internalErr("checksum mismatch (file change by other user?)")
		}
		return internalErr("detected modified configuration - file changed by other user? Try again.")
	}
	if err := c.checkLock(g); err != nil {
		return err
	}
	sets := map[string]string{}
	errs := map[string]string{}
	for k, v := range c.params {
		if controlParams[k] {
			continue
		}
		if !validConfigKey(g.Type, k) {
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
			continue
		}
		if g.Type == "lxc" && readOnlyLXC[k] {
			errs[k] = fmt.Sprintf("unable to modify read-only option: '%s'", k)
			continue
		}
		nv, msg := validateValue(g.Type, k, v)
		if msg != "" {
			errs[k] = msg
			continue
		}
		sets[k] = nv
	}
	dels := splitList(c.str("delete"))
	for _, k := range dels {
		if !validConfigKey(g.Type, k) {
			errs["delete"] = fmt.Sprintf("invalid configuration ID '%s'", k)
			continue
		}
		if _, ok := sets[k]; ok {
			errs[k] = fmt.Sprintf("cannot set and delete the same option '%s'", k)
		}
		if g.Type == "lxc" && k == "rootfs" {
			errs["delete"] = "unable to delete required option 'rootfs'"
		}
	}
	reverts := splitList(c.str("revert"))
	for _, k := range reverts {
		if !validConfigKey(g.Type, k) {
			errs["revert"] = fmt.Sprintf("invalid configuration ID '%s'", k)
		}
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	if len(sets) == 0 && len(dels) == 0 && len(reverts) == 0 {
		return paramErr1("delete", "no options specified")
	}
	// Privilege checks per key, as PVE does for config updates.
	vmPath := "/vms/" + strconv.Itoa(g.VMID)
	for k := range sets {
		if err := c.require(vmPath, configPriv(g.Type, k)); err != nil {
			return err
		}
	}
	for _, k := range dels {
		if err := c.require(vmPath, configPriv(g.Type, k)); err != nil {
			return err
		}
	}
	// Raw host devices need root@pam itself (not a token); mapped devices are for everyone.
	for _, k := range sortedKeys(sets) {
		if c.who.authID() == "root@pam" {
			break
		}
		p := parseProp(sets[k])
		host := p.first
		if host == "" {
			host = p.get("host")
		}
		if strings.HasPrefix(k, "usb") && idxRe.MatchString(k) && host != "" && host != "spice" {
			return internalErr("only root can set '%s' config for real devices", k)
		}
		if strings.HasPrefix(k, "hostpci") && p.get("mapping") == "" {
			return internalErr("only root can set '%s' config for non-mapped devices", k)
		}
	}
	// Bind and device mounts (a host path instead of a volume) are root@pam's business.
	if g.Type == "lxc" && c.who.authID() != "root@pam" {
		for k, v := range sets {
			if isDiskKey("lxc", k) && (strings.HasPrefix(parseProp(v).first, "/") || strings.HasPrefix(parseProp(g.Config[k]).first, "/")) {
				return errf(http.StatusForbidden, "Permission check failed (only root can set bind mounts: %s)", k)
			}
		}
	}
	// Container features: anyone but root@pam may only change nesting (PVE 9.3.1).
	if g.Type == "lxc" && c.who.authID() != "root@pam" {
		_, set := sets["features"]
		if set || slices.Contains(dels, "features") {
			before, after := parseProp(g.Config["features"]), parseProp(sets["features"])
			for _, f := range []string{"keyctl", "fuse", "mknod", "force_rw_sys", "mount"} {
				if before.get(f) != after.get(f) {
					return errf(http.StatusForbidden, "Permission check failed (changing feature flags (except nesting) is only allowed for root@pam)")
				}
			}
		}
	}
	if tz, ok := sets["timezone"]; ok && g.Type == "lxc" && tz != "host" && !tzRe.MatchString(tz) {
		return paramErr1("timezone", fmt.Sprintf("invalid format - invalid time zone '%s'\n", tz))
	}
	if g.Config["protection"] == "1" {
		for _, k := range dels {
			if strings.HasPrefix(k, "unused") {
				return internalErr("unable to delete '%s' - protection mode enabled", k)
			}
		}
	}
	now := s.clock.Now().Unix()

	// Normalize values that need allocation or generated data.
	for _, k := range sortedKeys(sets) {
		v := sets[k]
		var aerr *apiError
		switch {
		case isDiskKey(g.Type, k):
			v, aerr = s.processDiskValue(g, k, v, now)
		case strings.HasPrefix(k, "net") && idxRe.MatchString(k):
			v, aerr = s.processNetValue(g, k, v)
		}
		if aerr != nil {
			return aerr
		}
		sets[k] = v
	}

	if v, ok := sets["cipassword"]; ok && g.Type == "qemu" {
		sets["cipassword"] = hashCIPassword(v)
	}
	noteCloudInitChange(g, append(sortedKeys(sets), dels...))
	for _, k := range reverts {
		delete(g.Pending, k)
		g.PendDel = removeStr(g.PendDel, k)
	}
	running := g.running()
	for _, k := range dels {
		if running && !hotpluggable(g, k) {
			delete(g.Pending, k)
			if _, ok := g.Config[k]; ok && !contains(g.PendDel, k) {
				g.PendDel = append(g.PendDel, k)
			}
			continue
		}
		delete(g.Pending, k)
		g.PendDel = removeStr(g.PendDel, k)
		s.removeConfigKey(g, k)
	}
	for _, k := range sortedKeys(sets) {
		v := sets[k]
		if running && !hotpluggable(g, k) {
			if g.Config[k] == v {
				delete(g.Pending, k)
			} else {
				g.Pending[k] = v
			}
			g.PendDel = removeStr(g.PendDel, k)
			continue
		}
		delete(g.Pending, k)
		g.PendDel = removeStr(g.PendDel, k)
		s.setConfigKey(g, k, v)
	}
	return nil
}

func handleGuestConfigPut(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Config.Disk", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Memory",
			"VM.Config.Network", "VM.Config.HWType", "VM.Config.Options", "VM.Config.Cloudinit")
		if err != nil {
			return nil, err
		}
		if err := c.updateConfig(g); err != nil {
			return nil, err
		}
		return nil, nil
	}
}

func handleQemuConfigPost(c *ctx) (any, *apiError) {
	g, err := c.guest("qemu", "VM.Config.Disk", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Memory",
		"VM.Config.Network", "VM.Config.HWType", "VM.Config.Options", "VM.Config.Cloudinit")
	if err != nil {
		return nil, err
	}
	// Raising an existing EFI disk's ms-cert to 2023k enrolls the certificates in this task (9.3.1).
	enrolling := efiNeedsCerts(g.Config["efidisk0"])
	if err := c.updateConfig(g); err != nil {
		return nil, err
	}
	lines := []taskLine{{100 * time.Millisecond, fmt.Sprintf("update VM %d: %s", g.VMID, describeUpdate(c.params))}}
	if v, ok := c.params["efidisk0"]; ok && enrolling && strings.Contains(v, "ms-cert=2023k") {
		lines = append(lines, taskLine{200 * time.Millisecond, "efidisk0: enrolling Microsoft UEFI CA 2023"})
	}
	t := c.s.startTask(g.Node, "qmconfig", strconv.Itoa(g.VMID), c.who.authID(), 500*time.Millisecond, lines, nil)
	return t.UPID, nil
}

func describeUpdate(p map[string]string) string {
	var parts []string
	for _, k := range sortedKeys(p) {
		if k == "node" || k == "vmid" || k == "digest" {
			continue
		}
		v := p[k]
		if k == "cipassword" {
			v = "<hidden>"
		}
		parts = append(parts, "-"+k+" "+v)
	}
	return strings.Join(parts, " ")
}

func removeStr(list []string, x string) []string {
	out := list[:0]
	for _, v := range list {
		if v != x {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func contains(list []string, x string) bool {
	for _, v := range list {
		if v == x {
			return true
		}
	}
	return false
}

// --- snapshots ---

var snapNameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_\-]{1,39}$`)

func handleSnapshotList(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Audit")
		if err != nil {
			return nil, err
		}
		names := sortedKeys(g.Snapshots)
		sort.SliceStable(names, func(i, j int) bool { return g.Snapshots[names[i]].SnapTime < g.Snapshots[names[j]].SnapTime })
		out := []map[string]any{}
		for _, n := range names {
			sn := g.Snapshots[n]
			e := map[string]any{"name": sn.Name, "description": sn.Description, "snaptime": sn.SnapTime}
			if sn.Parent != "" {
				e["parent"] = sn.Parent
			}
			if typ == "qemu" {
				e["vmstate"] = boolInt(sn.VMState)
			}
			out = append(out, e)
		}
		cur := map[string]any{"name": "current", "description": "You are here!", "digest": g.configDigest()}
		if p := g.Config["parent"]; p != "" {
			cur["parent"] = p
		}
		if g.running() {
			cur["running"] = 1
		}
		out = append(out, cur)
		return out, nil
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func snapshotConfig(g *guest, sn *snapshot) map[string]any {
	out := typedConfig(g.Type, sn.Config)
	out["snaptime"] = sn.SnapTime
	if sn.Description != "" {
		out["description"] = sn.Description
	}
	if sn.Parent != "" {
		out["parent"] = sn.Parent
	}
	out["digest"] = g.configDigest()
	return out
}

func taskPrefix(typ string) string {
	if typ == "lxc" {
		return "vz"
	}
	return "qm"
}

func handleSnapshotCreate(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Snapshot")
		if err != nil {
			return nil, err
		}
		name := c.str("snapname")
		if name == "" {
			return nil, paramErr1("snapname", "property is missing and it is not optional")
		}
		if !snapNameRe.MatchString(name) {
			return nil, paramErr1("snapname", fmt.Sprintf("invalid format - invalid configuration ID '%s'", name))
		}
		if !c.s.hasFeature(g, "snapshot") {
			return nil, internalErr("snapshot feature is not available")
		}
		if name == "current" || name == "vzdump" {
			return nil, internalErr("invalid snapshot name '%s'", name)
		}
		if g.Snapshots[name] != nil {
			return nil, internalErr("snapshot name '%s' already used", name)
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		vmstate, _ := c.boolParam("vmstate")
		vmstate = vmstate && typ == "qemu" && g.running()
		desc := c.str("description")
		s := c.s
		g.Config["lock"] = "snapshot"
		var lines []taskLine
		at := 300 * time.Millisecond
		if vmstate {
			lines = append(lines, taskLine{at, "saving VM state and RAM using storage 'local-lvm'"},
				taskLine{at + time.Second, "completed saving the VM state in 1s, saved 812.40 MiB"})
			at += 1500 * time.Millisecond
		}
		for _, k := range sortedKeys(g.Config) {
			if isDiskKey(typ, k) && !strings.HasPrefix(k, "unused") {
				if vol := diskVolume(g.Config[k]); vol != "" {
					drive := "drive-" + k
					if typ == "lxc" {
						drive = k
					}
					lines = append(lines, taskLine{at, fmt.Sprintf("snapshotting '%s' (%s)", drive, vol)})
					at += 400 * time.Millisecond
				}
			}
		}
		t := s.startTask(g.Node, taskPrefix(typ)+"snapshot", strconv.Itoa(g.VMID), c.who.authID(), at+500*time.Millisecond, lines, func() string {
			conf := copyMap(g.Config)
			delete(conf, "lock")
			delete(conf, "parent")
			if vmstate {
				conf["vmstate"] = fmt.Sprintf("local-lvm:vm-%d-state-%s,size=1G", g.VMID, name)
			}
			g.Snapshots[name] = &snapshot{
				Name: name, Parent: g.Config["parent"], Description: desc,
				SnapTime: s.clock.Now().Unix(), VMState: vmstate, Config: conf,
			}
			g.Config["parent"] = name
			delete(g.Config, "lock")
			return "OK"
		})
		return t.UPID, nil
	}
}

func (c *ctx) snapshot(typ string, privs ...string) (*guest, *snapshot, *apiError) {
	g, err := c.guest(typ, privs...)
	if err != nil {
		return nil, nil, err
	}
	name := c.vars["snapname"]
	sn := g.Snapshots[name]
	if sn == nil {
		return nil, nil, internalErr("snapshot '%s' does not exist", name)
	}
	return g, sn, nil
}

func handleSnapshotIndex(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if _, _, err := c.snapshot(typ, "VM.Audit"); err != nil {
			return nil, err
		}
		return index("cmd", "config", "rollback"), nil
	}
}

func handleSnapshotDelete(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, sn, err := c.snapshot(typ, "VM.Snapshot")
		if err != nil {
			return nil, err
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		s := c.s
		g.Config["lock"] = "snapshot-delete"
		t := s.startTask(g.Node, taskPrefix(typ)+"delsnapshot", strconv.Itoa(g.VMID), c.who.authID(), 2*time.Second, nil, func() string {
			for _, other := range g.Snapshots {
				if other.Parent == sn.Name {
					other.Parent = sn.Parent
				}
			}
			if g.Config["parent"] == sn.Name {
				if sn.Parent != "" {
					g.Config["parent"] = sn.Parent
				} else {
					delete(g.Config, "parent")
				}
			}
			delete(g.Snapshots, sn.Name)
			delete(g.Config, "lock")
			return "OK"
		})
		return t.UPID, nil
	}
}

func handleSnapshotRollback(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, sn, err := c.snapshot(typ, "VM.Snapshot", "VM.Snapshot.Rollback")
		if err != nil {
			return nil, err
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		start, _ := c.boolParam("start")
		s := c.s
		g.Config["lock"] = "rollback"
		lines := []taskLine{}
		if g.running() && !sn.VMState {
			lines = append(lines, taskLine{200 * time.Millisecond, "stopping running guest before rollback"})
		}
		lines = append(lines, taskLine{800 * time.Millisecond, fmt.Sprintf("rolling back to snapshot '%s'", sn.Name)})
		t := s.startTask(g.Node, taskPrefix(typ)+"rollback", strconv.Itoa(g.VMID), c.who.authID(), 3*time.Second, lines, func() string {
			conf := copyMap(sn.Config)
			delete(conf, "vmstate")
			conf["parent"] = sn.Name
			g.Config = conf
			g.Pending = map[string]string{}
			g.PendDel = nil
			s.doStop(g)
			if sn.VMState || start {
				s.doStart(g, s.clock.Now())
			}
			return "OK"
		})
		return t.UPID, nil
	}
}

func handleSnapshotConfigGet(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, sn, err := c.snapshot(typ, "VM.Audit")
		if err != nil {
			return nil, err
		}
		return snapshotConfig(g, sn), nil
	}
}

func handleSnapshotConfigPut(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		_, sn, err := c.snapshot(typ, "VM.Snapshot")
		if err != nil {
			return nil, err
		}
		if c.has("description") {
			sn.Description = c.str("description")
		}
		return nil, nil
	}
}

func handleGuestRRD(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Audit")
		if err != nil {
			return nil, err
		}
		return c.s.guestRRD(c, g)
	}
}

func handleGuestIndex(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if _, err := c.guest(typ, "VM.Audit"); err != nil {
			return nil, err
		}
		if typ == "lxc" {
			return index("subdir", "config", "pending", "status", "vncproxy", "termproxy", "vncwebsocket", "spiceproxy",
				"migrate", "clone", "resize", "move_volume", "rrd", "rrddata", "firewall", "snapshot", "interfaces", "mtunnel", "mtunnelwebsocket", "remote_migrate"), nil
		}
		return index("subdir", "config", "pending", "status", "unlink", "vncproxy", "termproxy", "migrate", "resize",
			"move", "rrd", "rrddata", "monitor", "agent", "snapshot", "spiceproxy", "sendkey", "firewall", "mtunnel", "remote_migrate"), nil
	}
}

func handleGuestStatusIndex(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if _, err := c.guest(typ, "VM.Audit"); err != nil {
			return nil, err
		}
		cmds := []string{"current", "start", "stop", "shutdown", "reboot", "suspend", "resume"}
		if typ == "qemu" {
			cmds = append(cmds, "reset")
		}
		return index("subdir", cmds...), nil
	}
}

// efiNeedsCerts: an EFI disk with pre-enrolled keys whose ms-cert marker is not 2023k.
func efiNeedsCerts(v string) bool {
	p := parseProp(v)
	return v != "" && p.get("pre-enrolled-keys") == "1" && p.get("ms-cert") != "2023k"
}
