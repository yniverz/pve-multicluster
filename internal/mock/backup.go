package mock

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Backup and restore: vzdump, its defaults, extracting the guest config from a backup, prune
// (simulation and run), restore through guest creation, PBS file restore and storage identity.
// Messages are the ones PVE 9.3.1 returns (see the notes in the endpoint handlers).

// rawFile is a handler result written as a file download instead of JSON.
type rawFile struct {
	Name string
	Type string
	Body []byte
}

// isBackupStorage reports whether st is a PBS storage.
func isPBS(st *storage) bool { return st != nil && st.Type == "pbs" }

// backupType returns "lxc" or "qemu" for a backup volume.
func backupType(v *volume) string {
	if strings.Contains(v.VolID, "vzdump-lxc-") || strings.Contains(v.VolID, ":backup/ct/") {
		return "lxc"
	}
	return "qemu"
}

// handleVzdumpDefaults: GET /nodes/{node}/vzdump/defaults (the node's vzdump.conf merged with the
// built-in defaults; `storage` adds that storage's retention).
func handleVzdumpDefaults(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	out := map[string]any{
		"performance":      map[string]any{"max-workers": 16, "pbs-entries-max": 1048576},
		"mailnotification": "always", "zstd": 1, "remove": 1, "compress": "0", "ionice": 7, "stop": 0,
		"bwlimit": 0, "dumpdir": "/var/lib/vz/dump", "pigz": 0, "notification-mode": "auto", "quiet": 0,
		"all": 0, "stopwait": 10, "mode": "snapshot", "prune-backups": "keep-all=1", "stdexcludes": 1,
		"lockwait": 180, "storage": "local", "fleecing": map[string]any{"enabled": 0},
	}
	if id := c.str("storage"); id != "" {
		st := c.s.storageByID(id)
		if st == nil {
			return nil, internalErr("storage '%s' does not exist", id)
		}
		out["storage"] = id
		if pb, _ := st.Extra["prune-backups"].(string); pb != "" {
			out["prune-backups"] = pb
		}
	}
	return out, nil
}

var compressExt = map[string]string{"0": "", "1": ".lzo", "lzo": ".lzo", "gzip": ".gz", "zstd": ".zst"}

// expandNotes fills the template variables vzdump knows.
func (s *Server) expandNotes(tpl string, g *guest) string {
	r := strings.NewReplacer("{{guestname}}", g.name(), "{{node}}", g.Node, "{{vmid}}", strconv.Itoa(g.VMID),
		"{{cluster}}", s.st.clusterName)
	return r.Replace(tpl)
}

// handleVzdump: POST /nodes/{node}/vzdump. Backs up the guests of this node (selected by vmid, all,
// pool or exclude) to a storage with backup content, then prunes by the retention in effect.
func handleVzdump(c *ctx) (any, *apiError) {
	s := c.s
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if only := c.str("node"); only != "" && only != n.Name {
		return nil, internalErr("only run on node '%s'", only)
	}
	if b, _ := c.boolParam("stdout"); b {
		return nil, internalErr("stdout is not supported by the mock")
	}
	storeID := c.str("storage")
	if storeID == "" {
		storeID = "local"
	}
	st := s.storageByID(storeID)
	if st == nil {
		return nil, paramErr1("storage", fmt.Sprintf("storage '%s' does not exist", storeID))
	}
	if !contentHas(st.Content, "backup") {
		return nil, internalErr("storage '%s' does not support backups", storeID)
	}
	if st.Disabled || !st.onNode(n.Name) {
		return nil, internalErr("storage '%s' is not available on node '%s'", storeID, n.Name)
	}
	if err := c.require("/storage/"+storeID, "Datastore.AllocateSpace"); err != nil {
		return nil, err
	}
	mode, err := c.enumParam("mode", "snapshot", "snapshot", "suspend", "stop")
	if err != nil {
		return nil, err
	}
	compress, err := c.enumParam("compress", "0", "0", "1", "gzip", "lzo", "zstd")
	if err != nil {
		return nil, err
	}
	all, _ := c.boolParam("all")
	excl := map[int]bool{}
	for _, x := range splitList(c.str("exclude")) {
		id, _ := strconv.Atoi(x)
		excl[id] = true
	}
	want := map[int]bool{}
	for _, x := range splitList(c.str("vmid")) {
		id, perr := parseVMID(x)
		if perr != nil {
			return nil, paramErr1("vmid", "invalid format - value does not look like a valid VM ID")
		}
		want[id] = true
	}
	pool := c.str("pool")
	if pool != "" && s.st.pools[pool] == nil {
		return nil, internalErr("pool '%s' does not exist", pool)
	}
	if !all && pool == "" && len(want) == 0 {
		return nil, paramErr1("vmid", "property is missing and it is not optional")
	}
	var list []*guest
	for _, id := range sortedGuestIDs(s) {
		g := s.st.guests[id]
		if g.Node != n.Name || g.isTemplate() && !want[id] {
			continue
		}
		if all && !excl[id] || want[id] || pool != "" && g.Pool == pool {
			list = append(list, g)
		}
	}
	for id := range want {
		if g := s.st.guests[id]; g == nil {
			return nil, internalErr("Unable to find VM %d", id)
		}
	}
	// guests picked by ID that run elsewhere are that node's business
	if len(list) == 0 && !all && pool == "" {
		return "OK", nil
	}
	for _, g := range list {
		if err := c.require("/vms/"+strconv.Itoa(g.VMID), "VM.Backup"); err != nil {
			return nil, err
		}
	}
	protect, _ := c.boolParam("protected")
	remove := true
	if c.has("remove") {
		remove, _ = c.boolParam("remove")
	}
	retention := c.str("prune-backups")
	if retention == "" {
		retention, _ = st.Extra["prune-backups"].(string)
	}
	tpl := c.str("notes-template")
	id := ""
	if len(want) == 1 && !all && pool == "" {
		for k := range want {
			id = strconv.Itoa(k)
		}
	}
	now := s.clock.Now()
	lines := []taskLine{{0, "INFO: starting new backup job: vzdump " + vzdumpArgs(c.params, n.Name)}}
	type planned struct {
		g    *guest
		conf map[string]string
		at   time.Time
	}
	var plan []planned
	at := 200 * time.Millisecond
	for _, g := range list {
		kind := map[string]string{"qemu": "qemu", "lxc": "lxc"}[g.Type]
		bmode := mode
		if !g.running() {
			bmode = "stop"
		}
		start := now.Add(at)
		lines = append(lines,
			taskLine{at, fmt.Sprintf("INFO: Starting Backup of VM %d (%s)", g.VMID, kind)},
			taskLine{at, "INFO: Backup started at " + start.UTC().Format("2006-01-02 15:04:05")},
			taskLine{at, "INFO: status = " + g.Status},
			taskLine{at, "INFO: backup mode: " + bmode},
			taskLine{at + 300*time.Millisecond, "INFO: creating vzdump archive"},
			taskLine{at + 1500*time.Millisecond, fmt.Sprintf("INFO: Finished Backup of VM %d (00:00:02)", g.VMID)})
		conf := copyMap(g.Config)
		delete(conf, "lock")
		plan = append(plan, planned{g, conf, start})
		at += 2 * time.Second
	}
	lines = append(lines, taskLine{at, "INFO: Backup job finished successfully"})
	user := c.who.authID()
	return s.startTask(n.Name, "vzdump", id, user, at+100*time.Millisecond, lines, func() string {
		for _, p := range plan {
			v := s.backupVolume(st, n.Name, p.g, p.conf, p.at, compress)
			if tpl != "" {
				v.Notes = s.expandNotes(tpl, p.g)
			}
			v.Protect = protect
			s.st.volumes = append(s.st.volumes, v)
			if remove && retention != "" {
				opts := parseRetention(retention)
				if !opts.all() {
					for _, m := range pruneMarks(s.backupGroup(st, n.Name, p.g.Type, p.g.VMID), opts) {
						if m.mark == "remove" {
							s.deleteVolume(m.v.VolID)
						}
					}
				}
			}
		}
		return "OK"
	}).UPID, nil
}

func sortedGuestIDs(s *Server) []int {
	ids := make([]int, 0, len(s.st.guests))
	for id := range s.st.guests {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}

// vzdumpArgs renders the call like the task log's first line does.
func vzdumpArgs(p map[string]string, node string) string {
	var parts []string
	if v := p["vmid"]; v != "" {
		parts = append(parts, strings.ReplaceAll(v, ",", " "))
	}
	for _, k := range sortedKeys(p) {
		if k == "vmid" || k == "node" {
			continue
		}
		v := p[k]
		if strings.ContainsAny(v, " {}'") {
			v = "'" + v + "'"
		}
		parts = append(parts, "--"+k+" "+v)
	}
	return strings.Join(append(parts, "--node "+node), " ")
}

// backupVolume names a new backup like vzdump (file storages) or PBS (snapshots) do.
func (s *Server) backupVolume(st *storage, nodeName string, g *guest, conf map[string]string, at time.Time, compress string) *volume {
	size := guestDiskSize(g) / 5
	if size < 4<<20 {
		size = 4 << 20
	}
	v := &volume{Storage: st.ID, Size: size, VMID: g.VMID, Content: "backup", CTime: at.Unix(), Conf: conf}
	if !st.Shared {
		v.Node = nodeName
	}
	if isPBS(st) {
		kind, f := "vm", "pbs-vm"
		if g.Type == "lxc" {
			kind, f = "ct", "pbs-ct"
		}
		v.VolID = fmt.Sprintf("%s:backup/%s/%d/%s", st.ID, kind, g.VMID, at.UTC().Format("2006-01-02T15:04:05Z"))
		v.Format = f
		return v
	}
	base, kind := "vma", "qemu"
	if g.Type == "lxc" {
		base, kind = "tar", "lxc"
	}
	v.Format = base + compressExt[compress]
	if v.Format != base {
		v.Format = base + "." + strings.TrimPrefix(compressExt[compress], ".")
	}
	v.VolID = fmt.Sprintf("%s:backup/vzdump-%s-%d-%s.%s", st.ID, kind, g.VMID, at.UTC().Format("2006_01_02-15_04_05"), v.Format)
	return v
}

// backupGroup lists the backups of one guest on a storage.
func (s *Server) backupGroup(st *storage, nodeName, typ string, vmid int) []*volume {
	var out []*volume
	for _, v := range s.volumesOn(st, nodeName) {
		if v.Content == "backup" && v.VMID == vmid && backupType(v) == typ {
			out = append(out, v)
		}
	}
	return out
}

// --- retention ---

type retention struct {
	keepAll bool
	keep    map[string]int // last, hourly, daily, weekly, monthly, yearly
}

func (r retention) all() bool { return r.keepAll }

func parseRetention(s string) retention {
	r := retention{keep: map[string]int{}}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		n, _ := strconv.Atoi(v)
		if k == "keep-all" {
			r.keepAll = n == 1
			continue
		}
		if n > 0 {
			r.keep[strings.TrimPrefix(k, "keep-")] = n
		}
	}
	return r
}

type pruneMark struct {
	v    *volume
	mark string // keep | remove | protected
}

// pruneMarks applies the retention to one backup group: going from newest to oldest, each keep
// option keeps the newest backup of each of its periods until its count is used up; protected
// backups are never removed and do not count; everything left over is removed.
func pruneMarks(group []*volume, r retention) []pruneMark {
	list := append([]*volume(nil), group...)
	sort.Slice(list, func(i, j int) bool {
		if list[i].CTime != list[j].CTime {
			return list[i].CTime > list[j].CTime
		}
		return list[i].VolID > list[j].VolID
	})
	mark := map[*volume]string{}
	if r.keepAll {
		for _, v := range list {
			mark[v] = "keep"
		}
	}
	periods := []struct {
		key string
		id  func(t time.Time, v *volume) string
	}{
		{"last", func(_ time.Time, v *volume) string { return v.VolID }},
		{"hourly", func(t time.Time, _ *volume) string { return t.Format("2006/01/02/15") }},
		{"daily", func(t time.Time, _ *volume) string { return t.Format("2006/01/02") }},
		{"weekly", func(t time.Time, _ *volume) string { y, w := t.ISOWeek(); return fmt.Sprintf("%d/%d", y, w) }},
		{"monthly", func(t time.Time, _ *volume) string { return t.Format("2006/01") }},
		{"yearly", func(t time.Time, _ *volume) string { return t.Format("2006") }},
	}
	for _, p := range periods {
		n := r.keep[p.key]
		if n == 0 || r.keepAll {
			continue
		}
		kept := map[string]bool{}
		for _, v := range list {
			if mark[v] == "keep" {
				kept[p.id(time.Unix(v.CTime, 0).UTC(), v)] = true
			}
		}
		chosen := map[string]bool{}
		for _, v := range list {
			if mark[v] != "" {
				continue
			}
			if v.Protect {
				mark[v] = "protected"
				continue
			}
			id := p.id(time.Unix(v.CTime, 0).UTC(), v)
			if kept[id] {
				continue
			}
			if !chosen[id] {
				if len(chosen) >= n {
					break
				}
				chosen[id] = true
				mark[v] = "keep"
			} else {
				mark[v] = "remove"
			}
		}
	}
	out := make([]pruneMark, 0, len(list))
	for _, v := range list {
		m := mark[v]
		if m == "" {
			m = "remove"
			if v.Protect {
				m = "protected"
			}
		}
		out = append(out, pruneMark{v, m})
	}
	return out
}

// pruneScope reads the prune parameters shared by the simulation and the run.
func (c *ctx) pruneScope() (*node, *storage, retention, []*volume, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, nil, retention{}, nil, err
	}
	typ := c.str("type")
	if typ != "" && typ != "qemu" && typ != "lxc" {
		return nil, nil, retention{}, nil, paramErr1("type", "value '"+typ+"' does not have a value in the enumeration 'qemu, lxc'")
	}
	vmid, err := c.intParam("vmid", 0)
	if err != nil {
		return nil, nil, retention{}, nil, err
	}
	if vmid != 0 {
		if !c.s.canAll(c.who, "/storage/"+st.ID, "Datastore.Allocate") {
			if err := c.require("/vms/"+strconv.Itoa(vmid), "VM.Backup"); err != nil {
				return nil, nil, retention{}, nil, err
			}
			if err := c.require("/storage/"+st.ID, "Datastore.AllocateSpace"); err != nil {
				return nil, nil, retention{}, nil, err
			}
		}
	} else if err := c.require("/storage/"+st.ID, "Datastore.Allocate"); err != nil {
		return nil, nil, retention{}, nil, err
	}
	spec := c.str("prune-backups")
	if spec == "" {
		spec, _ = st.Extra["prune-backups"].(string)
	}
	var list []*volume
	for _, v := range c.s.volumesOn(st, n.Name) {
		if v.Content != "backup" || vmid != 0 && v.VMID != vmid || typ != "" && backupType(v) != typ {
			continue
		}
		list = append(list, v)
	}
	if spec == "" {
		return n, st, retention{}, list, internalErr("no prune-backups options configured for storage '%s'", st.ID)
	}
	return n, st, parseRetention(spec), list, nil
}

// pruneAll groups the backups by guest and marks each group.
func pruneAll(list []*volume, r retention) []pruneMark {
	groups := map[string][]*volume{}
	var keys []string
	for _, v := range list {
		k := backupType(v) + "/" + strconv.Itoa(v.VMID)
		if groups[k] == nil {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], v)
	}
	sort.Strings(keys)
	var out []pruneMark
	for _, k := range keys {
		out = append(out, pruneMarks(groups[k], r)...)
	}
	return out
}

// handlePruneList: GET /nodes/{node}/storage/{storage}/prunebackups (what a prune would do).
func handlePruneList(c *ctx) (any, *apiError) {
	_, _, r, list, err := c.pruneScope()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, m := range pruneAll(list, r) {
		out = append(out, map[string]any{"volid": m.v.VolID, "ctime": m.v.CTime, "vmid": m.v.VMID,
			"type": backupType(m.v), "mark": m.mark})
	}
	return out, nil
}

// handlePruneRun: DELETE /nodes/{node}/storage/{storage}/prunebackups. A task (id `<vmid>@<storage>`,
// or the storage alone); missing retention fails the task, as on PVE 9.3.1.
func handlePruneRun(c *ctx) (any, *apiError) {
	n, st, r, list, err := c.pruneScope()
	if n == nil {
		return nil, err
	}
	s := c.s
	id := st.ID
	if vm := c.str("vmid"); vm != "" {
		id = vm + "@" + st.ID
	}
	if err != nil {
		return s.failTask(n.Name, "prunebackups", id, c.who.authID(), 300*time.Millisecond, err.Message).UPID, nil
	}
	var lines []taskLine
	var doomed []string
	for _, m := range pruneAll(list, r) {
		if m.mark == "remove" {
			lines = append(lines, taskLine{100 * time.Millisecond, "removing backup '" + m.v.VolID + "'"})
			doomed = append(doomed, m.v.VolID)
		}
	}
	return s.startTask(n.Name, "prunebackups", id, c.who.authID(), 500*time.Millisecond, lines, func() string {
		for _, v := range doomed {
			s.deleteVolume(v)
		}
		return "OK"
	}).UPID, nil
}

// handleExtractConfig: GET /nodes/{node}/vzdump/extractconfig (the guest config stored in a backup).
func handleExtractConfig(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	volid := c.str("volume")
	v := c.s.findVolume(volid)
	if v == nil || v.Content != "backup" {
		return nil, internalErr("volume '%s' does not exist", volid)
	}
	st := c.s.storageByID(v.Storage)
	if !st.Shared && v.Node != n.Name {
		return nil, internalErr("volume '%s' does not exist", volid)
	}
	if !c.s.canAll(c.who, "/storage/"+st.ID, "Datastore.Allocate") {
		if err := c.require("/vms/"+strconv.Itoa(v.VMID), "VM.Backup"); err != nil {
			return nil, err
		}
		if err := c.require("/storage/"+st.ID, "Datastore.AllocateSpace"); err != nil {
			return nil, err
		}
	}
	var b strings.Builder
	conf := copyMap(v.Conf)
	// like the config file: the description as comment lines on top
	if d, ok := conf["description"]; ok {
		for _, l := range strings.Split(strings.TrimRight(d, "\n"), "\n") {
			b.WriteString("#" + l + "\n")
		}
		delete(conf, "description")
	}
	writeConf(&b, conf)
	if backupType(v) == "qemu" && !isPBS(st) {
		for _, k := range sortedKeys(v.Conf) {
			if vol := diskVolume(v.Conf[k]); vol != "" && isDiskKey("qemu", k) {
				store, _, _ := strings.Cut(vol, ":")
				fmt.Fprintf(&b, "#qmdump#map:%s:drive-%s:%s:raw:\n", k, k, store)
			}
		}
	}
	return b.String(), nil
}

// --- restore ---

func metaUID(conf map[string]string) string {
	return parseProp(conf["meta"]).get("uid")
}

func (s *Server) randomUID() string {
	const abc = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 20)
	for i := range b {
		b[i] = abc[s.rnd.Intn(len(abc))]
	}
	return string(b)
}

// restoreGuest handles POST /nodes/{node}/qemu with `archive` and POST /nodes/{node}/lxc with
// `restore=1`: the guest is (re)created from the backup's config, its disks are allocated on
// `storage` (VMs: on their original storage when none is given), extra parameters override the
// backed-up config, and an existing guest is only overwritten with `force`.
func restoreGuest(c *ctx, typ string, n *node, vmid int, archive string, skip map[string]bool) (any, *apiError) {
	s := c.s
	kind := map[string]string{"qemu": "VM", "lxc": "CT"}[typ]
	v := s.findVolume(archive)
	if v == nil || v.Content != "backup" {
		return nil, internalErr("volume '%s' does not exist", archive)
	}
	bst := s.storageByID(v.Storage)
	if !bst.Shared && v.Node != n.Name {
		return nil, internalErr("volume '%s' does not exist", archive)
	}
	if backupType(v) != typ {
		return nil, internalErr("archive '%s' is not a %s backup", archive, kind)
	}
	force, _ := c.boolParam("force")
	old := s.st.guests[vmid]
	if old != nil {
		if !force {
			if typ == "lxc" {
				return nil, internalErr("CT %d already exists on node '%s'", vmid, old.Node)
			}
			return nil, internalErr("unable to restore VM %d - VM %d already exists on node '%s'", vmid, vmid, old.Node)
		}
		if old.Type != typ {
			return nil, internalErr("unable to restore %s %d - %s %d already exists", kind, vmid, guestKind(old), vmid)
		}
		if old.Node != n.Name {
			return nil, internalErr("unable to restore %s %d - %s %d already exists on node '%s'", kind, vmid, kind, vmid, old.Node)
		}
		if old.Config["protection"] == "1" {
			return nil, internalErr("unable to restore %s %d - protection mode enabled", kind, vmid)
		}
		if old.running() {
			return nil, internalErr("unable to restore %s %d - %s is running", kind, vmid, kind)
		}
		if err := c.checkLock(old); err != nil {
			return nil, err
		}
	}
	storeID := c.str("storage")
	if typ == "lxc" && storeID == "" {
		storeID = "local"
	}
	if storeID != "" {
		st := s.storageByID(storeID)
		want := map[string]string{"qemu": "images", "lxc": "rootdir"}[typ]
		if st == nil {
			return nil, paramErr1("storage", fmt.Sprintf("storage '%s' does not exist", storeID))
		}
		if !contentHas(st.Content, want) {
			msg := "storage '" + storeID + "' does not support container directories"
			if typ == "qemu" {
				msg = "storage '" + storeID + "' does not support vm images"
			}
			return nil, paramErr1("storage", msg)
		}
	}
	// overrides
	sets := map[string]string{}
	errs := map[string]string{}
	for k, val := range c.params {
		if skip[k] || k == "archive" || k == "allow-identity-mismatch" || k == "unprivileged" && typ == "lxc" {
			continue
		}
		if !validConfigKey(typ, k) {
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
			continue
		}
		nv, msg := validateValue(typ, k, val)
		if msg != "" {
			errs[k] = msg
			continue
		}
		sets[k] = nv
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	unique, _ := c.boolParam("unique")
	start, _ := c.boolParam("start")
	ha, _ := c.boolParam("ha-managed")
	live, _ := c.boolParam("live-restore")
	allowMismatch, _ := c.boolParam("allow-identity-mismatch")
	user := c.who.authID()
	ttype := map[string]string{"qemu": "qmrestore", "lxc": "vzrestore"}[typ]
	if live && !isPBS(bst) {
		return s.failTask(n.Name, ttype, strconv.Itoa(vmid), user, 300*time.Millisecond,
			"live-restore is only compatible with backup images from a Proxmox Backup Server").UPID, nil
	}
	bUID, oUID := metaUID(v.Conf), ""
	if old != nil {
		oUID = metaUID(old.Config)
	}
	if old != nil && s.major >= 9 && bUID != "" && oUID != "" && bUID != oUID && !allowMismatch {
		msg := fmt.Sprintf("unable to restore %s %d - backup belongs to another guest: its uid '%s' differs from uid '%s' of the existing %s %d - use 'allow-identity-mismatch' to overwrite the %s anyway",
			kind, vmid, bUID, oUID, kind, vmid, kind)
		return s.failTask(n.Name, ttype, strconv.Itoa(vmid), user, 400*time.Millisecond, msg).UPID, nil
	}
	if old != nil {
		old.Config["lock"] = "create"
	}
	lines := []taskLine{{50 * time.Millisecond, "restoring '" + archive + "' now.."}}
	if bw := c.str("bwlimit"); bw != "" {
		lines = append([]taskLine{{0, "applying read rate limit: " + bw}}, lines...)
	}
	unpriv, hasUnpriv := c.boolParamOK("unprivileged")
	return s.startTask(n.Name, ttype, strconv.Itoa(vmid), user, 1500*time.Millisecond, lines, func() string {
		now := s.clock.Now().Unix()
		g := &guest{VMID: vmid, Type: typ, Node: n.Name, Status: "stopped", QMPStatus: "stopped",
			Config: map[string]string{}, Pending: map[string]string{}, Snapshots: map[string]*snapshot{},
			Load: 0.05, MemFrac: 0.3}
		if old != nil {
			g.Pool, g.HA = old.Pool, old.HA
			for _, k := range guestDisks(old, old.Config) {
				s.deleteVolume(diskVolume(old.Config[k]))
			}
		} else if p := c.str("pool"); p != "" {
			g.Pool = p
		}
		conf := copyMap(v.Conf)
		for _, k := range sortedKeys(conf) {
			val := conf[k]
			if strings.HasPrefix(k, "unused") {
				delete(conf, k)
				continue
			}
			if !isDiskKey(typ, k) || diskVolume(val) == "" {
				continue
			}
			p := parseProp(val)
			if p.get("backup") == "0" {
				delete(conf, k)
				continue
			}
			target := storeID
			if target == "" {
				target, _, _ = strings.Cut(diskVolume(val), ":")
			}
			size := parseSize(p.get("size"))
			if size <= 0 {
				size = 1 << 30
			}
			nv, err := s.allocVolume(target, n.Name, vmid, typ, size, now)
			if err != nil {
				return err.Message
			}
			p.first = nv.VolID
			conf[k] = p.String()
		}
		for k, val := range sets {
			conf[k] = val
		}
		if typ == "lxc" && hasUnpriv {
			if unpriv {
				conf["unprivileged"] = "1"
			} else {
				delete(conf, "unprivileged")
			}
		}
		uid := bUID
		switch {
		case old != nil && oUID != "":
			uid = oUID
		case unique || uid == "" && s.major >= 9:
			uid = s.randomUID()
		}
		mp := parseProp(conf["meta"])
		if uid != "" && s.major >= 9 {
			mp.set("uid", uid)
		}
		if mp.String() != "" {
			conf["meta"] = mp.String()
		}
		if unique {
			for k, val := range conf {
				if !strings.HasPrefix(k, "net") || !idxRe.MatchString(k) {
					continue
				}
				p := parseProp(val)
				if typ == "lxc" {
					p.set("hwaddr", s.randomMAC())
				} else if p.first != "" {
					if _, mac, ok := strings.Cut(p.first, "="); ok && mac != "" {
						p.first = strings.SplitN(p.first, "=", 2)[0] + "=" + s.randomMAC()
					}
				}
				conf[k] = p.String()
			}
			if typ == "qemu" {
				conf["vmgenid"] = s.randomUUID()
			}
		}
		g.Config = conf
		s.st.guests[vmid] = g
		if ha && g.HA == nil {
			prefix := map[string]string{"qemu": "vm:", "lxc": "ct:"}[typ]
			g.HA = newHA(prefix+strconv.Itoa(vmid), haCreateState(start), nil)
		}
		if start || live {
			s.doStart(g, s.clock.Now())
		}
		return "OK"
	}).UPID, nil
}

// --- PBS file restore ---

type frEntry struct {
	name  string
	typ   string // d | f | l | v
	size  int64
	kids  []frEntry
	body  string
	mtime int64
}

// frTree is the fake content of a backup for file restore: the archives, for VMs the partitions
// of each disk, then a small file system.
func frTree(v *volume) []frEntry {
	t := v.CTime
	f := func(name, body string) frEntry {
		return frEntry{name: name, typ: "f", size: int64(len(body)), body: body, mtime: t - 3600}
	}
	host := v.Conf["hostname"]
	if host == "" {
		host = v.Conf["name"]
	}
	fs := []frEntry{
		{name: "etc", typ: "d", mtime: t, kids: []frEntry{
			f("hostname", host+"\n"),
			f("hosts", "127.0.0.1 localhost\n127.0.1.1 "+host+"\n"),
			{name: "nginx", typ: "d", mtime: t, kids: []frEntry{f("nginx.conf", "worker_processes auto;\nevents {}\n")}},
		}},
		{name: "home", typ: "d", mtime: t, kids: []frEntry{
			{name: "admin", typ: "d", mtime: t, kids: []frEntry{f(".profile", "export EDITOR=vi\n"), f("notes.txt", "backup test file\n")}},
		}},
		{name: "var", typ: "d", mtime: t, kids: []frEntry{
			{name: "log", typ: "d", mtime: t, kids: []frEntry{f("syslog", strings.Repeat("Nov 28 02:00:00 "+host+" systemd[1]: Started.\n", 40))}},
		}},
		{name: "bin", typ: "l", mtime: t},
	}
	if backupType(v) == "lxc" {
		return []frEntry{{name: "root.pxar.didx", typ: "v", mtime: t, kids: fs}}
	}
	var out []frEntry
	for _, k := range sortedKeys(v.Conf) {
		if isDiskKey("qemu", k) && diskVolume(v.Conf[k]) != "" && parseProp(v.Conf[k]).get("backup") != "0" {
			out = append(out, frEntry{name: "drive-" + k + ".img.fidx", typ: "v", mtime: t, kids: []frEntry{
				{name: "part", typ: "d", mtime: t, kids: []frEntry{
					{name: "1", typ: "d", mtime: t, kids: []frEntry{{name: "EFI", typ: "d", mtime: t}}},
					{name: "2", typ: "d", mtime: t, kids: fs},
				}},
			}})
		}
	}
	return out
}

// frVolume resolves the volume of a file-restore call (PBS snapshots only).
func (c *ctx) frVolume() (*volume, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	volid := c.str("volume")
	if !strings.Contains(volid, ":") {
		volid = st.ID + ":" + volid
	}
	if !isPBS(st) {
		return nil, internalErr("not a PBS storage")
	}
	for _, v := range c.s.volumesOn(st, n.Name) {
		if v.VolID == volid && v.Content == "backup" {
			if !c.s.canAll(c.who, "/storage/"+st.ID, "Datastore.Allocate") {
				if err := c.require("/vms/"+strconv.Itoa(v.VMID), "VM.Backup"); err != nil {
					return nil, err
				}
			}
			return v, nil
		}
	}
	return nil, internalErr("volume '%s' does not exist", volid)
}

// frFind walks the tree to a base64 path ("/" = the archives).
func frFind(root []frEntry, b64 string) (path string, e *frEntry, kids []frEntry, err *apiError) {
	p := "/"
	if b64 != "/" && b64 != "" {
		raw, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			return "", nil, nil, paramErr1("filepath", "invalid base64 path")
		}
		p = string(raw)
	}
	kids = root
	for _, part := range strings.Split(strings.Trim(p, "/"), "/") {
		if part == "" {
			continue
		}
		var hit *frEntry
		for i := range kids {
			if kids[i].name == part {
				hit = &kids[i]
			}
		}
		if hit == nil {
			return "", nil, nil, internalErr("path '%s' not found", p)
		}
		e, kids = hit, hit.kids
	}
	return strings.TrimSuffix(p, "/"), e, kids, nil
}

// handleFileRestoreList: GET /nodes/{node}/storage/{storage}/file-restore/list.
func handleFileRestoreList(c *ctx) (any, *apiError) {
	v, err := c.frVolume()
	if err != nil {
		return nil, err
	}
	p, e, kids, err := frFind(frTree(v), c.str("filepath"))
	if err != nil {
		return nil, err
	}
	if e != nil && e.typ == "f" {
		return nil, internalErr("'%s' is not a directory", p)
	}
	out := []map[string]any{}
	for _, k := range kids {
		full := p + "/" + k.name
		m := map[string]any{"filepath": base64.StdEncoding.EncodeToString([]byte(full)), "text": k.name,
			"type": k.typ, "leaf": k.typ == "f" || k.typ == "l", "mtime": k.mtime}
		if k.typ == "f" {
			m["size"] = k.size
		}
		out = append(out, m)
	}
	return out, nil
}

// handleFileRestoreDownload: GET /nodes/{node}/storage/{storage}/file-restore/download (a file as
// is, a directory as zip or, with `tar`, as tar.zst).
func handleFileRestoreDownload(c *ctx) (any, *apiError) {
	v, err := c.frVolume()
	if err != nil {
		return nil, err
	}
	p, e, kids, err := frFind(frTree(v), c.str("filepath"))
	if err != nil {
		return nil, err
	}
	if e != nil && e.typ == "f" {
		return &rawFile{Name: e.name, Type: "application/octet-stream", Body: []byte(e.body)}, nil
	}
	name := "backup"
	if e != nil {
		name = e.name
	}
	useTar, _ := c.boolParam("tar")
	var buf bytes.Buffer
	if useTar {
		tw := tar.NewWriter(&buf)
		frWalk(kids, name, func(path string, x frEntry) {
			_ = tw.WriteHeader(&tar.Header{Name: path, Mode: 0o644, Size: int64(len(x.body)), ModTime: time.Unix(x.mtime, 0)})
			_, _ = tw.Write([]byte(x.body))
		})
		_ = tw.Close()
		return &rawFile{Name: name + ".tar.zst", Type: "application/zstd", Body: buf.Bytes()}, nil
	}
	zw := zip.NewWriter(&buf)
	frWalk(kids, name, func(path string, x frEntry) {
		w, _ := zw.Create(path)
		_, _ = w.Write([]byte(x.body))
	})
	_ = zw.Close()
	_ = p
	return &rawFile{Name: name + ".zip", Type: "application/zip", Body: buf.Bytes()}, nil
}

func frWalk(kids []frEntry, prefix string, fn func(path string, e frEntry)) {
	for _, k := range kids {
		path := prefix + "/" + k.name
		if k.typ == "f" {
			fn(path, k)
		}
		frWalk(k.kids, path, fn)
	}
}

// handleStorageIdentity: GET /nodes/{node}/storage/{storage}/identity (9.2+; only PBS implements it).
func handleStorageIdentity(c *ctx) (any, *apiError) {
	_, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	if !isPBS(st) {
		return nil, internalErr("get_identity not implemented for this plugin at /usr/share/perl5/PVE/Storage/Plugin.pm line 2961.")
	}
	fp, _ := st.Extra["fingerprint"].(string)
	return map[string]any{"type": "pbs", "id": "pbs:" + strings.ReplaceAll(fp, ":", "")[:16] + "/" + fmt.Sprint(st.Extra["datastore"])}, nil
}
