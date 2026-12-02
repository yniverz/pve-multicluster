package mock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// --- backup jobs (/cluster/backup) ---

// backupJob is a scheduled vzdump job. Conf holds the job's parameters as PVE stores them
// (property strings as strings); the API returns property strings parsed into objects.
type backupJob struct {
	ID   string
	Conf map[string]string
}

var backupJobProps = map[string]bool{"fleecing": true, "performance": true, "prune-backups": true}

var backupJobBools = privSet(strings.Fields("all enabled protected quiet remove repeat-missed stdexcludes stop"))
var backupJobInts = privSet(strings.Fields("bwlimit ionice lockwait pigz stopwait zstd"))

// backupJobKeys are the parameters a job stores (everything else is rejected).
var backupJobKeys = privSet(strings.Fields("all bwlimit comment compress dow dumpdir enabled exclude exclude-path " +
	"fleecing ionice lockwait mailnotification mailto mode node notes-template notification-mode " +
	"pbs-change-detection-mode performance pigz pool protected prune-backups quiet remove repeat-missed " +
	"schedule script starttime stdexcludes stop stopwait storage tmpdir vmid zstd"))

func (s *Server) backupJob(id string) *backupJob {
	for _, j := range s.st.backupJobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

// propObject parses "a=1,b=x" into {"a": "1", "b": "x"} (numbers stay strings, as PVE returns them
// for prune-backups and performance; fleecing's enabled is a number).
func propObject(key, v string) map[string]any {
	out := map[string]any{}
	for _, part := range strings.Split(v, ",") {
		k, x, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if key == "fleecing" && k == "enabled" {
			n, _ := strconv.Atoi(x)
			out[k] = n
			continue
		}
		out[k] = x
	}
	return out
}

func (s *Server) backupJobEntry(j *backupJob) map[string]any {
	out := map[string]any{"id": j.ID, "type": "vzdump"}
	for k, v := range j.Conf {
		switch {
		case backupJobProps[k]:
			out[k] = propObject(k, v)
		case backupJobBools[k] || backupJobInts[k]:
			n, _ := strconv.Atoi(v)
			out[k] = n
		default:
			out[k] = v
		}
	}
	if _, ok := j.Conf["enabled"]; !ok {
		out["enabled"] = 1
	}
	return out
}

func handleBackupJobList(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	now := c.s.clock.Now()
	for _, j := range c.s.st.backupJobs {
		e := c.s.backupJobEntry(j)
		if ev, err := parseCalEvent(j.Conf["schedule"]); err == nil {
			if nx, ok := ev.next(now); ok {
				e["next-run"] = nx.Unix()
			}
		}
		out = append(out, e)
	}
	return out, nil
}

func (c *ctx) backupJobArg() (*backupJob, *apiError) {
	j := c.s.backupJob(c.vars["id"])
	if j == nil {
		return nil, internalErr("job '%s' not found", c.vars["id"])
	}
	return j, nil
}

func handleBackupJobGet(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	j, err := c.backupJobArg()
	if err != nil {
		return nil, err
	}
	return c.s.backupJobEntry(j), nil
}

// applyBackupJob validates the request and writes it into conf (create: conf is empty).
func (c *ctx) applyBackupJob(conf map[string]string, create bool) *apiError {
	s := c.s
	for k := range c.params {
		if k == "id" || k == "delete" || k == "digest" {
			continue
		}
		if !backupJobKeys[k] {
			return paramErr1(k, "property is not defined in schema and the schema does not allow additional properties")
		}
	}
	for _, k := range []string{"tmpdir", "dumpdir", "script"} {
		if c.has(k) && (c.who.UserID != "root@pam" || c.who.TokenName != "") {
			return errf(403, "Permission check failed (only root@pam may set '%s')", k)
		}
	}
	for _, k := range sortedKeys(backupJobBools) {
		if c.has(k) {
			if _, err := c.boolParam(k); err != nil {
				return err
			}
		}
	}
	for _, k := range sortedKeys(backupJobInts) {
		if c.has(k) {
			if _, err := c.intParam(k, 0); err != nil {
				return err
			}
		}
	}
	for _, e := range []struct {
		k       string
		allowed []string
	}{
		{"mode", []string{"snapshot", "suspend", "stop"}},
		{"compress", []string{"0", "1", "gzip", "lzo", "zstd"}},
		{"notification-mode", []string{"auto", "legacy-sendmail", "notification-system", "none"}},
		{"mailnotification", []string{"always", "failure"}},
		{"pbs-change-detection-mode", []string{"legacy", "data", "metadata"}},
	} {
		if _, err := c.enumParamOpt(e.k, e.allowed...); err != nil {
			return err
		}
	}
	if c.has("node") && s.st.nodeByName[c.str("node")] == nil {
		return paramErr1("node", "invalid format - value does not look like a valid node name")
	}
	if id := c.str("storage"); id != "" {
		st := s.storageByID(id)
		if st == nil {
			return paramErr1("storage", fmt.Sprintf("storage '%s' does not exist", id))
		}
		if !contentHas(st.Content, "backup") {
			return internalErr("storage '%s' does not support backups", id)
		}
	}
	if p := c.str("pool"); p != "" && s.st.pools[p] == nil {
		return errf(403, "Permission check failed (pool '%s' does not exist)", p)
	}
	for _, k := range []string{"vmid", "exclude"} {
		for _, x := range splitList(c.str(k)) {
			if _, err := parseVMID(x); err != nil {
				return paramErr1(k, "invalid format - value does not look like a valid VM ID")
			}
		}
	}
	if v := c.str("prune-backups"); v != "" {
		for _, part := range strings.Split(v, ",") {
			k, x, _ := strings.Cut(part, "=")
			if k != "keep-all" && !strings.HasPrefix(k, "keep-") {
				return paramErr1("prune-backups", "invalid format - format error\nprune-backups."+k+": property is not defined in schema and the schema does not allow additional properties")
			}
			if _, err := strconv.Atoi(x); err != nil {
				return paramErr1("prune-backups", "invalid format - format error\nprune-backups."+k+": type check ('integer') failed - got '"+x+"'")
			}
		}
	}
	// deprecated starttime/dow become a schedule
	if st := c.str("starttime"); st != "" {
		dow := c.str("dow")
		sched := st
		if dow != "" && dow != "mon,tue,wed,thu,fri,sat,sun" {
			sched = dow + " " + st
		}
		c.params["schedule"] = sched
		delete(c.params, "starttime")
		delete(c.params, "dow")
	}
	if c.has("schedule") {
		if err := checkSchedule("schedule", c.str("schedule")); err != nil {
			return err
		}
	}
	for _, k := range splitList(c.str("delete")) {
		if k == "schedule" || k == "storage" {
			return paramErr1("delete", fmt.Sprintf("unable to delete required option '%s'", k))
		}
		delete(conf, k)
	}
	for k, v := range c.params {
		if k == "id" || k == "delete" || k == "digest" {
			continue
		}
		if backupJobBools[k] {
			b, _ := c.boolParam(k)
			v = strconv.Itoa(boolInt(b))
		}
		conf[k] = v
	}
	// selection: exactly one way to pick guests
	if conf["vmid"] != "" {
		delete(conf, "all")
		delete(conf, "pool")
		delete(conf, "exclude")
	}
	if conf["exclude"] != "" && conf["all"] != "1" {
		return paramErr1("exclude", "option conflicts with option 'vmid'")
	}
	if conf["all"] != "1" && conf["vmid"] == "" && conf["pool"] == "" {
		return paramErr1("vmid", "property is missing and it is not optional")
	}
	if conf["schedule"] == "" {
		return paramErr1("schedule", "property is missing and it is not optional")
	}
	if create && conf["storage"] == "" {
		conf["storage"] = "local"
	}
	return nil
}

func handleBackupJobCreate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	s := c.s
	id := c.str("id")
	if id != "" {
		if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_\-.]*$`).MatchString(id) {
			return nil, paramErr1("id", "invalid format - invalid configuration ID '"+id+"'")
		}
		if s.backupJob(id) != nil {
			return nil, internalErr("Job '%s' already exists", id)
		}
	} else {
		r := s.rnd
		id = fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<12), 0x8000|r.Intn(0x4000), r.Int63n(1<<48))
	}
	conf := map[string]string{}
	if err := c.applyBackupJob(conf, true); err != nil {
		return nil, err
	}
	s.st.backupJobs = append(s.st.backupJobs, &backupJob{ID: id, Conf: conf})
	return nil, nil
}

func handleBackupJobUpdate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	j, err := c.backupJobArg()
	if err != nil {
		return nil, err
	}
	conf := copyMap(j.Conf)
	if err := c.applyBackupJob(conf, false); err != nil {
		return nil, err
	}
	j.Conf = conf
	return nil, nil
}

func handleBackupJobDelete(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	j, err := c.backupJobArg()
	if err != nil {
		return nil, err
	}
	for i, x := range c.s.st.backupJobs {
		if x == j {
			c.s.st.backupJobs = append(c.s.st.backupJobs[:i], c.s.st.backupJobs[i+1:]...)
			break
		}
	}
	return nil, nil
}

// jobGuests lists the guests a job covers (node restriction and selection mode applied).
func (s *Server) jobGuests(conf map[string]string) []*guest {
	want := map[int]bool{}
	for _, x := range splitList(conf["vmid"]) {
		id, _ := strconv.Atoi(x)
		want[id] = true
	}
	excl := map[int]bool{}
	for _, x := range splitList(conf["exclude"]) {
		id, _ := strconv.Atoi(x)
		excl[id] = true
	}
	var out []*guest
	for _, id := range sortedGuestIDs(s) {
		g := s.st.guests[id]
		if n := conf["node"]; n != "" && g.Node != n {
			continue
		}
		switch {
		case conf["vmid"] != "":
			if !want[id] {
				continue
			}
		case conf["all"] == "1":
			if excl[id] {
				continue
			}
		case conf["pool"] != "":
			if g.Pool != conf["pool"] {
				continue
			}
		default:
			continue
		}
		out = append(out, g)
	}
	return out
}

// handleBackupJobVolumes: GET /cluster/backup/{id}/included_volumes.
func handleBackupJobVolumes(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	j, err := c.backupJobArg()
	if err != nil {
		return nil, err
	}
	kids := []map[string]any{}
	for _, g := range c.s.jobGuests(j.Conf) {
		vols := []map[string]any{}
		for _, k := range guestDisks(g, g.Config) {
			if strings.HasPrefix(k, "unused") {
				continue
			}
			val := g.Config[k]
			p := parseProp(val)
			included, reason := 1, "backup=yes"
			switch {
			case k == "rootfs":
				reason = "rootfs"
			case g.Type == "lxc":
				if p.get("backup") == "1" {
					reason = "mount point with backup=1"
				} else {
					included, reason = 0, "not a volume"
					if diskVolume(val) != "" {
						reason = "mount point"
					}
				}
			case k == "efidisk0":
				reason = "efidisk"
			case k == "tpmstate0":
				reason = "tpmstate"
			case p.get("backup") == "0":
				included, reason = 0, "backup=no"
			}
			vols = append(vols, map[string]any{"id": fmt.Sprintf("%d:%s", g.VMID, k), "name": diskVolume(val),
				"included": included, "reason": reason, "leaf": 1})
		}
		kids = append(kids, map[string]any{"id": g.VMID, "type": g.Type, "name": g.name(), "leaf": 0, "children": vols})
	}
	return map[string]any{"children": kids}, nil
}

// handleNotBackedUp: GET /cluster/backup-info/not-backed-up. Every job counts, enabled or not.
func handleNotBackedUp(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	covered := map[int]bool{}
	for _, j := range c.s.st.backupJobs {
		conf := copyMap(j.Conf)
		delete(conf, "node")
		for _, g := range c.s.jobGuests(conf) {
			covered[g.VMID] = true
		}
	}
	out := []map[string]any{}
	for _, id := range sortedGuestIDs(c.s) {
		g := c.s.st.guests[id]
		if covered[id] || g.isTemplate() {
			continue
		}
		out = append(out, map[string]any{"vmid": id, "type": g.Type, "name": g.name()})
	}
	return out, nil
}

func handleBackupInfoIndex(c *ctx) (any, *apiError) {
	return []map[string]any{{"subdir": "not-backed-up"}}, nil
}

func handleJobsIndex(c *ctx) (any, *apiError) {
	return []map[string]any{{"subdir": "realm-sync"}, {"subdir": "schedule-analyze"}}, nil
}

// --- storage replication (/cluster/replication, /nodes/{node}/replication) ---

type replJob struct {
	ID        string
	Guest     int
	JobNum    int
	Target    string
	Source    string
	Conf      map[string]string // schedule, rate, comment, disable, remove_job, skip-freeze-fs
	LastSync  int64
	LastTry   int64
	Duration  float64
	FailCount int
	Error     string
	NextSync  int64
	Log       []string
	failWith  string // the scenario's broken job keeps failing with this error
}

var replIDRe = regexp.MustCompile(`^(\d+)-(\d+)$`)

const replDefaultSchedule = "*/15"

func (s *Server) replJob(id string) *replJob {
	for _, j := range s.st.replJobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

func (s *Server) replDigest() string {
	var b strings.Builder
	for _, j := range s.st.replJobs {
		fmt.Fprintf(&b, "%s|%s|%v;", j.ID, j.Target, j.Conf)
	}
	h := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(h[:20])
}

func (j *replJob) configEntry() map[string]any {
	out := map[string]any{"id": j.ID, "type": "local", "guest": j.Guest, "jobnum": j.JobNum, "target": j.Target}
	if j.Source != "" {
		out["source"] = j.Source
	}
	for k, v := range j.Conf {
		switch k {
		case "rate":
			f, _ := strconv.ParseFloat(v, 64)
			out[k] = f
		case "disable", "skip-freeze-fs":
			n, _ := strconv.Atoi(v)
			out[k] = n
		default:
			out[k] = v
		}
	}
	return out
}

func (s *Server) replStatus(j *replJob) map[string]any {
	out := j.configEntry()
	if g := s.st.guests[j.Guest]; g != nil {
		out["vmtype"] = g.Type
	}
	out["last_sync"] = j.LastSync
	out["last_try"] = j.LastTry
	out["fail_count"] = j.FailCount
	out["next_sync"] = j.NextSync
	if j.Duration > 0 {
		out["duration"] = j.Duration
	}
	if j.Error != "" {
		out["error"] = j.Error
	}
	return out
}

// replicable reports whether a guest's volumes can be replicated (all on ZFS), and the first one
// that cannot.
func (s *Server) replicable(g *guest) (ok bool, any bool, bad string) {
	for _, k := range guestDisks(g, g.Config) {
		vol := diskVolume(g.Config[k])
		if vol == "" || strings.HasPrefix(k, "unused") {
			continue
		}
		p := parseProp(g.Config[k])
		if p.get("replicate") == "0" {
			continue
		}
		st := s.storageByID(strings.SplitN(vol, ":", 2)[0])
		if st == nil || st.Type != "zfspool" {
			return false, any, vol
		}
		any = true
	}
	return true, any, ""
}

func (c *ctx) requireRepl(vmid int) *apiError {
	return c.require("/vms/"+strconv.Itoa(vmid), "VM.Replicate")
}

// nextReplSync is when the job's schedule fires next after t.
func nextReplSync(j *replJob, t time.Time) int64 {
	sched := j.Conf["schedule"]
	if sched == "" {
		sched = replDefaultSchedule
	}
	ev, err := parseCalEvent(sched)
	if err != nil {
		return 0
	}
	nx, ok := ev.next(t)
	if !ok {
		return 0
	}
	return nx.Unix()
}

func handleReplList(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	for _, j := range c.s.st.replJobs {
		if !c.s.canAll(c.who, "/vms/"+strconv.Itoa(j.Guest), "VM.Audit") {
			continue
		}
		out = append(out, j.configEntry())
	}
	return out, nil
}

func (c *ctx) replArg() (*replJob, *apiError) {
	j := c.s.replJob(c.vars["id"])
	if j == nil {
		return nil, internalErr("replication job '%s' does not exist", c.vars["id"])
	}
	return j, nil
}

func handleReplGet(c *ctx) (any, *apiError) {
	j, err := c.replArg()
	if err != nil {
		return nil, err
	}
	if err := c.require("/vms/"+strconv.Itoa(j.Guest), "VM.Audit"); err != nil {
		return nil, err
	}
	out := j.configEntry()
	out["digest"] = c.s.replDigest()
	return out, nil
}

func (c *ctx) applyRepl(j *replJob) *apiError {
	for k := range c.params {
		switch k {
		case "id", "type", "target", "delete", "digest", "schedule", "rate", "comment", "disable", "remove_job", "source":
		case "skip-freeze-fs":
			if c.s.ver.release != "9.3" {
				return paramErr1(k, "property is not defined in schema and the schema does not allow additional properties")
			}
		default:
			return paramErr1(k, "property is not defined in schema and the schema does not allow additional properties")
		}
	}
	if c.has("schedule") {
		if err := checkSchedule("schedule", c.str("schedule")); err != nil {
			return err
		}
	}
	if c.has("rate") {
		f, err := strconv.ParseFloat(c.str("rate"), 64)
		if err != nil || f < 1 {
			return paramErr1("rate", "value must have a minimum value of 1")
		}
	}
	for _, k := range []string{"disable", "skip-freeze-fs"} {
		if c.has(k) {
			b, err := c.boolParam(k)
			if err != nil {
				return err
			}
			c.params[k] = strconv.Itoa(boolInt(b))
		}
	}
	if _, err := c.enumParamOpt("remove_job", "local", "full"); err != nil {
		return err
	}
	for _, k := range splitList(c.str("delete")) {
		delete(j.Conf, k)
	}
	for _, k := range []string{"schedule", "rate", "comment", "disable", "skip-freeze-fs", "remove_job"} {
		if c.has(k) {
			j.Conf[k] = c.str(k)
		}
	}
	if j.Conf["disable"] == "0" {
		delete(j.Conf, "disable")
	}
	return nil
}

func handleReplCreate(c *ctx) (any, *apiError) {
	s := c.s
	id := c.str("id")
	m := replIDRe.FindStringSubmatch(id)
	if m == nil {
		return nil, paramErr1("id", "invalid format - replication job id '"+id+"' is not valid")
	}
	vmid, _ := strconv.Atoi(m[1])
	num, _ := strconv.Atoi(m[2])
	if err := c.requireRepl(vmid); err != nil {
		return nil, err
	}
	if t, err := c.enumParam("type", "", "local"); err != nil || t == "" {
		return nil, paramErr1("type", "property is missing and it is not optional")
	}
	g := s.st.guests[vmid]
	if g == nil {
		return nil, internalErr("guest '%d' does not exist", vmid)
	}
	target := c.str("target")
	if target == "" {
		return nil, paramErr1("target", "property is missing and it is not optional")
	}
	if s.st.nodeByName[target] == nil {
		return nil, internalErr("Target '%s' does not exist.", target)
	}
	if target == g.Node {
		return nil, internalErr("Source and target must not be identical")
	}
	if s.replJob(id) != nil {
		return nil, internalErr("replication job '%s' already exists", id)
	}
	for _, j := range s.st.replJobs {
		if j.Guest == vmid && j.Target == target {
			return nil, internalErr("replication job for guest '%d' to target 'local/%s' already exists", vmid, target)
		}
	}
	if ok, any, _ := s.replicable(g); !ok || !any {
		if !any && ok {
			return nil, internalErr("No replicatable volumes found")
		}
		_, _, bad := s.replicable(g)
		return nil, internalErr("missing replicate feature on volume '%s'", bad)
	}
	j := &replJob{ID: id, Guest: vmid, JobNum: num, Target: target, Source: g.Node, Conf: map[string]string{}, NextSync: 900}
	if err := c.applyRepl(j); err != nil {
		return nil, err
	}
	if s.st.replKept[fmt.Sprintf("%d/%s", vmid, target)] {
		var vols []string
		for _, k := range guestDisks(g, g.Config) {
			if v := diskVolume(g.Config[k]); v != "" && !strings.HasPrefix(k, "unused") {
				vols = append(vols, v)
			}
		}
		j.failWith = fmt.Sprintf("No common base snapshot on volume(s) %s\nPlease remove the problematic volume(s) from the replication target or delete and re-create the whole job %s",
			strings.Join(vols, ","), id)
	}
	s.st.replJobs = append(s.st.replJobs, j)
	sort.SliceStable(s.st.replJobs, func(a, b int) bool {
		x, y := s.st.replJobs[a], s.st.replJobs[b]
		if x.Guest != y.Guest {
			return x.Guest < y.Guest
		}
		return x.JobNum < y.JobNum
	})
	return nil, nil
}

func handleReplUpdate(c *ctx) (any, *apiError) {
	j, err := c.replArg()
	if err != nil {
		return nil, err
	}
	if err := c.requireRepl(j.Guest); err != nil {
		return nil, err
	}
	if c.has("target") || c.has("type") {
		k := "target"
		if c.has("type") {
			k = "type"
		}
		return nil, paramErr1(k, "property is not defined in schema and the schema does not allow additional properties")
	}
	if d := c.str("digest"); d != "" && d != c.s.replDigest() {
		return nil, internalErr("detected modified configuration - file changed by other user? Try again.")
	}
	conf := copyMap(j.Conf)
	tmp := *j
	tmp.Conf = conf
	if err := c.applyRepl(&tmp); err != nil {
		return nil, err
	}
	j.Conf = conf
	return nil, nil
}

// handleReplDelete marks the job for removal; the replication runner removes it shortly after
// (force drops it at once without cleaning up).
func handleReplDelete(c *ctx) (any, *apiError) {
	j, err := c.replArg()
	if err != nil {
		return nil, err
	}
	if err := c.requireRepl(j.Guest); err != nil {
		return nil, err
	}
	s := c.s
	if f, _ := c.boolParam("force"); f {
		s.removeReplJob(j)
		return nil, nil
	}
	keep, _ := c.boolParam("keep")
	j.Conf["remove_job"] = "full"
	if s.st.replKept == nil {
		s.st.replKept = map[string]bool{}
	}
	pair := fmt.Sprintf("%d/%s", j.Guest, j.Target)
	if keep {
		j.Conf["remove_job"] = "local"
		s.st.replKept[pair] = true
	} else {
		delete(s.st.replKept, pair)
	}
	j.NextSync = 1
	s.after(5*time.Second, func() { s.removeReplJob(j) })
	return nil, nil
}

func (s *Server) removeReplJob(j *replJob) {
	for i, x := range s.st.replJobs {
		if x == j {
			s.st.replJobs = append(s.st.replJobs[:i], s.st.replJobs[i+1:]...)
			return
		}
	}
}

func (c *ctx) nodeRepl() (*node, *replJob, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, nil, err
	}
	j, err := c.replArg()
	if err != nil {
		return nil, nil, err
	}
	return n, j, nil
}

// handleNodeReplList: GET /nodes/{node}/replication — the jobs whose guest runs on this node.
func handleNodeReplList(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	guest := 0
	if c.has("guest") {
		guest, _ = strconv.Atoi(c.str("guest"))
	}
	out := []map[string]any{}
	for _, j := range c.s.st.replJobs {
		g := c.s.st.guests[j.Guest]
		if g == nil || g.Node != n.Name || guest != 0 && j.Guest != guest {
			continue
		}
		if !c.s.canAll(c.who, "/vms/"+strconv.Itoa(j.Guest), "VM.Audit") {
			continue
		}
		out = append(out, c.s.replStatus(j))
	}
	return out, nil
}

func handleNodeReplIndex(c *ctx) (any, *apiError) {
	if _, _, err := c.nodeRepl(); err != nil {
		return nil, err
	}
	return []map[string]any{{"name": "schedule_now"}, {"name": "log"}, {"name": "status"}}, nil
}

func handleNodeReplStatus(c *ctx) (any, *apiError) {
	_, j, err := c.nodeRepl()
	if err != nil {
		return nil, err
	}
	if err := c.require("/vms/"+strconv.Itoa(j.Guest), "VM.Audit"); err != nil {
		return nil, err
	}
	return c.s.replStatus(j), nil
}

func handleNodeReplLog(c *ctx) (any, *apiError) {
	_, j, err := c.nodeRepl()
	if err != nil {
		return nil, err
	}
	if err := c.require("/vms/"+strconv.Itoa(j.Guest), "VM.Audit"); err != nil {
		return nil, err
	}
	lines := j.Log
	if len(lines) == 0 {
		lines = []string{"unable to open file - No such file or directory"}
	}
	start, _ := c.intParam("start", 0)
	limit, _ := c.intParam("limit", 50)
	out := []map[string]any{}
	for i := start; i < len(lines) && (limit <= 0 || len(out) < limit); i++ {
		out = append(out, map[string]any{"n": i + 1, "t": lines[i]})
	}
	return out, nil
}

// handleNodeReplScheduleNow queues the job; the mock's runner starts it after a moment.
func handleNodeReplScheduleNow(c *ctx) (any, *apiError) {
	_, j, err := c.nodeRepl()
	if err != nil {
		return nil, err
	}
	if err := c.requireRepl(j.Guest); err != nil {
		return nil, err
	}
	s := c.s
	j.NextSync = s.clock.Now().Unix()
	s.after(2*time.Second, func() { s.runRepl(j) })
	return "", nil
}

// runRepl performs one replication run (instantly, logged as if it took a few seconds).
func (s *Server) runRepl(j *replJob) {
	if s.replJob(j.ID) == nil || j.Conf["disable"] == "1" || j.Conf["remove_job"] != "" {
		return
	}
	g := s.st.guests[j.Guest]
	if g == nil {
		return
	}
	now := s.clock.Now()
	ts := func(d time.Duration) string { return now.Add(d).UTC().Format("2006-01-02 15:04:05") }
	pre := j.ID + ": "
	var vols []string
	for _, k := range guestDisks(g, g.Config) {
		if v := diskVolume(g.Config[k]); v != "" && !strings.HasPrefix(k, "unused") {
			vols = append(vols, v)
		}
	}
	log := []string{
		ts(0) + " " + pre + "start replication job",
		fmt.Sprintf("%s %sguest => %s %d, running => %d", ts(0), pre, map[string]string{"qemu": "VM", "lxc": "CT"}[g.Type], g.VMID, boolInt(g.running())),
		ts(0) + " " + pre + "volumes => " + strings.Join(vols, ","),
	}
	j.LastTry = now.Unix()
	errMsg := j.failWith
	if ok, _, bad := s.replicable(g); !ok {
		errMsg = fmt.Sprintf("missing replicate feature on volume '%s'", bad)
	}
	if errMsg != "" {
		j.Duration = 2.03
		j.FailCount++
		j.Error = errMsg
		j.NextSync = j.LastTry + 300
		lines := strings.Split(errMsg, "\n")
		log = append(log, ts(2*time.Second)+" "+pre+"end replication job with error: "+lines[0])
		log = append(log, lines[1:]...)
		j.Log = log
		return
	}
	snap := fmt.Sprintf("__replicate_%s_%d__", j.ID, j.LastTry)
	for _, v := range vols {
		log = append(log, ts(2*time.Second)+" "+pre+"create snapshot '"+snap+"' on "+v)
	}
	if r := j.Conf["rate"]; r != "" {
		log = append(log, ts(2*time.Second)+" "+pre+"using secure transmission, rate limit: "+r+" MByte/s")
	} else {
		log = append(log, ts(2*time.Second)+" "+pre+"using secure transmission, rate limit: none")
	}
	kind := "full sync"
	if j.LastSync > 0 {
		kind = "incremental sync"
	}
	for _, v := range vols {
		log = append(log, ts(2*time.Second)+" "+pre+kind+" '"+v+"' ("+snap+")",
			ts(3*time.Second)+" "+pre+"successfully imported '"+v+"'")
	}
	log = append(log, ts(4*time.Second)+" "+pre+"end replication job")
	j.Log = log
	j.LastSync = j.LastTry
	j.Duration = 4.85
	j.FailCount = 0
	j.Error = ""
	j.NextSync = nextReplSync(j, now)
}

// tickRepl runs jobs whose next sync has passed (the scheduler does this every minute).
func (s *Server) tickRepl(now time.Time) {
	for _, j := range append([]*replJob(nil), s.st.replJobs...) {
		if j.Conf["disable"] == "1" || j.Conf["remove_job"] != "" || j.NextSync <= 1000 || j.NextSync > now.Unix() {
			continue
		}
		s.runRepl(j)
	}
}
