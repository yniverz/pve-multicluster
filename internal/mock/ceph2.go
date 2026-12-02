package mock

// Ceph pools, CephFS, the release list, `pveceph init` and the installer console. Shapes as PVE
// 9.3.1 answers (probed 2026-11-30 on the demo cluster with a throwaway pool, EC pool and CephFS):
//   - Pool create, edit and destroy are tasks (cephcreatepool, cephsetpool, cephdestroypool) that
//     log each option ("pool x: applying size = 2", "skipping 'pg_num', did not change"). Creating
//     a pool that exists applies the options to it. Ceph's own refusals (too many PGs per OSD,
//     min_size above size, unknown pool) end the task with "error with 'osd pool …': mon_cmd failed".
//   - An erasure-coded pool "x" is x-data (erasure, rule x-data, profile pve_ec_x) plus x-metadata
//     (replicated); destroying x-data removes its profile and rule.
//   - CephFS create makes <name>_data and <name>_metadata (a quarter of the PGs); removing needs
//     every MDS of it failed or stopped ("all MDS daemons must be inactive/failed").
//   - Without packages every Ceph call is 500 "binary not installed: /usr/bin/ceph-mon"; installed
//     but not initialised it is 500 "pveceph configuration not initialized".

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (c *cephState) pool(name string) *cephPool {
	for _, p := range c.Pools {
		if p.Name == name {
			return p
		}
	}
	return nil
}

func (c *cephState) nextPoolID() int {
	id := 1
	for _, p := range c.Pools {
		if p.ID >= id {
			id = p.ID + 1
		}
	}
	return id
}

func (p *cephPool) appMeta() map[string]any {
	if p.App == "cephfs" && p.AppRole != "" {
		return map[string]any{"cephfs": map[string]any{p.AppRole: "cephfs"}}
	}
	return map[string]any{p.App: map[string]any{}}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

var poolNameRe = regexp.MustCompile(`^[^:/\s]+$`)
var targetSizeRe = regexp.MustCompile(`^(\d+(\.\d+)?)([KMGT])?$`)

func parseTargetSize(v string) int64 {
	m := targetSizeRe.FindStringSubmatch(v)
	f, _ := strconv.ParseFloat(m[1], 64)
	mult := map[string]float64{"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m[3]]
	return int64(f * mult)
}

// poolOpts reads and checks the options a pool create or edit takes.
type poolOpts struct {
	set   map[string]string
	order []string
}

func (c *ctx) poolOptions(create bool) (poolOpts, *apiError) {
	o := poolOpts{set: map[string]string{}}
	ints := []struct {
		k        string
		min, max int
	}{{"size", 1, 7}, {"min_size", 1, 7}, {"pg_num", 1, 32768}, {"pg_num_min", -32768, 32768}}
	for _, x := range ints {
		if !c.has(x.k) || c.str(x.k) == "" {
			continue
		}
		v, err := c.intParam(x.k, 0)
		if err != nil {
			return o, err
		}
		if v < x.min {
			return o, paramErr1(x.k, fmt.Sprintf("value must have a minimum value of %d", x.min))
		}
		if v > x.max {
			return o, paramErr1(x.k, fmt.Sprintf("value must have a maximum value of %d", x.max))
		}
		o.set[x.k] = strconv.Itoa(v)
	}
	if v := c.str("pg_autoscale_mode"); v != "" {
		if _, err := c.enumParam("pg_autoscale_mode", "", "on", "off", "warn"); err != nil {
			return o, err
		}
		o.set["pg_autoscale_mode"] = v
	}
	if v := c.str("application"); v != "" {
		if _, err := c.enumParam("application", "", "rbd", "cephfs", "rgw"); err != nil {
			return o, err
		}
		o.set["application"] = v
	}
	if v := c.str("crush_rule"); v != "" {
		o.set["crush_rule"] = v
	}
	if v := c.str("target_size"); v != "" {
		if !targetSizeRe.MatchString(v) {
			return o, paramErr1("target_size", "value does not match the regex pattern")
		}
		o.set["target_size"] = v
	}
	if v := c.str("target_size_ratio"); v != "" {
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			return o, paramErr1("target_size_ratio", fmt.Sprintf("type check ('number') failed - got '%s'", v))
		}
		o.set["target_size_ratio"] = v
	}
	if create {
		def := map[string]string{"size": "3", "min_size": "2", "pg_num": "128", "pg_autoscale_mode": "warn", "application": "rbd"}
		for k, v := range def {
			if o.set[k] == "" {
				o.set[k] = v
			}
		}
	}
	o.order = []string{"size", "application", "min_size", "pg_autoscale_mode", "pg_num", "pg_num_min", "crush_rule", "target_size", "target_size_ratio"}
	return o, nil
}

// applyPool sets options on a pool and returns the log lines; "" error = all applied.
func (s *Server) applyPool(p *cephPool, o poolOpts, fresh bool) ([]string, string) {
	var log []string
	for _, k := range o.order {
		v, ok := o.set[k]
		if !ok {
			continue
		}
		cur := ""
		switch k {
		case "size":
			cur = strconv.Itoa(p.Size)
		case "min_size":
			cur = strconv.Itoa(p.MinSize)
		case "pg_num":
			cur = strconv.Itoa(p.PGs)
		case "pg_num_min":
			cur = strconv.Itoa(p.PGMin)
		case "pg_autoscale_mode":
			cur = p.Autoscale
			if fresh {
				cur = "on"
			}
		case "application":
			if !fresh {
				cur = p.App
			}
		case "crush_rule":
			cur = p.Rule
		}
		if fresh && (k == "size" || k == "min_size" || k == "pg_num") || cur == v {
			log = append(log, fmt.Sprintf("skipping '%s', did not change", k))
			continue
		}
		switch k {
		case "size":
			n, _ := strconv.Atoi(v)
			p.Size = n
			if p.MinSize > n {
				p.MinSize = n
			}
		case "min_size":
			n, _ := strconv.Atoi(v)
			if n > p.Size {
				log = append(log, fmt.Sprintf("pool %s: applying min_size = %d", p.Name, n),
					fmt.Sprintf("error with 'osd pool set': mon_cmd failed - pool min_size must be between 1 and size, which is set to %d", p.Size))
				return log, "Could not set: min_size"
			}
			p.MinSize = n
		case "pg_num":
			p.PGs, _ = strconv.Atoi(v)
		case "pg_num_min":
			p.PGMin, _ = strconv.Atoi(v)
		case "pg_autoscale_mode":
			p.Autoscale = v
		case "application":
			p.App = v
		case "crush_rule":
			if !contains(s.st.ceph.Rules, v) {
				return log, fmt.Sprintf("error with 'osd pool set': mon_cmd failed - crush rule %s does not exist", v)
			}
			p.Rule = v
		case "target_size":
			p.TargetSize = parseTargetSize(v)
			log = append(log, fmt.Sprintf("pool %s: applying target_size_bytes = %d", p.Name, p.TargetSize))
			continue
		case "target_size_ratio":
			p.TargetRatio, _ = strconv.ParseFloat(v, 64)
		}
		log = append(log, fmt.Sprintf("pool %s: applying %s = %s", p.Name, k, v))
	}
	return log, ""
}

// pgPerOSD is the PG replicas per in OSD with an extra pool of pgs × size.
func (s *Server) pgPerOSD(extra int) (int, int, int) {
	cs := s.st.ceph
	total := extra
	for _, p := range cs.Pools {
		total += p.PGs * p.Size
	}
	in := 0
	for _, o := range cs.OSDs {
		if o.In {
			in++
		}
	}
	if in == 0 {
		return 0, total, 0
	}
	return int(math.Ceil(float64(total) / float64(in))), total, in
}

func handleCreatePool(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	name := c.str("name")
	if name == "" {
		return nil, paramErr1("name", "property is missing and it is not optional")
	}
	if !poolNameRe.MatchString(name) {
		return nil, paramErr1("name", "value does not match the regex pattern")
	}
	o, err := c.poolOptions(true)
	if err != nil {
		return nil, err
	}
	ec := map[string]string{}
	if v := c.str("erasure-coding"); v != "" {
		for _, part := range strings.Split(v, ",") {
			k, val, ok := strings.Cut(part, "=")
			if !ok || !contains([]string{"k", "m", "device-class", "failure-domain", "profile"}, k) {
				return nil, paramErr1("erasure-coding", fmt.Sprintf("invalid format - unknown key '%s'", k))
			}
			ec[k] = val
		}
		for _, k := range []string{"k", "m"} {
			v, e := strconv.Atoi(ec[k])
			min := map[string]int{"k": 2, "m": 1}[k]
			if ec[k] == "" {
				return nil, paramErr1("erasure-coding", fmt.Sprintf("invalid format - property '%s' is missing", k))
			}
			if e != nil || v < min {
				return nil, paramErr1("erasure-coding", fmt.Sprintf("invalid format - %s: value must have a minimum value of %d", k, min))
			}
		}
	}
	addStorages := len(ec) > 0
	if c.has("add_storages") {
		if addStorages, err = c.boolParam("add_storages"); err != nil {
			return nil, err
		}
	}
	user := c.who.authID()
	t := c.s.startTask(n.Name, "cephcreatepool", name, user, 2*time.Second, nil, nil)
	t.finish = func() string {
		pg, _ := strconv.Atoi(o.set["pg_num"])
		size, _ := strconv.Atoi(o.set["size"])
		var log []string
		type plan struct {
			name    string
			pg      int
			size    int
			erasure bool
		}
		var plans []plan
		if len(ec) > 0 {
			k, _ := strconv.Atoi(ec["k"])
			m, _ := strconv.Atoi(ec["m"])
			plans = []plan{{name + "-data", pg, k + m, true}, {name + "-metadata", 32, size, false}}
		} else {
			plans = []plan{{name, pg, size, false}}
		}
		extra := 0
		for _, p := range plans {
			if cs.pool(p.name) == nil {
				extra += p.pg * p.size
			}
		}
		if per, total, in := c.s.pgPerOSD(extra); in > 0 && per > 250 && extra > 0 {
			return fmt.Sprintf("error with 'osd pool create': mon_cmd failed -  pg_num %d size %d for this pool would result in %d cumulative PGs per OSD (%d total PG replicas on %d 'in' root OSDs by crush rule) which exceeds the mon_max_pg_per_osd value of 250",
				pg, plans[0].size, per, total, in)
		}
		if r := o.set["crush_rule"]; r != "" && !contains(cs.Rules, r) {
			return fmt.Sprintf("error with 'osd pool create': mon_cmd failed - specified rule %s doesn't exist", r)
		}
		for _, pl := range plans {
			p := cs.pool(pl.name)
			fresh := p == nil
			if fresh {
				p = &cephPool{ID: cs.nextPoolID(), Name: pl.name, Size: pl.size, MinSize: 2, PGs: pl.pg, Autoscale: "on", Rule: "replicated_rule", App: "rbd", Type: "replicated"}
				if pl.erasure {
					k, _ := strconv.Atoi(ec["k"])
					p.Type, p.Rule, p.MinSize = "erasure", pl.name, k
					p.Profile = ec["profile"]
					if p.Profile == "" {
						p.Profile = "pve_ec_" + name
					}
					if !contains(cs.Rules, pl.name) {
						cs.Rules = append(cs.Rules, pl.name)
					}
				} else if ms, _ := strconv.Atoi(o.set["min_size"]); ms <= pl.size {
					p.MinSize = ms
				}
				cs.Pools = append(cs.Pools, p)
			}
			po := o
			if pl.erasure {
				po = poolOpts{set: map[string]string{"application": o.set["application"], "pg_autoscale_mode": o.set["pg_autoscale_mode"], "pg_num": strconv.Itoa(pl.pg), "size": strconv.Itoa(pl.size)},
					order: []string{"application", "pg_autoscale_mode", "pg_num", "size"}}
				log = append(log, fmt.Sprintf("pool %s: applying allow_ec_overwrites = true", pl.name))
			} else if len(ec) > 0 {
				po.set["pg_num"] = "32"
			}
			lines, fail := c.s.applyPool(p, po, fresh)
			log = append(log, lines...)
			if fail != "" {
				t.lines = append(t.lines, logLines(log)...)
				return fail
			}
		}
		if addStorages {
			st := &storage{ID: name, Type: "rbd", Content: "images,rootdir", Shared: true, Total: 2 * tib, Extra: map[string]any{"pool": name, "krbd": 0}}
			if len(ec) > 0 {
				st.Extra["pool"], st.Extra["data-pool"] = name+"-metadata", name+"-data"
			}
			if c.s.storageByID(name) == nil {
				c.s.st.storages = append(c.s.st.storages, st)
				log = append(log, fmt.Sprintf("adding storage '%s'", name))
			}
		}
		cs.Seq++
		t.lines = append(t.lines, logLines(log)...)
		return "OK"
	}
	return t.UPID, nil
}

func logLines(l []string) []taskLine {
	out := make([]taskLine, len(l))
	for i, x := range l {
		out[i] = taskLine{0, x}
	}
	return out
}

func handleEditPool(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	name := c.vars["name"]
	o, err := c.poolOptions(false)
	if err != nil {
		return nil, err
	}
	t := c.s.startTask(n.Name, "cephsetpool", name, c.who.authID(), time.Second, nil, nil)
	t.finish = func() string {
		p := cs.pool(name)
		if p == nil {
			return fmt.Sprintf("error with 'osd pool get': mon_cmd failed - unrecognized pool '%s'", name)
		}
		lines, fail := c.s.applyPool(p, o, false)
		t.lines = append(t.lines, logLines(lines)...)
		if fail != "" {
			return fail
		}
		cs.Seq++
		return "OK"
	}
	return t.UPID, nil
}

func handleDestroyPool(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	name := c.vars["name"]
	removeStorages, err := c.boolParam("remove_storages")
	if err != nil {
		return nil, err
	}
	removeProfile := true
	if c.has("remove_ecprofile") {
		if removeProfile, err = c.boolParam("remove_ecprofile"); err != nil {
			return nil, err
		}
	}
	if _, err := c.boolParam("force"); err != nil {
		return nil, err
	}
	t := c.s.startTask(n.Name, "cephdestroypool", name, c.who.authID(), time.Second, nil, nil)
	t.finish = func() string {
		p := cs.pool(name)
		if p == nil {
			return fmt.Sprintf("error with 'osd pool get': mon_cmd failed - unrecognized pool '%s'", name)
		}
		for _, f := range cs.FS {
			if f.Data == name || f.Meta == name {
				return fmt.Sprintf("error with 'osd pool delete': mon_cmd failed - pool '%s' is in use by CephFS", name)
			}
		}
		var log []string
		if removeStorages {
			keep := c.s.st.storages[:0]
			for _, st := range c.s.st.storages {
				if st.Type == "rbd" && (st.Extra["pool"] == name || st.Extra["data-pool"] == name) {
					log = append(log, fmt.Sprintf("removing storage '%s'", st.ID))
					continue
				}
				keep = append(keep, st)
			}
			c.s.st.storages = keep
		}
		for i, x := range cs.Pools {
			if x == p {
				cs.Pools = append(cs.Pools[:i], cs.Pools[i+1:]...)
				break
			}
		}
		if p.Type == "erasure" && removeProfile {
			log = append(log, fmt.Sprintf("found erasure coded profile '%s', destroying its CRUSH rule", p.Profile),
				fmt.Sprintf("destroying erasure coded profile '%s'", p.Profile))
			rules := cs.Rules[:0]
			for _, r := range cs.Rules {
				if r != p.Rule {
					rules = append(rules, r)
				}
			}
			cs.Rules = rules
		}
		cs.Seq++
		t.lines = append(t.lines, logLines(log)...)
		return "OK"
	}
	return t.UPID, nil
}

func handlePoolIndex(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if _, err := c.cephAudit(); err != nil {
		return nil, err
	}
	return index("name", "status"), nil
}

func handlePoolStatus(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	cs, err := c.cephAudit()
	if err != nil {
		return nil, err
	}
	name := c.vars["name"]
	p := cs.pool(name)
	if p == nil {
		return nil, internalErr("error with 'osd pool get': mon_cmd failed - unrecognized pool '%s'", name)
	}
	verbose, err := c.boolParam("verbose")
	if err != nil {
		return nil, err
	}
	var ts, tr, pgmin any
	if p.TargetSize > 0 {
		ts = p.TargetSize
	}
	if p.TargetRatio > 0 {
		tr = p.TargetRatio
	}
	if p.PGMin > 0 {
		pgmin = p.PGMin
	}
	out := map[string]any{"name": p.Name, "id": p.ID, "size": p.Size, "min_size": p.MinSize, "pg_num": p.PGs, "pgp_num": p.PGs,
		"pg_num_min": pgmin, "pg_autoscale_mode": p.Autoscale, "crush_rule": p.Rule, "target_size": ts, "target_size_ratio": tr,
		"nodelete": false, "nosizechange": false, "nopgchange": false, "noscrub": false, "nodeep-scrub": false, "fast_read": false,
		"hashpspool": true, "use_gmt_hitset": true, "write_fadvise_dontneed": false}
	if p.Type == "erasure" {
		out["erasure_code_profile"] = p.Profile
		out["allow_ec_overwrites"] = true
	}
	if verbose {
		for _, e := range c.s.poolList() {
			if e["pool_name"] == p.Name {
				out["autoscale_status"] = e["autoscale_status"]
				used := e["bytes_used"].(int64)
				out["statistics"] = map[string]any{"stored": p.Data, "bytes_used": used, "kb_used": used / 1024, "objects": p.Data / (4 << 20),
					"percent_used": e["percent_used"], "max_avail": int64(1.2e12)}
			}
		}
		out["application_list"] = []string{p.App}
	}
	return out, nil
}

// --- CephFS ---

var fsNameRe = regexp.MustCompile(`^[^:/\s]+$`)

func handleCreateFS(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	name := c.vars["name"]
	if name == "" {
		name = "cephfs"
	}
	if !fsNameRe.MatchString(name) {
		return nil, paramErr1("name", "value does not match the regex pattern")
	}
	pg, err := c.intParam("pg_num", 128)
	if err != nil {
		return nil, err
	}
	if pg < 8 || pg > 32768 {
		return nil, paramErr1("pg_num", "value must have a minimum value of 8")
	}
	add, err := c.boolParam("add-storage")
	if err != nil {
		return nil, err
	}
	for _, f := range cs.FS {
		if f.Name == name {
			return nil, internalErr("ceph fs '%s' already exists", name)
		}
	}
	if len(cs.daemons("mds")) == 0 {
		return nil, internalErr("need MDS to add storage, but none got active!")
	}
	data, meta := name+"_data", name+"_metadata"
	lines := []taskLine{{0, fmt.Sprintf("creating data pool '%s'...", data)}, {0, fmt.Sprintf("pool %s: applying application = cephfs", data)},
		{0, "skipping 'pg_num', did not change"}, {time.Second, fmt.Sprintf("creating metadata pool '%s'...", meta)}, {time.Second, "skipping 'pg_num', did not change"},
		{2 * time.Second, fmt.Sprintf("configuring new CephFS '%s'", name)}, {2 * time.Second, fmt.Sprintf("Successfully create CephFS '%s'", name)}}
	if add {
		lines = append(lines, taskLine{3 * time.Second, fmt.Sprintf("Adding '%s' to storage configuration...", name)})
	}
	t := c.s.startTask(n.Name, "cephfscreate", name, c.who.authID(), 3*time.Second, lines, func() string {
		mpg := max(8, pg/4)
		if per, total, in := c.s.pgPerOSD(pg*3 + mpg*3); in > 0 && per > 250 {
			return fmt.Sprintf("error with 'osd pool create': mon_cmd failed -  pg_num %d size 3 for this pool would result in %d cumulative PGs per OSD (%d total PG replicas on %d 'in' root OSDs by crush rule) which exceeds the mon_max_pg_per_osd value of 250", pg, per, total, in)
		}
		cs.Pools = append(cs.Pools,
			&cephPool{ID: cs.nextPoolID(), Name: data, Size: 3, MinSize: 2, PGs: pg, Autoscale: "on", Rule: "replicated_rule", App: "cephfs", AppRole: "data", Type: "replicated"})
		cs.Pools = append(cs.Pools,
			&cephPool{ID: cs.nextPoolID(), Name: meta, Size: 3, MinSize: 2, PGs: mpg, PGMin: mpg, Autoscale: "on", Rule: "replicated_rule", App: "cephfs", AppRole: "metadata", Type: "replicated"})
		cs.FS = append(cs.FS, &cephFS{Name: name, Data: data, Meta: meta})
		if add && c.s.storageByID(name) == nil {
			c.s.st.storages = append(c.s.st.storages, &storage{ID: name, Type: "cephfs", Content: "backup,iso,vztmpl", Shared: true, Total: 2 * tib,
				Extra: map[string]any{"fs-name": name, "path": "/mnt/pve/" + name}})
		}
		cs.Seq++
		return "OK"
	})
	return t.UPID, nil
}

func handleDestroyFS(c *ctx) (any, *apiError) {
	n, cs, err := c.cephNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	name := c.vars["name"]
	var fs *cephFS
	for _, f := range cs.FS {
		if f.Name == name {
			fs = f
		}
	}
	if fs == nil {
		return nil, internalErr("no such cephfs '%s'", name)
	}
	pools, err := c.boolParam("remove-pools")
	if err != nil {
		return nil, err
	}
	storages, err := c.boolParam("remove-storages")
	if err != nil {
		return nil, err
	}
	t := c.s.startTask(n.Name, "cephdestroyfs", name, c.who.authID(), 2*time.Second, nil, nil)
	t.finish = func() string {
		if c.s.mdsRoles().active[name] != nil {
			return "error with 'fs rm': mon_cmd failed - all MDS daemons must be inactive/failed before removing filesystem. See `ceph fs fail`."
		}
		var log []string
		if storages {
			keep := c.s.st.storages[:0]
			for _, st := range c.s.st.storages {
				if st.Type == "cephfs" && (st.Extra["fs-name"] == name || st.Extra["fs-name"] == nil && name == "cephfs") {
					log = append(log, fmt.Sprintf("removing storage '%s'", st.ID))
					continue
				}
				keep = append(keep, st)
			}
			c.s.st.storages = keep
		}
		for i, f := range cs.FS {
			if f == fs {
				cs.FS = append(cs.FS[:i], cs.FS[i+1:]...)
				break
			}
		}
		if pools {
			log = append(log, fmt.Sprintf("removing metadata pool '%s'", fs.Meta), fmt.Sprintf("removing data pool '%s'", fs.Data))
			keep := cs.Pools[:0]
			for _, p := range cs.Pools {
				if p.Name != fs.Meta && p.Name != fs.Data {
					keep = append(keep, p)
				}
			}
			cs.Pools = keep
		}
		cs.Seq++
		t.lines = append(t.lines, logLines(log)...)
		return "OK"
	}
	return t.UPID, nil
}

// --- releases, init, install ---

type cephRel struct {
	name, version string
}

var cephReleases = []cephRel{{"octopus", "15.2"}, {"pacific", "16.2"}, {"quincy", "17.2"}, {"reef", "18.2"}, {"squid", "19.2"}, {"tentacle", "20.2"}, {"umbrella", "21.2"}}

// cephOffer: the releases this PVE version installs, and its default.
func (s *Server) cephOffer() ([]string, string) {
	switch {
	case s.atLeast("9.3"):
		return []string{"squid", "tentacle", "umbrella"}, "tentacle"
	case s.atLeast("9.2"):
		return []string{"squid", "tentacle"}, "tentacle"
	case s.atLeast("9.0"):
		return []string{"squid"}, "squid"
	}
	return []string{"quincy", "reef", "squid"}, "reef"
}

func handleCephReleases(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if err := c.requireAny("/", "Sys.Audit", "Datastore.Audit"); err != nil {
		return nil, err
	}
	avail, def := c.s.cephOffer()
	out := []map[string]any{}
	for _, r := range cephReleases {
		if r.name == "umbrella" && !c.s.atLeast("9.3") || r.name == "tentacle" && !c.s.atLeast("9.1") {
			continue
		}
		out = append(out, map[string]any{"release": r.name, "version": r.version, "available": boolInt(contains(avail, r.name)),
			"is-default": boolInt(r.name == def), "unsupported": 0})
	}
	return out, nil
}

var cephPatch = map[string]string{"quincy": "17.2.8", "reef": "18.2.7", "squid": "19.2.3", "tentacle": "20.2.5", "umbrella": "21.2.0"}

// cephInstall runs `pveceph install` for the installer console and returns its output.
func (s *Server) cephInstall(node, opts string) string {
	args := strings.FieldsFunc(opts, func(r rune) bool { return r == 0 })
	avail, rel := s.cephOffer()
	repo := "enterprise"
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "--version":
			rel = args[i+1]
		case "--repository":
			repo = args[i+1]
		}
	}
	if !contains(avail, rel) {
		return fmt.Sprintf("400 Parameter verification failed.\r\nversion: value '%s' does not have a value in the enumeration '%s'\r\n", rel, strings.Join(avail, ", "))
	}
	if !contains([]string{"enterprise", "no-subscription", "test", "manual"}, repo) {
		return fmt.Sprintf("400 Parameter verification failed.\r\nrepository: value '%s' does not have a value in the enumeration 'enterprise, no-subscription, test, manual'\r\n", repo)
	}
	v := cephPatch[rel]
	if s.st.cephPkgs == nil {
		s.st.cephPkgs = map[string]string{}
	}
	s.st.cephPkgs[node] = v
	if cs := s.st.ceph; cs != nil {
		cs.Installed[node] = v
	}
	var b strings.Builder
	if repo != "manual" {
		fmt.Fprintf(&b, "update available package list\r\n")
	}
	fmt.Fprintf(&b, "start installation\r\nReading package lists... Done\r\nBuilding dependency tree... Done\r\n")
	for _, p := range []string{"ceph-common", "ceph-mon", "ceph-mgr", "ceph-osd", "ceph-mds", "ceph-volume"} {
		fmt.Fprintf(&b, "Setting up %s (%s-pve1) ...\r\n", p, v)
	}
	title := strings.ToUpper(rel[:1]) + rel[1:]
	fmt.Fprintf(&b, "\r\ninstalled Ceph %s %s successfully!\r\n\r\nreloading API to load new Ceph RADOS library...\r\n\r\n", v[:4], title)
	return b.String()
}

func handleCephInit(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	if c.s.cephPkg(n.Name) == "" {
		return nil, internalErr("binary not installed: /usr/bin/ceph-mon")
	}
	if c.s.ceph() != nil {
		return nil, internalErr("ceph.conf already exists, not overwriting")
	}
	cidr := func(k string) (string, *apiError) {
		v := c.str(k)
		if v == "" {
			return "", nil
		}
		if _, _, e := net.ParseCIDR(v); e != nil {
			return "", paramErr1(k, fmt.Sprintf("value '%s' does not look like a valid CIDR network", v))
		}
		return v, nil
	}
	network, err := cidr("network")
	if err != nil {
		return nil, err
	}
	if _, err := cidr("cluster-network"); err != nil {
		return nil, err
	}
	for _, k := range []string{"size", "min_size"} {
		if v, err := c.intParam(k, 2); err != nil {
			return nil, err
		} else if v < 1 || v > 7 {
			return nil, paramErr1(k, "value must have a minimum value of 1")
		}
	}
	if network == "" {
		ip := strings.Split(n.IP, ".")
		network = strings.Join(ip[:3], ".") + ".0/24"
	}
	cs := &cephState{FSID: "3c9e1f40-7a2b-4c6d-8e9f-0a1b2c3d4e5f", Installed: map[string]string{}, Flags: map[string]bool{},
		LogStart: c.s.clock.Now(), Network: network, Rules: []string{"replicated_rule"}}
	for k, v := range c.s.st.cephPkgs {
		cs.Installed[k] = v
	}
	c.s.st.ceph = cs
	return nil, nil
}

func (s *Server) cephMoreRoutes(r *router) {
	r.add("POST", "/nodes/{node}/ceph/pool", handleCreatePool)
	r.add("GET", "/nodes/{node}/ceph/pool/{name}", handlePoolIndex)
	r.add("PUT", "/nodes/{node}/ceph/pool/{name}", handleEditPool)
	r.add("DELETE", "/nodes/{node}/ceph/pool/{name}", handleDestroyPool)
	r.add("GET", "/nodes/{node}/ceph/pool/{name}/status", handlePoolStatus)
	r.add("POST", "/nodes/{node}/ceph/fs/{name}", handleCreateFS)
	r.add("DELETE", "/nodes/{node}/ceph/fs/{name}", handleDestroyFS)
	r.add("GET", "/nodes/{node}/ceph/releases", handleCephReleases)
	r.add("POST", "/nodes/{node}/ceph/init", handleCephInit)
}
