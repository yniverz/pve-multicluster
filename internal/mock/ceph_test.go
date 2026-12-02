package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func cephHealth(t *testing.T, e *testEnv, a *auth) map[string]any {
	t.Helper()
	return e.mustOK(e.do("GET", "/cluster/ceph/status", a, nil)).dataMap(t)["health"].(map[string]any)
}

func runTask(t *testing.T, e *testEnv, a *auth, r resp) (string, []string) {
	t.Helper()
	upid, _ := e.mustOK(r).data().(string)
	if !strings.HasPrefix(upid, "UPID:") {
		t.Fatalf("no task: %s", r.raw)
	}
	for i := 0; i < 60; i++ {
		if st, _ := e.taskStatus(a, upid); st == "stopped" {
			break
		}
		e.clock.Advance(time.Second)
	}
	_, exit := e.taskStatus(a, upid)
	return exit, e.taskLogLines(a, upid)
}

func TestCephStatusFlagsMutes(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	h := cephHealth(t, e, a)
	chk := h["checks"].(map[string]any)["POOL_NO_REDUNDANCY"].(map[string]any)
	if h["status"] != "HEALTH_WARN" || chk["summary"].(map[string]any)["message"] != "1 pool(s) have no replicas configured" || chk["blocks-restart"] == nil {
		t.Fatalf("health %v", h)
	}
	// flags: only the named ones change, in a task
	exit, log := runTask(t, e, a, e.do("PUT", "/cluster/ceph/flags", a, url.Values{"noout": {"1"}, "norebalance": {"1"}}))
	if exit != "OK" || strings.Join(log, "|") != "set noout|set norebalance|TASK OK" {
		t.Fatalf("flags task %s %v", exit, log)
	}
	runTask(t, e, a, e.do("PUT", "/cluster/ceph/flags", a, url.Values{"noout": {"0"}}))
	if v := e.mustOK(e.do("GET", "/cluster/ceph/flags/norebalance", a, nil)).data(); num64(v) != 1 {
		t.Fatalf("norebalance %v", v)
	}
	if v := e.mustOK(e.do("GET", "/cluster/ceph/flags/noout", a, nil)).data(); num64(v) != 0 {
		t.Fatalf("noout %v", v)
	}
	msg := cephHealth(t, e, a)["checks"].(map[string]any)["OSDMAP_FLAGS"].(map[string]any)["summary"].(map[string]any)["message"]
	if msg != "norebalance flag(s) set" {
		t.Fatalf("flags check %v", msg)
	}
	e.mustOK(e.do("PUT", "/cluster/ceph/flags/norebalance", a, url.Values{"value": {"0"}}))
	wantErr(t, e.do("PUT", "/cluster/ceph/flags/bogus", a, url.Values{"value": {"1"}}), 400, "does not have a value in the enumeration")
	if l := e.mustOK(e.do("GET", "/cluster/ceph/flags", a, nil)).dataList(t); len(l) != 12 {
		t.Fatalf("flags %d", len(l))
	}

	// mutes
	wantErr(t, e.do("PUT", "/cluster/ceph/health-mute/OSD_DOWN", a, url.Values{"value": {"1"}}), 400, "cannot mute 'OSD_DOWN', ceph does not currently report it")
	wantErr(t, e.do("PUT", "/cluster/ceph/health-mute/POOL_NO_REDUNDANCY", a, url.Values{"value": {"1"}, "ttl": {"soon"}}), 400, "regex")
	e.mustOK(e.do("PUT", "/cluster/ceph/health-mute/POOL_NO_REDUNDANCY", a, url.Values{"value": {"1"}, "ttl": {"1h"}}))
	h = cephHealth(t, e, a)
	if h["status"] != "HEALTH_OK" || len(h["mutes"].([]any)) != 1 || h["checks"].(map[string]any)["POOL_NO_REDUNDANCY"].(map[string]any)["muted"] != true {
		t.Fatalf("muted %v", h)
	}
	l := e.mustOK(e.do("GET", "/cluster/ceph/health-mute", a, nil)).dataList(t)
	if len(l) != 1 || l[0]["ttl"] == nil || l[0]["summary"] != "1 pool(s) have no replicas configured" {
		t.Fatalf("mutes %v", l)
	}
	e.clock.Advance(61 * time.Minute)
	if cephHealth(t, e, a)["status"] != "HEALTH_WARN" {
		t.Fatal("mute should expire")
	}
	e.mustOK(e.do("PUT", "/cluster/ceph/health-mute/POOL_NO_REDUNDANCY", a, url.Values{"value": {"1"}, "sticky": {"1"}}))
	l = e.mustOK(e.do("GET", "/cluster/ceph/health-mute", a, nil)).dataList(t)
	if l[0]["ttl"] != nil || num64(l[0]["sticky"]) != 1 {
		t.Fatalf("sticky %v", l)
	}
	e.mustOK(e.do("PUT", "/cluster/ceph/health-mute/POOL_NO_REDUNDANCY", a, url.Values{"value": {"0"}}))
	e.mustOK(e.do("PUT", "/cluster/ceph/health-mute/NOT_THERE", a, url.Values{"value": {"0"}}))

	// a user without Sys.Modify cannot set flags
	wantErr(t, e.do("PUT", "/cluster/ceph/flags/noout", e.loginAlice(), url.Values{"value": {"1"}}), 403, "Permission check failed")
}

func TestCephOlderReleases(t *testing.T) {
	e := newEnv(t, Options{Version: "9.1"})
	a := e.login("root@pam", RootPassword)
	if l := e.mustOK(e.do("GET", "/cluster/ceph/flags", a, nil)).dataList(t); len(l) != 11 {
		t.Fatalf("9.1 flags %d", len(l))
	}
	if r := e.do("GET", "/cluster/ceph/health-mute", a, nil); r.code != 501 {
		t.Fatalf("mute on 9.1: %d", r.code)
	}
	if e.mustOK(e.do("GET", "/cluster/ceph/status", a, nil)).dataMap(t)["health"].(map[string]any)["checks"].(map[string]any)["POOL_NO_REDUNDANCY"].(map[string]any)["blocks-restart"] != nil {
		t.Fatal("blocks-restart is 9.3+")
	}
	if l := e.mustOK(e.do("GET", "/nodes/pve1/ceph/cfg/db", a, nil)).dataList(t); l[0]["mask"] != nil {
		t.Fatal("mask is 9.3+")
	}
	// no Ceph at all
	s := newEnv(t, Options{Scenario: "single"})
	wantErr(t, s.do("GET", "/cluster/ceph/status", s.login("root@pam", RootPassword), nil), 500, "binary not installed")
}

func TestCephDaemons(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	mons := e.mustOK(e.do("GET", "/nodes/pve1/ceph/mon", a, nil)).dataList(t)
	if len(mons) != 3 || mons[0]["state"] != "running" || num64(mons[0]["quorum"]) != 1 || mons[0]["addr"] != "10.10.0.11:6789/0" {
		t.Fatalf("mons %v", mons)
	}
	wantErr(t, e.do("POST", "/nodes/pve1/ceph/mon/pve1", a, nil), 500, "monitor address '10.10.0.11' already in use")
	wantErr(t, e.do("DELETE", "/nodes/pve1/ceph/mon/pve2", a, nil), 500, "monitor filesystem '/var/lib/ceph/mon/ceph-pve2' does not exist on this node")
	exit, _ := runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/mgr/pve1", a, nil))
	if exit != "ceph manager directory '/var/lib/ceph/mgr/ceph-pve1' already exists" {
		t.Fatalf("mgr exists: %s", exit)
	}
	exit, _ = runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/mds/pve2", a, nil))
	if exit != "MDS 'pve2' already referenced in ceph config, abort!" {
		t.Fatalf("mds exists: %s", exit)
	}
	exit, _ = runTask(t, e, a, e.do("DELETE", "/nodes/pve1/ceph/mgr/nope", a, nil))
	if !strings.Contains(exit, "not found") {
		t.Fatalf("mgr missing: %s", exit)
	}
	// a second manager on pve1
	if exit, _ = runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/mgr/pve1b", a, nil)); exit != "OK" {
		t.Fatal(exit)
	}
	mgrs := e.mustOK(e.do("GET", "/nodes/pve1/ceph/mgr", a, nil)).dataList(t)
	states := map[string]string{}
	for _, m := range mgrs {
		states[m["name"].(string)] = m["state"].(string)
	}
	if len(mgrs) != 4 || states["pve1"] != "active" || states["pve1b"] != "standby" {
		t.Fatalf("mgrs %v", states)
	}
	runTask(t, e, a, e.do("DELETE", "/nodes/pve1/ceph/mgr/pve1b", a, nil))

	// services act on the handling node only
	runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/stop", a, url.Values{"service": {"mds.pve2"}}))
	for _, m := range e.mustOK(e.do("GET", "/nodes/pve1/ceph/mds", a, nil)).dataList(t) {
		if m["state"] == "stopped" {
			t.Fatalf("stop through another node changed %v", m)
		}
	}
	wantErr(t, e.do("POST", "/nodes/pve1/ceph/stop", a, url.Values{"service": {"foo.bar"}}), 400, "regex")
	// stopping the active MDS moves rank 0 to a standby
	runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/stop", a, url.Values{"service": {"mds.pve1"}}))
	got := map[string]map[string]any{}
	for _, m := range e.mustOK(e.do("GET", "/nodes/pve1/ceph/mds", a, nil)).dataList(t) {
		got[m["name"].(string)] = m
	}
	if got["pve1"]["state"] != "stopped" || got["pve1"]["addr"] != "pve1" || got["pve2"]["state"] != "up:active" {
		t.Fatalf("mds after stop %v", got)
	}
	runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/start", a, url.Values{"service": {"mds.pve1"}}))

	// safety checks
	s := e.mustOK(e.do("GET", "/nodes/pve1/ceph/cmd-safety?service=mon&id=pve1&action=stop", a, nil)).dataMap(t)
	if s["safe"] != true || s["status"] != "quorum should be preserved (pve2,pve3) after stopping [pve1]" {
		t.Fatalf("mon safety %v", s)
	}
	runTask(t, e, a, e.do("POST", "/nodes/pve2/ceph/stop", a, url.Values{"service": {"mon.pve2"}}))
	if s = e.mustOK(e.do("GET", "/nodes/pve1/ceph/cmd-safety?service=mon&id=pve1&action=stop", a, nil)).dataMap(t); s["safe"] != false {
		t.Fatalf("quorum would break: %v", s)
	}
	h := cephHealth(t, e, a)["checks"].(map[string]any)["MON_DOWN"].(map[string]any)
	if h["summary"].(map[string]any)["message"] != "1/3 mons down, quorum pve1,pve3" {
		t.Fatalf("mon down %v", h)
	}
	runTask(t, e, a, e.do("POST", "/nodes/pve2/ceph/start", a, url.Values{"service": {"mon.pve2"}}))
	// the daemon's journal shows the stop and the start
	j := e.mustOK(e.do("GET", "/nodes/pve2/syslog?service=ceph-mon@pve2&limit=100", a, nil)).dataList(t)
	if len(j) < 3 || !strings.Contains(j[len(j)-1]["t"].(string), "Started ceph-mon@pve2.service") {
		t.Fatalf("journal %v", j)
	}
}

func TestCephOSDs(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	tree := e.mustOK(e.do("GET", "/nodes/pve1/ceph/osd", a, nil)).dataMap(t)
	hosts := tree["root"].(map[string]any)["children"].([]any)[0].(map[string]any)["children"].([]any)
	if len(hosts) != 3 {
		t.Fatalf("hosts %v", hosts)
	}
	h3 := hosts[2].(map[string]any)
	o2 := h3["children"].([]any)[0].(map[string]any)
	if o2["id"] != "2" || o2["status"] != "up" || num64(o2["in"]) != 1 || h3["version"] == o2["ceph_version_short"] {
		t.Fatalf("osd.2 should be outdated: %v / %v", h3["version"], o2)
	}
	wantErr(t, e.do("POST", "/nodes/pve1/ceph/osd/9/out", a, nil), 500, "no such OSD '9'")
	wantErr(t, e.do("POST", "/nodes/pve1/ceph/osd/9/scrub", a, nil), 500, "no such OSD '9'")
	e.mustOK(e.do("POST", "/nodes/pve1/ceph/osd/0/scrub", a, url.Values{"deep": {"1"}}))
	wantErr(t, e.do("DELETE", "/nodes/pve1/ceph/osd/2", a, nil), 500, "OSD osd.2 does not belong to node pve1!")
	wantErr(t, e.do("DELETE", "/nodes/pve3/ceph/osd/2", a, nil), 500, "osd is in use (in == 1)")
	s := e.mustOK(e.do("GET", "/nodes/pve3/ceph/cmd-safety?service=osd&id=2&action=destroy", a, nil)).dataMap(t)
	if s["safe"] != false || !strings.Contains(s["status"].(string), "pgs currently mapped") {
		t.Fatalf("destroy safety %v", s)
	}

	// out (through another node) degrades the PGs
	e.mustOK(e.do("POST", "/nodes/pve1/ceph/osd/2/out", a, nil))
	h := cephHealth(t, e, a)
	if !strings.Contains(h["checks"].(map[string]any)["PG_DEGRADED"].(map[string]any)["summary"].(map[string]any)["message"].(string), "pgs undersized") {
		t.Fatalf("degraded %v", h)
	}
	wantErr(t, e.do("DELETE", "/nodes/pve3/ceph/osd/2", a, nil), 500, "osd is still running (up == 1)")
	runTask(t, e, a, e.do("POST", "/nodes/pve3/ceph/stop", a, url.Values{"service": {"osd.2"}}))
	down := cephHealth(t, e, a)["checks"].(map[string]any)
	if down["OSD_DOWN"] == nil || down["OSD_HOST_DOWN"] == nil {
		t.Fatalf("down %v", down)
	}
	if s = e.mustOK(e.do("GET", "/nodes/pve3/ceph/cmd-safety?service=osd&id=2&action=destroy", a, nil)).dataMap(t); s["safe"] != true {
		t.Fatalf("destroy safety after out %v", s)
	}
	e.mustOK(e.do("GET", "/nodes/pve3/ceph/osd/2/metadata", a, nil))
	wantErr(t, e.do("GET", "/nodes/pve3/ceph/osd/7/metadata", a, nil), 500, "osd.7 does not exist")
	tok := &auth{token: CITokenID + "=" + CITokenSecret}
	wantErr(t, e.do("DELETE", "/nodes/pve3/ceph/osd/2", tok, nil), 403, "user != root@pam")
	exit, log := runTask(t, e, a, e.do("DELETE", "/nodes/pve3/ceph/osd/2", a, url.Values{"cleanup": {"1"}}))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "--> Zapping: /dev/sda") {
		t.Fatalf("destroy %s %v", exit, log)
	}
	for _, d := range e.mustOK(e.do("GET", "/nodes/pve3/disks/list", a, nil)).dataList(t) {
		if d["devpath"] == "/dev/sda" && (d["used"] != nil && d["used"] != "" || d["osdid"] != float64(-1)) {
			t.Fatalf("disk after cleanup %v", d)
		}
	}

	// create: unknown, in-use and a new OSD with a DB device
	wantErr(t, e.do("POST", "/nodes/pve3/ceph/osd", a, url.Values{"dev": {"/dev/sdz"}}), 500, "not a valid block device")
	wantErr(t, e.do("POST", "/nodes/pve3/ceph/osd", a, url.Values{"dev": {"/dev/nvme1n1"}}), 500, "already in use")
	wantErr(t, e.do("POST", "/nodes/pve3/ceph/osd", a, url.Values{"dev": {"/dev/sdb"}, "db_dev": {"/dev/sda"}, "osds-per-device": {"2"}}), 400, "conflicts")
	exit, log = runTask(t, e, a, e.do("POST", "/nodes/pve3/ceph/osd", a, url.Values{"dev": {"/dev/sdb"}, "db_dev": {"/dev/sda"}, "db_dev_size": {"40"}, "encrypted": {"1"}}))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "creating block.db on '/dev/sda'") {
		t.Fatalf("create %s %v", exit, log)
	}
	md := e.mustOK(e.do("GET", "/nodes/pve3/ceph/osd/2/metadata", a, nil)).dataMap(t)
	if num64(md["osd"].(map[string]any)["encrypted"]) != 1 || len(md["devices"].([]any)) != 2 {
		t.Fatalf("metadata %v", md)
	}
	lv := e.mustOK(e.do("GET", "/nodes/pve3/ceph/osd/2/lv-info?type=db", a, nil)).dataMap(t)
	if num64(lv["lv_size"]) != 40*float64(gib) {
		t.Fatalf("lv %v", lv)
	}
	wantErr(t, e.do("GET", "/nodes/pve3/ceph/osd/2/lv-info?type=wal", a, nil), 500, "volume type 'wal' not found for OSD 2")
	// destroying with cleanup frees the DB disk too
	e.mustOK(e.do("POST", "/nodes/pve3/ceph/osd/2/out", a, nil))
	runTask(t, e, a, e.do("POST", "/nodes/pve3/ceph/stop", a, url.Values{"service": {"osd.2"}}))
	if exit, _ := runTask(t, e, a, e.do("DELETE", "/nodes/pve3/ceph/osd/2", a, url.Values{"cleanup": {"1"}})); exit != "OK" {
		t.Fatal(exit)
	}
	for _, d := range e.mustOK(e.do("GET", "/nodes/pve3/disks/list", a, nil)).dataList(t) {
		if (d["devpath"] == "/dev/sda" || d["devpath"] == "/dev/sdb") && d["used"] != nil && d["used"] != "" {
			t.Fatalf("disk after cleanup %v", d)
		}
	}
	runTask(t, e, a, e.do("POST", "/nodes/pve3/ceph/osd", a, url.Values{"dev": {"/dev/sda"}}))
	// a new OSD comes up and in: recovery runs, then the cluster is clean
	st := e.mustOK(e.do("GET", "/cluster/ceph/status", a, nil)).dataMap(t)
	if len(st["progress_events"].(map[string]any)) != 1 {
		t.Fatalf("recovery %v", st["progress_events"])
	}
	e.clock.Advance(40 * time.Second)
	if cephHealth(t, e, a)["checks"].(map[string]any)["PG_DEGRADED"] != nil {
		t.Fatal("recovery should end")
	}
}

func TestCephBulkRestart(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	exit, log := runTask(t, e, a, e.do("POST", "/cluster/ceph/restart-bulk", a, url.Values{"service-type": {"mgr"}, "dry-run": {"1"}}))
	if exit != "OK" || log[0] != "[DRY-RUN] planned rolling restart order:" || log[1] != "  [1/3] pve1: mgr.pve1" {
		t.Fatalf("dry run %v", log)
	}
	exit, log = runTask(t, e, a, e.do("POST", "/cluster/ceph/restart-bulk", a, url.Values{"service-type": {"osd"}, "only-outdated": {"1"}}))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "restarting pve3: osd.2") {
		t.Fatalf("outdated %s %v", exit, log)
	}
	exit, log = runTask(t, e, a, e.do("POST", "/cluster/ceph/restart-bulk", a, url.Values{"service-type": {"osd"}, "only-outdated": {"1"}}))
	if exit != "OK" || log[0] != "no outdated OSDs found in cluster, nothing to do" {
		t.Fatalf("nothing outdated %v", log)
	}
	exit, _ = runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/restart-bulk", a, url.Values{"service-type": {"osd"}, "resume": {"1"}}))
	if exit != "no resumable bulk-restart state found for node 'pve1'" {
		t.Fatal(exit)
	}
	// a down OSD blocks a rolling restart unless forced
	runTask(t, e, a, e.do("POST", "/nodes/pve2/ceph/stop", a, url.Values{"service": {"osd.1"}}))
	exit, _ = runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/restart-bulk", a, url.Values{"service-type": {"osd"}}))
	if !strings.Contains(exit, "OSD_DOWN") {
		t.Fatalf("blocked %s", exit)
	}
	exit, log = runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/restart-bulk", a, url.Values{"service-type": {"osd"}, "force": {"1"}}))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "setting 'noout' flag") {
		t.Fatalf("forced %s %v", exit, log)
	}
	if v := e.mustOK(e.do("GET", "/cluster/ceph/flags/noout", a, nil)).data(); num64(v) != 0 {
		t.Fatal("noout should be unset again")
	}
	wantErr(t, e.do("POST", "/nodes/pve1/ceph/restart-bulk", a, url.Values{"service-type": {"mon"}}), 400, "enumeration")
	wantErr(t, e.do("POST", "/cluster/ceph/restart-bulk", a, url.Values{"service-type": {"mon"}, "timeout": {"5"}}), 400, "minimum")
}

func TestCephConfigAndLog(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	raw := e.mustOK(e.do("GET", "/nodes/pve1/ceph/cfg/raw", a, nil)).data().(string)
	if !strings.Contains(raw, "mon_host = 10.10.0.11 10.10.0.12 10.10.0.13") || !strings.Contains(raw, "[mds.pve2]\n\thost = pve2") {
		t.Fatalf("raw %s", raw)
	}
	v := e.mustOK(e.do("GET", "/nodes/pve1/ceph/cfg/value?config-keys="+url.QueryEscape("global:fsid;global:osd_pool_default_size;mon:nope"), a, nil)).dataMap(t)
	g := v["global"].(map[string]any)
	if g["fsid"] == nil || g["osd-pool-default-size"] != "3" || v["mon"] != nil {
		t.Fatalf("value %v", v)
	}
	wantErr(t, e.do("GET", "/nodes/pve1/ceph/cfg/value?config-keys=fsid", a, nil), 400, "regex")
	db := e.mustOK(e.do("GET", "/nodes/pve1/ceph/cfg/db", a, nil)).dataList(t)
	if db[1]["mask"] != "class:hdd" {
		t.Fatalf("db %v", db)
	}
	if c := e.mustOK(e.do("GET", "/nodes/pve1/ceph/crush", a, nil)).data().(string); !strings.Contains(c, "host pve3 {") || !strings.Contains(c, "rule replicated_rule") {
		t.Fatalf("crush %s", c)
	}
	r := e.mustOK(e.do("GET", "/nodes/pve1/ceph/log", a, nil))
	l := r.dataList(t)
	total := int(num64(r.body["total"]))
	if len(l) != 50 || num64(l[0]["n"]) != 1 || total < 1800 {
		t.Fatalf("log %d %v total %d", len(l), l[0], total)
	}
	e.mustOK(e.do("POST", "/nodes/pve1/ceph/osd/1/out", a, nil))
	e.clock.Advance(3 * time.Second)
	tail := e.mustOK(e.do("GET", "/nodes/pve1/ceph/log?start="+itoa(total-1)+"&limit=10", a, nil)).dataList(t)
	joined := ""
	for _, x := range tail {
		joined += x["t"].(string) + "\n"
	}
	if !strings.Contains(joined, "osd.1 marked out by client.admin") || num64(tail[0]["n"]) != float64(total) {
		t.Fatalf("tail %s", joined)
	}
	md := e.mustOK(e.do("GET", "/cluster/ceph/metadata", a, nil)).dataMap(t)
	if len(md["mon"].(map[string]any)) != 3 || len(md["osd"].([]any)) != 3 || md["node"].(map[string]any)["pve1"] == nil {
		t.Fatalf("metadata %v", md)
	}
	if v := e.mustOK(e.do("GET", "/cluster/ceph/metadata?scope=versions", a, nil)).dataMap(t); len(v) != 1 {
		t.Fatalf("versions %v", v)
	}
}
