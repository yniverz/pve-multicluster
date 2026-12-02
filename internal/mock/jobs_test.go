package mock

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCalendarEvents(t *testing.T) {
	start := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC) // a Sunday
	f := func(ts ...string) []string { return ts }
	cases := map[string][]string{
		"*/15":                f("2026-11-29 00:15", "2026-11-29 00:30", "2026-11-29 00:45"),
		"15":                  f("2026-11-29 00:15", "2026-11-29 01:15", "2026-11-29 02:15"),
		"2:30":                f("2026-11-29 02:30", "2026-11-30 02:30", "2026-12-01 02:30"),
		"02:00/4":             f("2026-11-29 02:00", "2026-11-29 02:04", "2026-11-29 02:08"),
		"mon..fri":            f("2026-11-30 00:00", "2026-12-01 00:00", "2026-12-02 00:00"),
		"sat 18:15":           f("2026-12-05 18:15", "2026-12-12 18:15", "2026-12-19 18:15"),
		"*-*-01 00:00":        f("2026-12-01 00:00", "2027-01-01 00:00", "2027-02-01 00:00"),
		"weekly":              f("2026-11-30 00:00", "2026-12-07 00:00", "2026-12-14 00:00"),
		"quarterly":           f("2027-01-01 00:00", "2027-04-01 00:00", "2027-07-01 00:00"),
		"minutely":            f("2026-11-29 00:01", "2026-11-29 00:02", "2026-11-29 00:03"),
		"sun 1..3:00":         f("2026-11-29 01:00", "2026-11-29 02:00", "2026-11-29 03:00"),
		"mon,wed,fri 8,20:00": f("2026-11-30 08:00", "2026-11-30 20:00", "2026-12-02 08:00"),
		"*:0/20":              f("2026-11-29 00:20", "2026-11-29 00:40", "2026-11-29 01:00"),
		"2026-12-24 12:00":    f("2026-12-24 12:00"),
		"12-25":               f("2026-12-25 00:00", "2027-12-25 00:00", "2028-12-25 00:00"),
		"fri..sun 23:59":      f("2026-11-29 23:59", "2026-12-04 23:59", "2026-12-05 23:59"),
	}
	for s, want := range cases {
		ev, err := parseCalEvent(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		var got []string
		at := start
		for len(got) < 3 {
			nx, ok := ev.next(at)
			if !ok {
				break
			}
			got = append(got, nx.Format("2006-01-02 15:04"))
			at = nx
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%q: got %v, want %v", s, got, want)
		}
	}
	for _, bad := range []string{"bogus", "", "mon 25:00", "*/0", "13-01", "mon tue"} {
		if _, err := parseCalEvent(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestScheduleAnalyze(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.loginAlice() // every user may simulate
	l := e.mustOK(e.do("GET", "/cluster/jobs/schedule-analyze", a, url.Values{"schedule": {"sat 18:15"},
		"iterations": {"2"}, "starttime": {"1795910400"}})).dataList(t)
	if len(l) != 2 || l[0]["utc"] != "Sat Dec  5 18:15:00 2026" || num64(l[0]["timestamp"]) != float64(time.Date(2026, 12, 5, 18, 15, 0, 0, time.UTC).Unix()) {
		t.Fatalf("analyze: %v", l)
	}
	r := e.do("GET", "/cluster/jobs/schedule-analyze", a, url.Values{"schedule": {"bogus"}})
	if r.code != 400 || !strings.Contains(r.errors()["schedule"].(string), "invalid calendar event 'bogus'") {
		t.Fatalf("bad schedule: %s", r.raw)
	}
}

func TestBackupJobs(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	list := e.mustOK(e.do("GET", "/cluster/backup", root, nil)).dataList(t)
	if len(list) != 3 {
		t.Fatalf("seeded jobs: %v", list)
	}
	var weekly map[string]any
	for _, j := range list {
		if j["comment"] == "Weekly prod to PBS" {
			weekly = j
		}
		if num64(j["next-run"]) <= float64(testEpoch.Unix()) {
			t.Fatalf("next-run %v", j)
		}
	}
	if pb, _ := weekly["prune-backups"].(map[string]any); pb["keep-last"] != "4" {
		t.Fatalf("prune-backups as object: %v", weekly)
	}
	if fl, _ := weekly["fleecing"].(map[string]any); fl["enabled"] != float64(1) || fl["storage"] != "local-lvm" {
		t.Fatalf("fleecing: %v", weekly)
	}
	// only 107 has no job
	nb := e.mustOK(e.do("GET", "/cluster/backup-info/not-backed-up", root, nil)).dataList(t)
	if len(nb) != 1 || nb[0]["vmid"] != float64(107) {
		t.Fatalf("not backed up: %v", nb)
	}

	// create (old starttime/dow form becomes a schedule), read, edit with delete, volumes, remove
	e.mustOK(e.do("POST", "/cluster/backup", root, url.Values{"id": {"e2e-job"}, "starttime": {"03:15"},
		"dow": {"mon,wed"}, "storage": {"local"}, "vmid": {"103,201"}, "comment": {"x"}, "enabled": {"1"}}))
	j := e.mustOK(e.do("GET", "/cluster/backup/e2e-job", root, nil)).dataMap(t)
	if j["schedule"] != "mon,wed 03:15" || j["starttime"] != nil || j["vmid"] != "103,201" {
		t.Fatalf("created: %v", j)
	}
	if r := e.do("POST", "/cluster/backup", root, url.Values{"id": {"e2e-job"}, "schedule": {"daily"}, "all": {"1"}}); r.code != 500 {
		t.Fatalf("duplicate id: %s", r.raw)
	}
	if r := e.do("POST", "/cluster/backup", root, url.Values{"schedule": {"bogus"}, "all": {"1"}}); r.code != 400 {
		t.Fatalf("bad schedule: %s", r.raw)
	}
	if r := e.do("POST", "/cluster/backup", root, url.Values{"schedule": {"daily"}, "pool": {"nope"}}); r.code != 403 {
		t.Fatalf("missing pool: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/cluster/backup/e2e-job", root, url.Values{"delete": {"comment"}, "all": {"1"},
		"exclude": {"100"}, "vmid": {""}}))
	j = e.mustOK(e.do("GET", "/cluster/backup/e2e-job", root, nil)).dataMap(t)
	if j["comment"] != nil || j["all"] != float64(1) || j["exclude"] != "100" {
		t.Fatalf("edited: %v", j)
	}
	e.mustOK(e.do("PUT", "/cluster/backup/e2e-job", root, url.Values{"vmid": {"103,201"}}))
	vols := e.mustOK(e.do("GET", "/cluster/backup/e2e-job/included_volumes", root, nil)).dataMap(t)["children"].([]any)
	if len(vols) != 2 {
		t.Fatalf("included: %v", vols)
	}
	db := vols[0].(map[string]any)["children"].([]any)
	if len(db) != 2 || db[1].(map[string]any)["reason"] != "backup=yes" {
		t.Fatalf("db01 volumes: %v", db)
	}
	ct := map[string]string{}
	for _, v := range vols[1].(map[string]any)["children"].([]any) {
		m := v.(map[string]any)
		ct[m["id"].(string)] = m["reason"].(string)
	}
	if ct["201:rootfs"] != "rootfs" || ct["201:mp0"] == "" {
		t.Fatalf("ct volumes: %v", ct)
	}
	// non-admins may look but not change
	alice := e.loginAlice()
	e.mustOK(e.do("GET", "/cluster/backup", alice, nil))
	if r := e.do("DELETE", "/cluster/backup/e2e-job", alice, nil); r.code != 403 {
		t.Fatalf("alice delete: %s", r.raw)
	}
	e.mustOK(e.do("DELETE", "/cluster/backup/e2e-job", root, nil))
	if r := e.do("GET", "/cluster/backup/e2e-job", root, nil); r.code != 500 {
		t.Fatalf("after delete: %s", r.raw)
	}

	// run now: vzdump on a node without the picked guest does nothing
	if d := e.mustOK(e.do("POST", "/nodes/pve1/vzdump", root, url.Values{"vmid": {"103"}, "storage": {"local"}})).data(); d != "OK" {
		t.Fatalf("vzdump elsewhere: %v", d)
	}
}

func TestReplication(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	l := e.mustOK(e.do("GET", "/nodes/pve2/replication", root, nil)).dataList(t)
	if len(l) != 2 || l[1]["error"] == nil || l[1]["fail_count"] != float64(3) || l[0]["vmtype"] != "lxc" {
		t.Fatalf("seeded state: %v", l)
	}
	if l := e.mustOK(e.do("GET", "/nodes/pve1/replication", root, nil)).dataList(t); len(l) != 0 {
		t.Fatalf("pve1 is no source: %v", l)
	}
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"id": {"201-2"}, "type": {"local"}, "target": {"pve2"}}, "must not be identical"},
		{url.Values{"id": {"201-2"}, "type": {"local"}, "target": {"pve1"}}, "already exists"},
		{url.Values{"id": {"201-2"}, "type": {"local"}, "target": {"nope"}}, "does not exist"},
		{url.Values{"id": {"101-0"}, "type": {"local"}, "target": {"pve2"}}, "missing replicate feature"},
	} {
		if r := e.do("POST", "/cluster/replication", root, c.form); r.code != 500 || !strings.Contains(r.raw, c.want) {
			t.Fatalf("%v: %s", c.form, r.raw)
		}
	}
	// edit with digest, disable, schedule now
	cfg := e.mustOK(e.do("GET", "/cluster/replication/201-0", root, nil)).dataMap(t)
	e.mustOK(e.do("PUT", "/cluster/replication/201-0", root, url.Values{"digest": {cfg["digest"].(string)},
		"delete": {"rate"}, "comment": {"edited"}}))
	if r := e.do("PUT", "/cluster/replication/201-0", root, url.Values{"digest": {cfg["digest"].(string)}, "comment": {"x"}}); r.code != 500 {
		t.Fatalf("stale digest: %s", r.raw)
	}
	if d := e.mustOK(e.do("POST", "/nodes/pve2/replication/201-0/schedule_now", root, nil)).data(); d != "" {
		t.Fatalf("schedule_now: %v", d)
	}
	e.clock.Advance(3 * time.Second)
	st := e.mustOK(e.do("GET", "/nodes/pve2/replication/201-0/status", root, nil)).dataMap(t)
	if num64(st["last_sync"]) < float64(e.clock.Now().Add(-3*time.Second).Unix()) || st["error"] != nil {
		t.Fatalf("after run: %v", st)
	}
	log := e.mustOK(e.do("GET", "/nodes/pve2/replication/201-0/log", root, nil)).dataList(t)
	if !strings.Contains(log[len(log)-1]["t"].(string), "end replication job") || !strings.Contains(log[5]["t"].(string), "rate limit: none") {
		t.Fatalf("log: %v", log)
	}
	// the broken job fails again
	e.mustOK(e.do("POST", "/nodes/pve2/replication/201-1/schedule_now", root, nil))
	e.clock.Advance(3 * time.Second)
	st = e.mustOK(e.do("GET", "/nodes/pve2/replication/201-1/status", root, nil)).dataMap(t)
	if st["fail_count"] != float64(4) || !strings.Contains(st["error"].(string), "No common base snapshot") {
		t.Fatalf("broken: %v", st)
	}

	// new job (after dropping the broken one at once), then removal (marked, then gone)
	e.mustOK(e.do("DELETE", "/cluster/replication/201-1", root, url.Values{"force": {"1"}}))
	if r := e.do("POST", "/cluster/replication", root, url.Values{"id": {"201-2"}, "type": {"local"},
		"target": {"pve3"}, "schedule": {"bogus"}}); r.code != 400 {
		t.Fatalf("bad schedule: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/cluster/replication", root, url.Values{"id": {"201-2"}, "type": {"local"}, "target": {"pve3"}, "disable": {"1"}}))
	j := e.mustOK(e.do("GET", "/cluster/replication/201-2", root, nil)).dataMap(t)
	if j["source"] != "pve2" || j["disable"] != float64(1) || j["schedule"] != nil {
		t.Fatalf("created: %v", j)
	}
	e.mustOK(e.do("DELETE", "/cluster/replication/201-2", root, url.Values{"keep": {"1"}}))
	j = e.mustOK(e.do("GET", "/cluster/replication/201-2", root, nil)).dataMap(t)
	if j["remove_job"] != "local" {
		t.Fatalf("marked: %v", j)
	}
	e.clock.Advance(6 * time.Second)
	if r := e.do("GET", "/cluster/replication/201-2", root, nil); r.code != 500 {
		t.Fatalf("not removed: %s", r.raw)
	}
	// the kept volumes on pve3 make a new job there fail
	e.mustOK(e.do("POST", "/cluster/replication", root, url.Values{"id": {"201-1"}, "type": {"local"}, "target": {"pve3"}}))
	e.mustOK(e.do("POST", "/nodes/pve2/replication/201-1/schedule_now", root, nil))
	e.clock.Advance(3 * time.Second)
	if st := e.mustOK(e.do("GET", "/nodes/pve2/replication/201-1/status", root, nil)).dataMap(t); !strings.Contains(fmt.Sprint(st["error"]), "No common base snapshot on volume(s) local-zfs:") {
		t.Fatalf("after keep: %v", st)
	}
	e.mustOK(e.do("DELETE", "/cluster/replication/201-1", root, url.Values{"force": {"1"}}))
	// alice (auditor) sees the jobs but may not run them
	alice := e.loginAlice()
	if l := e.mustOK(e.do("GET", "/cluster/replication", alice, nil)).dataList(t); len(l) != 1 {
		t.Fatalf("alice list: %v", l)
	}
	if r := e.do("POST", "/nodes/pve2/replication/201-0/schedule_now", alice, nil); r.code != 403 {
		t.Fatalf("alice run: %s", r.raw)
	}
}
