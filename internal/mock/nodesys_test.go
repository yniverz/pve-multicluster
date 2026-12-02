package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNodeDNSHostsTime(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve1"
	d := e.mustOK(e.do("GET", N+"/dns", a, nil)).dataMap(t)
	if d["search"] != "lab.example" || d["dns1"] != "10.10.0.1" {
		t.Fatalf("dns %v", d)
	}
	// the whole set is replaced: a server left out is removed; search is required
	e.mustOK(e.do("PUT", N+"/dns", a, url.Values{"search": {"a.example b.example"}, "dns1": {"10.10.0.1"}, "dns2": {"2606:4700::1111"}}))
	e.mustOK(e.do("PUT", N+"/dns", a, url.Values{"search": {"a.example"}, "dns2": {"1.1.1.1"}}))
	d = e.mustOK(e.do("GET", N+"/dns", a, nil)).dataMap(t)
	if d["dns1"] != nil || d["dns2"] != "1.1.1.1" {
		t.Fatalf("replace %v", d)
	}
	if r := e.do("PUT", N+"/dns", a, url.Values{"dns1": {"10.0.0.1"}}); r.code != 400 || r.errors()["search"] == nil {
		t.Fatalf("no search: %d %s", r.code, r.raw)
	}
	if r := e.do("PUT", N+"/dns", a, url.Values{"search": {"x"}, "dns1": {"nope"}}); r.code != 400 || r.errors()["dns1"] == nil {
		t.Fatalf("bad ip: %d %s", r.code, r.raw)
	}
	// hosts: digest guards concurrent edits
	h := e.mustOK(e.do("GET", N+"/hosts", a, nil)).dataMap(t)
	if !strings.Contains(h["data"].(string), "pve1.lab.example") {
		t.Fatalf("hosts %v", h)
	}
	if r := e.do("POST", N+"/hosts", a, url.Values{"data": {"x"}, "digest": {strings.Repeat("0", 40)}}); r.code != 500 || !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("digest: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("POST", N+"/hosts", a, url.Values{"data": {"127.0.0.1 localhost\n"}, "digest": {h["digest"].(string)}}))
	if h2 := e.mustOK(e.do("GET", N+"/hosts", a, nil)).dataMap(t); h2["data"] != "127.0.0.1 localhost\n" || h2["digest"] == h["digest"] {
		t.Fatalf("hosts after %v", h2)
	}
	// time zone
	tm := e.mustOK(e.do("GET", N+"/time", a, nil)).dataMap(t)
	if tm["timezone"] != "Europe/Berlin" || num64(tm["localtime"])-num64(tm["time"]) < 3600 {
		t.Fatalf("time %v", tm)
	}
	if r := e.do("PUT", N+"/time", a, url.Values{"timezone": {"Bogus/Zone"}}); r.code != 400 || r.errors()["timezone"] != "No such timezone" {
		t.Fatalf("bad zone: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", N+"/time", a, url.Values{"timezone": {"UTC"}}))
	if tm = e.mustOK(e.do("GET", N+"/time", a, nil)).dataMap(t); tm["localtime"] != tm["time"] {
		t.Fatalf("utc %v", tm)
	}
	// auditors read, cannot write
	au := e.login("auditor@pve", AuditorPassword)
	e.mustOK(e.do("GET", N+"/dns", au, nil))
	if r := e.do("PUT", N+"/time", au, url.Values{"timezone": {"UTC"}}); r.code != 403 {
		t.Fatalf("auditor: %d", r.code)
	}
}

func TestNodeConfigOptions(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve2"
	e.mustOK(e.do("PUT", N+"/config", a, url.Values{"wakeonlan": {"mac=AA:BB:CC:DD:EE:FF,broadcast-address=10.10.0.255"}, "ballooning-target": {"70"}}))
	c := e.mustOK(e.do("GET", N+"/config", a, nil)).dataMap(t)
	if c["ballooning-target"] != "70" || c["digest"] == nil {
		t.Fatalf("config %v", c)
	}
	if r := e.do("PUT", N+"/config", a, url.Values{"ballooning-target": {"60"}, "digest": {strings.Repeat("0", 40)}}); r.code != 500 {
		t.Fatalf("digest: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", N+"/config", a, url.Values{"delete": {"wakeonlan,ballooning-target"}}))
	if c = e.mustOK(e.do("GET", N+"/config", a, nil)).dataMap(t); len(c) != 0 {
		t.Fatalf("after delete %v", c)
	}
}

func TestNodeServices(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve1"
	l := e.mustOK(e.do("GET", N+"/services", a, nil)).dataList(t)
	byName := map[string]map[string]any{}
	for _, s := range l {
		byName[s["service"].(string)] = s
	}
	if byName["pveproxy"]["state"] != "running" || byName["syslog"]["unit-state"] != "not-found" || byName["systemd-journald"]["unit-state"] != "static" {
		t.Fatalf("services %v", byName)
	}
	if r := e.do("POST", N+"/services/bogus/stop", a, nil); r.code != 400 || r.errors()["service"] == nil {
		t.Fatalf("unknown: %d %s", r.code, r.raw)
	}
	upid := e.mustOK(e.do("POST", N+"/services/cron/stop", a, nil)).data().(string)
	if !strings.Contains(upid, ":srvstop:cron:root@pam:") {
		t.Fatalf("upid %s", upid)
	}
	e.clock.Advance(2 * time.Second)
	if st, ex := e.taskStatus(a, upid); st != "stopped" || ex != "OK" {
		t.Fatalf("task %s %s", st, ex)
	}
	s := e.mustOK(e.do("GET", N+"/services/cron/state", a, nil)).dataMap(t)
	if s["state"] != "dead" || s["active-state"] != "inactive" {
		t.Fatalf("state %v", s)
	}
	// reload of a stopped service fails, start brings it back; not-found units fail
	upid = e.mustOK(e.do("POST", N+"/services/cron/reload", a, nil)).data().(string)
	e.clock.Advance(2 * time.Second)
	if _, ex := e.taskStatus(a, upid); !strings.Contains(ex, "failed") {
		t.Fatalf("reload stopped: %s", ex)
	}
	e.mustOK(e.do("POST", N+"/services/cron/start", a, nil))
	upid = e.mustOK(e.do("POST", N+"/services/syslog/start", a, nil)).data().(string)
	e.clock.Advance(2 * time.Second)
	if _, ex := e.taskStatus(a, upid); !strings.Contains(ex, "exit code 5") {
		t.Fatalf("not-found: %s", ex)
	}
	if s = e.mustOK(e.do("GET", N+"/services/cron/state", a, nil)).dataMap(t); s["state"] != "running" {
		t.Fatalf("restarted %v", s)
	}
	// the journal shows the systemd lines of the actions
	j := e.mustOK(e.do("GET", N+"/journal?lastentries=400&unit=cron", a, nil)).data().([]any)
	text := ""
	for _, x := range j {
		text += x.(string) + "\n"
	}
	if !strings.Contains(text, "Stopped cron.service") || !strings.Contains(text, "Started cron.service") {
		t.Fatalf("journal %s", text)
	}
	au := e.login("auditor@pve", AuditorPassword)
	if r := e.do("POST", N+"/services/cron/restart", au, nil); r.code != 403 {
		t.Fatalf("auditor: %d", r.code)
	}
}

func TestNodeJournal(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve1"
	// text: cursor, lines, cursor
	j := e.mustOK(e.do("GET", N+"/journal?lastentries=5", a, nil)).data().([]any)
	if len(j) != 7 || !strings.HasPrefix(j[0].(string), "s=") || !strings.HasPrefix(j[6].(string), "s=") || !strings.Contains(j[1].(string), " pve1 ") {
		t.Fatalf("text %v", j)
	}
	// structured: units/identifiers first, then cursor, host, entries, cursor
	s := e.mustOK(e.do("GET", N+"/journal?lastentries=3&structured=1&units=1&identifiers=1", a, nil)).data().([]any)
	ty := func(i int) any { return s[i].(map[string]any)["ty"] }
	if ty(0) != "identifiers" || ty(1) != "units" || ty(2) != "cursor" || ty(3) != "host" || ty(len(s)-1) != "cursor" || len(s) != 8 {
		t.Fatalf("structured %v", s)
	}
	end := s[len(s)-1].(map[string]any)["c"].(string)
	// live: nothing new repeats the cursor; a task start shows up after it
	q := url.Values{"structured": {"1"}, "startcursor": {end}}
	s = e.mustOK(e.do("GET", N+"/journal?"+q.Encode(), a, nil)).data().([]any)
	if len(s) != 2 || s[0].(map[string]any)["c"] != end || s[1].(map[string]any)["c"] != end {
		t.Fatalf("nothing new %v", s)
	}
	e.clock.Advance(time.Second)
	e.mustOK(e.do("POST", N+"/services/cron/restart", a, nil))
	s = e.mustOK(e.do("GET", N+"/journal?"+q.Encode(), a, nil)).data().([]any)
	found := false
	for _, x := range s {
		if m, _ := x.(map[string]any); m["id"] == "pvedaemon" && strings.Contains(m["msg"].(string), "starting task") {
			found = true
		}
	}
	if !found {
		t.Fatalf("live %v", s)
	}
	// filters: priority (level and more severe), identifier glob, kernel
	s = e.mustOK(e.do("GET", N+"/journal?structured=1&lastentries=50&priority=3", a, nil)).data().([]any)
	for _, x := range s {
		if m := x.(map[string]any); m["ty"] == nil && num64(m["p"]) > 3 {
			t.Fatalf("priority %v", m)
		}
	}
	s = e.mustOK(e.do("GET", N+"/journal?structured=1&lastentries=20&service=postfix/*", a, nil)).data().([]any)
	for _, x := range s {
		if m := x.(map[string]any); m["ty"] == nil && !strings.HasPrefix(m["id"].(string), "postfix/") {
			t.Fatalf("glob %v", m)
		}
	}
	// a range across the boot carries a reboot record; text mode prints a boot line
	boot := e.srv.st.nodeByName["pve1"].BootTime.Unix()
	r := url.Values{"structured": {"1"}, "since": {itoa(int(boot - 3600))}, "until": {itoa(int(boot + 10))}}
	s = e.mustOK(e.do("GET", N+"/journal?"+r.Encode(), a, nil)).data().([]any)
	reboots := 0
	for _, x := range s {
		if x.(map[string]any)["ty"] == "reboot" {
			reboots++
		}
	}
	if reboots != 1 {
		t.Fatalf("reboot %v", s)
	}
	r.Del("structured")
	j = e.mustOK(e.do("GET", N+"/journal?"+r.Encode(), a, nil)).data().([]any)
	if !strings.Contains(joinAny(j), "-- Boot ") {
		t.Fatalf("boot line %v", j)
	}
	// legacy syslog: numbered lines and a total; on 8.4 the journal has no structured form
	sl := e.mustOK(e.do("GET", N+"/syslog?limit=3&service=pveproxy", a, nil))
	if l := sl.dataList(t); len(l) != 3 || num64(l[0]["n"]) != 1 || num64(sl.body["total"]) < 2 {
		t.Fatalf("syslog %v", sl.body)
	}
	e84 := newEnv(t, Options{Version: "8.4"})
	a84 := e84.login("root@pam", RootPassword)
	j = e84.mustOK(e84.do("GET", N+"/journal?lastentries=2&structured=1", a84, nil)).data().([]any)
	if _, ok := j[1].(string); !ok {
		t.Fatalf("8.4 %v", j)
	}
	if r := e84.do("GET", N+"/access-log", a84, nil); r.code != 501 {
		t.Fatalf("8.4 access log: %d", r.code)
	}
}

func TestAccessLog(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve1"
	for i := 0; i < 5; i++ {
		e.do("GET", "/nodes/pve1/qemu/100/config?current=1", a, nil)
	}
	e.do("GET", "/nodes/pve1/qemu/99999/config", a, nil)
	l := e.mustOK(e.do("GET", N+"/access-log?limit=3", a, nil)).dataMap(t)
	ents := l["entries"].([]any)
	if len(ents) != 3 || l["next-cursor"] == nil || l["head-cursor"] == nil {
		t.Fatalf("page %v", l)
	}
	first := ents[0].(map[string]any)
	if first["auth-id"] != "root@pam" || !strings.Contains(first["uri"].(string), "/qemu/99999/config") || num64(first["status"]) < 400 {
		t.Fatalf("newest %v", first)
	}
	// next page continues before the cursor
	q := url.Values{"limit": {"2"}, "cursor": {l["next-cursor"].(string)}}
	l2 := e.mustOK(e.do("GET", N+"/access-log?"+q.Encode(), a, nil)).dataMap(t)
	if l2["head-cursor"] != nil || len(l2["entries"].([]any)) != 2 {
		t.Fatalf("page 2 %v", l2)
	}
	// filters; query values redacted for everyone but root@pam (a root token too)
	f := e.mustOK(e.do("GET", N+"/access-log?min-status=400&path=/qemu/", a, nil)).dataMap(t)
	if len(f["entries"].([]any)) != 1 {
		t.Fatalf("filtered %v", f)
	}
	ta := &auth{token: CITokenID + "=" + CITokenSecret}
	r := e.mustOK(e.do("GET", N+"/access-log?path-group=/api2/json/nodes/{node}/qemu/{id}/config&max-status=299&limit=1", ta, nil)).dataMap(t)
	if u := r["entries"].([]any)[0].(map[string]any)["uri"].(string); !strings.HasSuffix(u, "current=[REDACTED]") {
		t.Fatalf("redacted %s", u)
	}
	// after: only what came since the head cursor
	head := l["head-cursor"].(string)
	e.do("GET", "/version", a, nil)
	af := e.mustOK(e.do("GET", N+"/access-log?after="+url.QueryEscape(head), a, nil)).dataMap(t)
	if n := len(af["entries"].([]any)); n < 3 || n > 6 {
		t.Fatalf("after %d %v", n, af)
	}
	// statistics
	st := e.mustOK(e.do("GET", N+"/access-log/stats?top=3", a, nil)).dataMap(t)
	pg := st["path-groups"].(map[string]any)
	rows := pg["rows"].([]any)
	if len(rows) != 3 || rows[0].(map[string]any)["key"] != "/api2/json/nodes/{node}/qemu/{id}/config" || num64(rows[0].(map[string]any)["requests"]) != 6 {
		t.Fatalf("stats %v", pg)
	}
	if tot := st["total"].(map[string]any); num64(tot["client-errors"])+num64(tot["server-errors"]) < 1 || st["histogram"] == nil {
		t.Fatalf("total %v", st)
	}
}

func joinAny(l []any) string {
	var b strings.Builder
	for _, x := range l {
		if s, ok := x.(string); ok {
			b.WriteString(s + "\n")
		}
	}
	return b.String()
}
