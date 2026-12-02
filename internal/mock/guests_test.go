package mock

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

var upidRe = regexp.MustCompile(`^UPID:([a-z0-9-]+):([0-9A-F]{8}):([0-9A-F]{8}):([0-9A-F]{8}):([a-z-]+):([^:]*):([^:]+):$`)

func guestStatus(t *testing.T, e *testEnv, a *auth, path string) map[string]any {
	t.Helper()
	return e.mustOK(e.do("GET", path+"/status/current", a, nil)).dataMap(t)
}

func TestPowerActionTaskLifecycle(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/105"

	if st := guestStatus(t, e, a, vm); st["status"] != "stopped" {
		t.Fatalf("105 initially %v", st["status"])
	}
	upid := e.mustOK(e.do("POST", vm+"/status/start", a, url.Values{})).data().(string)
	m := upidRe.FindStringSubmatch(upid)
	if m == nil || m[1] != "pve1" || m[5] != "qmstart" || m[6] != "105" || m[7] != "root@pam" {
		t.Fatalf("UPID format: %q", upid)
	}
	if st, _ := e.taskStatus(a, upid); st != "running" {
		t.Fatalf("task not running: %s", st)
	}
	if st := guestStatus(t, e, a, vm); st["status"] != "stopped" {
		t.Fatal("state changed before the task finished")
	}
	e.clock.Advance(3 * time.Second)
	st, exit := e.taskStatus(a, upid)
	if st != "stopped" || exit != "OK" {
		t.Fatalf("task after 3s: %s %s", st, exit)
	}
	lines := e.taskLogLines(a, upid)
	if lines[len(lines)-1] != "TASK OK" {
		t.Fatalf("log: %v", lines)
	}
	e.clock.Advance(time.Minute)
	cur := guestStatus(t, e, a, vm)
	if cur["status"] != "running" || cur["qmpstatus"] != "running" || num64(cur["uptime"]) < 60 {
		t.Fatalf("after start: %v", cur)
	}

	// Task shows up in node and cluster task lists.
	found := false
	for _, tk := range e.mustOK(e.do("GET", "/nodes/pve1/tasks", a, url.Values{"vmid": {"105"}})).dataList(t) {
		if tk["upid"] == upid && tk["status"] == "OK" {
			found = true
		}
	}
	if !found {
		t.Fatal("task missing from /nodes/pve1/tasks")
	}

	// Starting a running VM fails inside the task.
	upid = e.mustOK(e.do("POST", vm+"/status/start", a, url.Values{})).data().(string)
	e.clock.Advance(time.Second)
	if _, exit := e.taskStatus(a, upid); exit != "VM 105 already running" {
		t.Fatalf("double start exit: %q", exit)
	}

	upid = e.mustOK(e.do("POST", vm+"/status/stop", a, url.Values{})).data().(string)
	e.clock.Advance(2 * time.Second)
	if st := guestStatus(t, e, a, vm); st["status"] != "stopped" {
		t.Fatalf("after stop: %v", st["status"])
	}

	// A guest that ignores ACPI: shutdown times out, forceStop succeeds.
	legacy := "/nodes/pve3/qemu/106"
	upid = e.mustOK(e.do("POST", legacy+"/status/shutdown", a, url.Values{})).data().(string)
	e.clock.Advance(6 * time.Second)
	if _, exit := e.taskStatus(a, upid); exit != "VM quit/powerdown failed - got timeout" {
		t.Fatalf("shutdown exit: %q", exit)
	}
	if lines := e.taskLogLines(a, upid); lines[len(lines)-1] != "TASK ERROR: VM quit/powerdown failed - got timeout" {
		t.Fatalf("error log: %v", lines)
	}
	upid = e.mustOK(e.do("POST", legacy+"/status/shutdown", a, url.Values{"forceStop": {"1"}})).data().(string)
	e.clock.Advance(6 * time.Second)
	if st := guestStatus(t, e, a, legacy); st["status"] != "stopped" {
		t.Fatalf("forced shutdown: %v", st["status"])
	}

	// Suspend/resume on qemu toggles qmpstatus.
	k8s := "/nodes/pve3/qemu/107"
	if st := guestStatus(t, e, a, k8s); st["qmpstatus"] != "paused" {
		t.Fatalf("107 should start paused: %v", st["qmpstatus"])
	}
	e.mustOK(e.do("POST", k8s+"/status/resume", a, url.Values{}))
	e.clock.Advance(time.Second)
	if st := guestStatus(t, e, a, k8s); st["qmpstatus"] != "running" {
		t.Fatalf("after resume: %v", st["qmpstatus"])
	}

	// Templates cannot start.
	if r := e.do("POST", "/nodes/pve1/qemu/100/status/start", a, url.Values{}); r.code != 500 {
		t.Fatalf("template start: %s", r.status)
	}

	// HA-managed guests go through an HA request.
	upid = e.mustOK(e.do("POST", "/nodes/pve1/lxc/200/status/shutdown", a, url.Values{})).data().(string)
	if !strings.Contains(upid, ":hastop:200:") {
		t.Fatalf("HA shutdown UPID: %s", upid)
	}
	e.clock.Advance(5 * time.Second)
	if st := guestStatus(t, e, a, "/nodes/pve1/lxc/200"); st["status"] != "stopped" || st["ha"].(map[string]any)["state"] != "stopped" {
		t.Fatalf("HA stop: %v", st)
	}
}

func TestSnapshotTaskLogGrows(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/101"

	list := e.mustOK(e.do("GET", vm+"/snapshot", a, nil)).dataList(t)
	if len(list) != 3 || list[2]["name"] != "current" || list[2]["parent"] != "after-upgrade" {
		t.Fatalf("snapshot list: %v", list)
	}
	upid := e.mustOK(e.do("POST", vm+"/snapshot", a, url.Values{"snapname": {"test1"}, "vmstate": {"1"}, "description": {"from test"}})).data().(string)
	if !strings.Contains(upid, ":qmsnapshot:101:") {
		t.Fatalf("snapshot UPID: %s", upid)
	}
	if cfg := e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t); cfg["lock"] != "snapshot" {
		t.Fatalf("lock during snapshot: %v", cfg["lock"])
	}
	// A locked guest refuses power actions.
	if r := e.do("POST", vm+"/status/stop", a, url.Values{}); r.code != 500 || !strings.Contains(r.status, "VM is locked (snapshot)") {
		t.Fatalf("locked stop: %s", r.status)
	}
	n0 := len(e.taskLogLines(a, upid))
	e.clock.Advance(1500 * time.Millisecond)
	n1 := len(e.taskLogLines(a, upid))
	e.clock.Advance(10 * time.Second)
	final := e.taskLogLines(a, upid)
	if !(n0 < n1 && n1 < len(final)) || final[len(final)-1] != "TASK OK" {
		t.Fatalf("log did not grow: %d %d %v", n0, n1, final)
	}
	cfg := e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	if cfg["parent"] != "test1" || cfg["lock"] != nil {
		t.Fatalf("config after snapshot: parent=%v lock=%v", cfg["parent"], cfg["lock"])
	}
	sc := e.mustOK(e.do("GET", vm+"/snapshot/test1/config", a, nil)).dataMap(t)
	if sc["vmstate"] == nil || sc["description"] != "from test" {
		t.Fatalf("snapshot config: %v", sc)
	}

	// Rollback to a snapshot without RAM stops the VM and restores config.
	e.mustOK(e.do("PUT", vm+"/config", a, url.Values{"name": {"renamed"}}))
	e.mustOK(e.do("POST", vm+"/snapshot/pre-upgrade/rollback", a, url.Values{}))
	e.clock.Advance(4 * time.Second)
	cur := guestStatus(t, e, a, vm)
	if cur["status"] != "stopped" || cur["name"] != "web01" {
		t.Fatalf("after rollback: %v %v", cur["status"], cur["name"])
	}

	// Deleting a snapshot reparents its children.
	e.mustOK(e.do("DELETE", vm+"/snapshot/after-upgrade", a, nil))
	e.clock.Advance(3 * time.Second)
	for _, s := range e.mustOK(e.do("GET", vm+"/snapshot", a, nil)).dataList(t) {
		if s["name"] == "after-upgrade" {
			t.Fatal("snapshot not deleted")
		}
		if s["name"] == "test1" && s["parent"] != "pre-upgrade" {
			t.Fatalf("test1 parent: %v", s["parent"])
		}
	}
	if r := e.do("POST", vm+"/snapshot", a, url.Values{"snapname": {"test1"}}); r.code != 500 {
		t.Fatalf("duplicate snapshot: %s", r.status)
	}
	if r := e.do("POST", vm+"/snapshot", a, url.Values{"snapname": {"1bad"}}); r.code != 400 {
		t.Fatalf("invalid snapshot name: %s", r.status)
	}
}

func TestConfigUpdateDigestAndDelete(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/105" // stopped

	cfg := e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	digest := cfg["digest"].(string)
	if len(digest) != 40 {
		t.Fatalf("digest: %q", digest)
	}
	r := e.do("PUT", vm+"/config", a, url.Values{"digest": {"0000"}, "cores": {"2"}})
	if r.code != 500 || !strings.Contains(r.status, "checksum mismatch") {
		t.Fatalf("digest mismatch: %s", r.status)
	}
	r = e.do("PUT", vm+"/config", a, url.Values{"name": {"bad name!"}})
	if msg, _ := r.errors()["name"].(string); r.code != 400 || !strings.Contains(msg, "valid DNS name") {
		t.Fatalf("bad name: %d %v", r.code, r.body)
	}
	e.mustOK(e.do("PUT", vm+"/config", a, url.Values{"digest": {digest}, "cores": {"2"}, "delete": {"searchdomain,nameserver"}}))
	cfg = e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	if cfg["cores"] != float64(2) || cfg["searchdomain"] != nil || cfg["nameserver"] != nil {
		t.Fatalf("after update: cores=%v searchdomain=%v nameserver=%v", cfg["cores"], cfg["searchdomain"], cfg["nameserver"])
	}
	if cfg["digest"] == digest {
		t.Fatal("digest did not change")
	}
	// The old digest is now stale.
	if r := e.do("PUT", vm+"/config", a, url.Values{"digest": {digest}, "cores": {"4"}}); r.code != 500 {
		t.Fatalf("stale digest accepted: %s", r.status)
	}

	// Parameter errors are reported per field.
	r = e.do("PUT", vm+"/config", a, url.Values{"cores": {"many"}, "bogus": {"1"}})
	if r.code != 400 || r.errors()["cores"] == nil || r.errors()["bogus"] == nil {
		t.Fatalf("param errors: %s %s", r.status, r.raw)
	}
	if r := e.do("PUT", vm+"/config", a, url.Values{"cores": {"2"}, "delete": {"cores"}}); r.code != 400 {
		t.Fatalf("set and delete same key: %s", r.status)
	}

	// New disk allocation and NIC MAC generation.
	e.mustOK(e.do("PUT", vm+"/config", a, url.Values{"scsi1": {"local-lvm:4,iothread=1"}, "net1": {"virtio,bridge=vmbr0"}}))
	cfg = e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	if cfg["scsi1"] != "local-lvm:vm-105-disk-1,iothread=1,size=4G" {
		t.Fatalf("scsi1: %v", cfg["scsi1"])
	}
	if !regexp.MustCompile(`^virtio=BC:24:11:[0-9A-F:]{8},bridge=vmbr0$`).MatchString(cfg["net1"].(string)) {
		t.Fatalf("net1: %v", cfg["net1"])
	}

	// Deleting a disk detaches it as unusedN; deleting unusedN destroys it.
	e.mustOK(e.do("PUT", vm+"/config", a, url.Values{"delete": {"scsi1"}}))
	cfg = e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	if cfg["scsi1"] != nil || cfg["unused0"] != "local-lvm:vm-105-disk-1" {
		t.Fatalf("after detaching: scsi1=%v unused0=%v", cfg["scsi1"], cfg["unused0"])
	}
	hasVol := func() bool {
		for _, v := range e.mustOK(e.do("GET", "/nodes/pve1/storage/local-lvm/content", a, url.Values{"vmid": {"105"}})).dataList(t) {
			if v["volid"] == "local-lvm:vm-105-disk-1" {
				return true
			}
		}
		return false
	}
	if !hasVol() {
		t.Fatal("detached volume missing from storage")
	}
	e.mustOK(e.do("PUT", vm+"/config", a, url.Values{"delete": {"unused0"}}))
	if hasVol() {
		t.Fatal("unused volume not destroyed")
	}

	// Async POST variant returns a qmconfig task.
	upid := e.mustOK(e.do("POST", vm+"/config", a, url.Values{"memory": {"6144"}})).data().(string)
	if !strings.Contains(upid, ":qmconfig:105:") {
		t.Fatalf("POST config UPID: %s", upid)
	}
}

func TestPendingChangesOnRunningGuest(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/101" // running

	e.mustOK(e.do("PUT", vm+"/config", a, url.Values{"cores": {"8"}, "name": {"web01-new"}, "delete": {"numa"}}))
	cfg := e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	cur := e.mustOK(e.do("GET", vm+"/config", a, url.Values{"current": {"1"}})).dataMap(t)
	if cfg["cores"] != float64(8) || cur["cores"] != float64(4) {
		t.Fatalf("pending cores: effective=%v current=%v", cfg["cores"], cur["cores"])
	}
	if cur["name"] != "web01-new" {
		t.Fatalf("name must apply immediately: %v", cur["name"])
	}
	if cfg["numa"] != nil || cur["numa"] == nil {
		t.Fatalf("pending delete numa: effective=%v current=%v", cfg["numa"], cur["numa"])
	}
	pend := map[string]map[string]any{}
	for _, p := range e.mustOK(e.do("GET", vm+"/pending", a, nil)).dataList(t) {
		pend[p["key"].(string)] = p
	}
	if pend["cores"]["pending"] != float64(8) || pend["cores"]["value"] != float64(4) || pend["numa"]["delete"] != float64(1) {
		t.Fatalf("pending list: cores=%v numa=%v", pend["cores"], pend["numa"])
	}
	// revert drops a pending change.
	e.mustOK(e.do("PUT", vm+"/config", a, url.Values{"revert": {"numa"}}))
	if c := e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t); c["numa"] == nil {
		t.Fatal("revert did not restore numa")
	}
	// A stop+start applies pending changes.
	e.mustOK(e.do("POST", vm+"/status/stop", a, url.Values{}))
	e.clock.Advance(5 * time.Second)
	e.mustOK(e.do("POST", vm+"/status/start", a, url.Values{}))
	e.clock.Advance(5 * time.Second)
	if p := e.mustOK(e.do("GET", vm+"/pending", a, nil)).dataList(t); func() bool {
		for _, x := range p {
			if x["pending"] != nil || x["delete"] != nil {
				return true
			}
		}
		return false
	}() {
		t.Fatalf("pending left after restart: %v", p)
	}
	if c := e.mustOK(e.do("GET", vm+"/config", a, url.Values{"current": {"1"}})).dataMap(t); c["cores"] != float64(8) {
		t.Fatalf("cores after restart: %v", c["cores"])
	}

	// LXC config update.
	ct := "/nodes/pve2/lxc/201"
	e.mustOK(e.do("PUT", ct+"/config", a, url.Values{"memory": {"2048"}, "delete": {"mp0"}}))
	c := e.mustOK(e.do("GET", ct+"/config", a, nil)).dataMap(t)
	if c["memory"] != float64(2048) || c["mp0"] != nil || c["unused0"] == nil {
		t.Fatalf("lxc after update: memory=%v mp0=%v unused0=%v", c["memory"], c["mp0"], c["unused0"])
	}
	if r := e.do("PUT", ct+"/config", a, url.Values{"unprivileged": {"0"}}); r.code != 400 {
		t.Fatalf("read-only lxc option: %s", r.status)
	}
}

func TestListsAndMetrics(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	res := e.mustOK(e.do("GET", "/cluster/resources", a, nil)).dataList(t)
	types := map[string]int{}
	for _, r := range res {
		types[r["type"].(string)]++
		if r["id"] == "qemu/101" {
			if r["hastate"] != "started" || r["pool"] != "prod" || r["tags"] != "prod;web" || num64(r["cpu"]) <= 0 {
				t.Fatalf("qemu/101 resource: %v", r)
			}
		}
	}
	for _, typ := range []string{"node", "qemu", "lxc", "storage", "pool", "network"} {
		if types[typ] == 0 {
			t.Fatalf("no %s in resources: %v", typ, types)
		}
	}
	if n := len(e.mustOK(e.do("GET", "/cluster/resources", a, url.Values{"type": {"vm"}})).dataList(t)); n != types["qemu"]+types["lxc"] {
		t.Fatalf("type=vm filter: %d", n)
	}
	if id := e.mustOK(e.do("GET", "/cluster/nextid", a, nil)).data(); id != "108" {
		t.Fatalf("nextid: %v", id)
	}
	if r := e.do("GET", "/cluster/nextid", a, url.Values{"vmid": {"101"}}); r.code != 400 {
		t.Fatalf("nextid taken: %s", r.status)
	}
	for _, tf := range []string{"hour", "day", "week", "month", "year"} {
		rows := e.mustOK(e.do("GET", "/nodes/pve1/rrddata", a, url.Values{"timeframe": {tf}, "cf": {"MAX"}})).dataList(t)
		if len(rows) != rrdPoints || rows[len(rows)-1]["cpu"] == nil {
			t.Fatalf("rrd %s: %d rows", tf, len(rows))
		}
	}
	if r := e.do("GET", "/nodes/pve1/rrddata", a, url.Values{"timeframe": {"fortnight"}}); r.code != 400 {
		t.Fatalf("bad timeframe: %s", r.status)
	}
	rows := e.mustOK(e.do("GET", "/nodes/pve1/qemu/101/rrddata", a, url.Values{"timeframe": {"hour"}})).dataList(t)
	if rows[0]["maxmem"] != float64(8<<30) {
		t.Fatalf("guest rrd: %v", rows[0])
	}
	st := e.mustOK(e.do("GET", "/nodes/pve1/storage/ceph-vm/status", a, nil)).dataMap(t)
	if st["shared"] != float64(1) || num64(st["used"]) <= 0 || num64(st["avail"]) <= 0 {
		t.Fatalf("storage status: %v", st)
	}
	content := e.mustOK(e.do("GET", "/nodes/pve1/storage/nas-backup/content", a, url.Values{"content": {"backup"}})).dataList(t)
	if len(content) == 0 || content[0]["subtype"] == nil {
		t.Fatalf("backup content: %v", content)
	}
	ha := e.mustOK(e.do("GET", "/cluster/ha/status/current", a, nil)).dataList(t)
	if ha[0]["type"] != "quorum" || len(ha) < 8 {
		t.Fatalf("ha status: %v", ha)
	}
	if n := len(e.mustOK(e.do("GET", "/nodes/pve1/network", a, url.Values{"type": {"any_bridge"}})).dataList(t)); n != 2 {
		t.Fatalf("bridges: %d", n)
	}
	e.mustOK(e.do("GET", "/nodes/pve1/disks/list", a, nil))
	e.mustOK(e.do("GET", "/pools/prod", a, nil))
	e.mustOK(e.do("GET", "/access/acl", a, nil))
	e.mustOK(e.do("GET", "/access/roles", a, nil))
	e.mustOK(e.do("GET", "/access/groups", a, nil))
	ns := e.mustOK(e.do("GET", "/nodes/pve1/status", a, nil)).dataMap(t)
	if !strings.HasPrefix(ns["pveversion"].(string), "pve-manager/9.3") {
		t.Fatalf("pveversion: %v", ns["pveversion"])
	}
}

func TestScenarios(t *testing.T) {
	e := newEnv(t, Options{Scenario: "single"})
	a := e.login("root@pam", RootPassword)
	cs := e.mustOK(e.do("GET", "/cluster/status", a, nil)).dataList(t)
	if len(cs) != 1 || cs[0]["type"] != "node" || cs[0]["name"] != "edge1" {
		t.Fatalf("single cluster status: %v", cs)
	}
	r := e.mustOK(e.do("POST", "/access/ticket", nil, url.Values{"username": {"root@pam"}, "password": {RootPassword}}))
	if _, ok := r.dataMap(t)["clustername"]; ok {
		t.Fatal("standalone node reports a cluster name")
	}

	big := newEnv(t, Options{Scenario: "big"})
	if big.srv.GuestCount() != 1500 {
		t.Fatalf("big guests: %d", big.srv.GuestCount())
	}
	ba := big.login("root@pam", RootPassword)
	start := time.Now()
	res := big.mustOK(big.do("GET", "/cluster/resources", ba, nil)).dataList(t)
	if len(res) < 1500 {
		t.Fatalf("big resources: %d", len(res))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("big /cluster/resources too slow: %v", d)
	}

	if _, err := New(Options{Scenario: "nope"}); err == nil {
		t.Fatal("unknown scenario accepted")
	}
	if _, err := New(Options{Version: "7.4"}); err == nil {
		t.Fatal("unknown version accepted")
	}
}

func TestGuestAddresses(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	r := e.mustOK(e.do("GET", "/nodes/pve1/qemu/101/agent/network-get-interfaces", a, nil)).dataMap(t)
	ifs := r["result"].([]any)
	if len(ifs) != 2 || ifs[1].(map[string]any)["name"] != "eth0" {
		t.Fatalf("agent interfaces: %v", r)
	}
	if got := e.do("GET", "/nodes/pve1/qemu/105/agent/network-get-interfaces", a, nil); got.code != 500 {
		t.Fatalf("stopped VM: %s", got.status)
	}
	cts := e.mustOK(e.do("GET", "/nodes/pve1/lxc/200/interfaces", a, nil)).dataList(t)
	if len(cts) != 2 {
		t.Fatalf("ct interfaces: %v", cts)
	}
}

func TestStopOverrulesShutdown(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve3/qemu/106" // ignores ACPI: its shutdown waits until the timeout
	sd := e.mustOK(e.do("POST", vm+"/status/shutdown", a, url.Values{})).data().(string)

	blocked := e.mustOK(e.do("POST", vm+"/status/stop", a, url.Values{})).data().(string)
	e.clock.Advance(500 * time.Millisecond)
	if st, _ := e.taskStatus(a, sd); st != "running" {
		t.Fatalf("shutdown task %s", st)
	}
	upid := e.mustOK(e.do("POST", vm+"/status/stop", a, url.Values{"overrule-shutdown": {"1"}})).data().(string)
	if _, exit := e.taskStatus(a, sd); exit != "interrupted by signal" {
		t.Fatalf("shutdown exit %q", exit)
	}
	e.clock.Advance(11 * time.Second)
	if _, exit := e.taskStatus(a, upid); exit != "OK" {
		t.Fatalf("stop exit %q", exit)
	}
	if _, exit := e.taskStatus(a, blocked); !strings.Contains(exit, "got timeout") {
		t.Fatalf("stop without overrule: %q", exit)
	}
	if s := guestStatus(t, e, a, vm); s["status"] != "stopped" {
		t.Fatalf("status %v", s["status"])
	}
}

func TestEFICertificates(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	// new disks with pre-enrolled keys get the 2023 certificates
	e.mustOK(e.do("PUT", "/nodes/pve1/qemu/105/config", a, url.Values{"efidisk0": {"local-lvm:1,efitype=4m,pre-enrolled-keys=1"}}))
	cfg := e.mustOK(e.do("GET", "/nodes/pve1/qemu/105/config", a, nil)).dataMap(t)
	if !strings.Contains(cfg["efidisk0"].(string), "ms-cert=2023k") {
		t.Fatalf("new EFI disk: %v", cfg["efidisk0"])
	}
	// VM 104's older disk: the start warns
	e.mustOK(e.do("POST", "/nodes/pve3/qemu/104/status/stop", a, nil))
	e.clock.Advance(2 * time.Second)
	upid := e.mustOK(e.do("POST", "/nodes/pve3/qemu/104/status/start", a, nil)).data().(string)
	e.clock.Advance(3 * time.Second)
	st := e.mustOK(e.do("GET", "/nodes/pve3/tasks/"+url.PathEscape(upid)+"/status", a, nil)).dataMap(t)
	if st["exitstatus"] != "WARNINGS: 1" {
		t.Fatalf("start with old EFI certificates: %v", st)
	}
	// raising the marker through the async config call enrolls them
	e.mustOK(e.do("POST", "/nodes/pve3/qemu/104/status/stop", a, nil))
	e.clock.Advance(2 * time.Second)
	cfg = e.mustOK(e.do("GET", "/nodes/pve3/qemu/104/config", a, nil)).dataMap(t)
	v := strings.Replace(cfg["efidisk0"].(string), "ms-cert=2011", "ms-cert=2023k", 1)
	upid = e.mustOK(e.do("POST", "/nodes/pve3/qemu/104/config", a, url.Values{"efidisk0": {v}})).data().(string)
	e.clock.Advance(time.Second)
	log := e.mustOK(e.do("GET", "/nodes/pve3/tasks/"+url.PathEscape(upid)+"/log", a, nil)).raw
	if !strings.Contains(log, "enrolling Microsoft UEFI CA 2023") {
		t.Fatalf("enroll log: %s", log)
	}
}

func TestLocalhostNode(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	a := e.mustOK(e.do("GET", "/nodes/localhost/subscription", root, nil)).dataMap(t)
	b := e.mustOK(e.do("GET", "/nodes/pve1/subscription", root, nil)).dataMap(t)
	if a["status"] != b["status"] {
		t.Fatalf("localhost is not the first node: %v / %v", a, b)
	}
}
