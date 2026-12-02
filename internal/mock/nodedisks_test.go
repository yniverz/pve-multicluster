package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNodeDiskList(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve2/disks"
	by := func(l []map[string]any) map[string]map[string]any {
		m := map[string]map[string]any{}
		for _, x := range l {
			m[x["devpath"].(string)] = x
		}
		return m
	}
	l := by(e.mustOK(e.do("GET", N+"/list", a, nil)).dataList(t))
	if l["/dev/nvme0n1"]["used"] != "BIOS boot" || l["/dev/nvme0n1p1"] != nil || l["/dev/sdb"]["used"] != nil {
		t.Fatalf("list %v", l)
	}
	if l["/dev/sda"]["osdid"] != "1" || l["/dev/sdb"]["osdid"] != float64(-1) || l["/dev/sdb"]["wearout"] != "N/A" {
		t.Fatalf("osd %v %v", l["/dev/sda"], l["/dev/sdb"])
	}
	p := by(e.mustOK(e.do("GET", N+"/list?include-partitions=1", a, nil)).dataList(t))
	if p["/dev/nvme0n1"]["used"] != "partitions" || p["/dev/nvme0n1p3"]["parent"] != "/dev/nvme0n1" || p["/dev/sdd1"]["mounted"] != float64(1) {
		t.Fatalf("partitions %v", p)
	}
	if u := e.mustOK(e.do("GET", N+"/list?type=unused", a, nil)).dataList(t); len(u) != 2 {
		t.Fatalf("unused %v", u)
	}
	if s := e.mustOK(e.do("GET", N+"/smart?disk=/dev/sdb", a, nil)).dataMap(t); s["type"] != "ata" || len(s["attributes"].([]any)) == 0 {
		t.Fatalf("smart %v", s)
	}
	if s := e.mustOK(e.do("GET", N+"/smart?disk=/dev/nvme1n1", a, nil)).dataMap(t); s["type"] != "text" {
		t.Fatalf("smart nvme %v", s)
	}
	if r := e.do("GET", N+"/smart?disk=/dev/nope", a, nil); r.code != 500 || !strings.Contains(r.raw, "not a valid block device") {
		t.Fatalf("smart nope %d", r.code)
	}
	// GPT on an unused disk; in use is refused
	if r := e.do("POST", N+"/initgpt", a, url.Values{"disk": {"/dev/sda"}}); r.code != 500 || !strings.Contains(r.raw, "already in use") {
		t.Fatalf("initgpt used %d %s", r.code, r.raw)
	}
	upid := e.mustOK(e.do("POST", N+"/initgpt", a, url.Values{"disk": {"/dev/sdb"}})).data().(string)
	e.clock.Advance(2 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "OK" {
		t.Fatal(ex)
	}
	// wipe: root@pam with a ticket only
	tok := &auth{token: CITokenID + "=" + CITokenSecret}
	if r := e.do("PUT", N+"/wipedisk", tok, url.Values{"disk": {"/dev/sdb"}}); r.code != 403 {
		t.Fatalf("wipe token %d", r.code)
	}
	if r := e.do("PUT", N+"/wipedisk", a, url.Values{"disk": {"/dev/sda"}}); r.code != 500 || !strings.Contains(r.raw, "still in use") {
		t.Fatalf("wipe osd %d %s", r.code, r.raw)
	}
	upid = e.mustOK(e.do("PUT", N+"/wipedisk", a, url.Values{"disk": {"/dev/sdb"}})).data().(string)
	e.clock.Advance(2 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "OK" {
		t.Fatal(ex)
	}
}

func TestNodeDiskPools(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	N := "/nodes/pve2/disks"
	run := func(method, path string, form url.Values) string {
		t.Helper()
		upid := e.mustOK(e.do(method, path, a, form)).data().(string)
		e.clock.Advance(3 * time.Second)
		_, ex := e.taskStatus(a, upid)
		return ex
	}
	// ZFS mirror over both HDDs, with a storage for this node
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"name": {"tank"}, "raidlevel": {"mirror"}, "devices": {"/dev/sdb"}}, "mirror needs at least 2 disks"},
		{url.Values{"name": {"tank"}, "raidlevel": {"draid"}, "devices": {"/dev/sdb,/dev/sdc"}, "draid-config": {"data=2,spares=1"}}, "needs at least 4 disks"},
		{url.Values{"name": {"tank"}, "raidlevel": {"mirror"}, "devices": {"/dev/sdb,/dev/sda"}}, "'/dev/sda' is already in use"},
		{url.Values{"name": {"1tank"}, "raidlevel": {"mirror"}, "devices": {"/dev/sdb,/dev/sdc"}}, "illegal characters"},
	} {
		if r := e.do("POST", N+"/zfs", a, c.form); r.code < 400 || !strings.Contains(r.raw, c.want) {
			t.Fatalf("%v: %d %s", c.form, r.code, r.raw)
		}
	}
	if ex := run("POST", N+"/zfs", url.Values{"name": {"tank"}, "raidlevel": {"mirror"}, "devices": {"/dev/sdb,/dev/sdc"},
		"compression": {"zstd"}, "add_storage": {"1"}}); ex != "OK" {
		t.Fatal(ex)
	}
	d := e.mustOK(e.do("GET", N+"/zfs/tank", a, nil)).dataMap(t)
	vdev := d["children"].([]any)[0].(map[string]any)["children"].([]any)[0].(map[string]any)
	if vdev["name"] != "mirror-0" || len(vdev["children"].([]any)) != 2 {
		t.Fatalf("detail %v", d)
	}
	if st := e.srv.storageByID("tank"); st == nil || len(st.Nodes) != 1 || st.Nodes[0] != "pve2" {
		t.Fatalf("storage %v", st)
	}
	if r := e.do("GET", N+"/zfs/nope", a, nil); r.code != 500 || !strings.Contains(r.raw, "zpool status -P nope") {
		t.Fatalf("detail nope %d", r.code)
	}
	if ex := run("DELETE", N+"/zfs/rpool", nil); !strings.Contains(ex, "busy") {
		t.Fatal(ex)
	}
	if ex := run("DELETE", N+"/zfs/tank?cleanup-config=1&cleanup-disks=1", nil); ex != "OK" || e.srv.storageByID("tank") != nil {
		t.Fatalf("destroy %s", ex)
	}
	if ex := run("DELETE", N+"/zfs/tank", nil); ex != "command 'zpool destroy tank' failed: exit code 1" {
		t.Fatal(ex)
	}
	// LVM-thin, LVM and a directory on the freed disks
	if ex := run("POST", N+"/lvmthin", url.Values{"name": {"fast"}, "device": {"/dev/sdb"}, "add_storage": {"1"}}); ex != "OK" {
		t.Fatal(ex)
	}
	if th := e.mustOK(e.do("GET", N+"/lvmthin", a, nil)).dataList(t); len(th) != 2 || th[1]["vg"] != "fast" {
		t.Fatalf("thin %v", th)
	}
	if ex := run("DELETE", N+"/lvmthin/fast?volume-group=fast&cleanup-config=1&cleanup-disks=1", nil); ex != "OK" || e.srv.storageByID("fast") != nil {
		t.Fatalf("thin remove %s", ex)
	}
	if ex := run("DELETE", N+"/lvmthin/data?volume-group=nope", nil); ex != "no such thin pool nope/data" {
		t.Fatal(ex)
	}
	if ex := run("POST", N+"/lvm", url.Values{"name": {"vg2"}, "device": {"/dev/sdb"}}); ex != "OK" {
		t.Fatal(ex)
	}
	vgs := e.mustOK(e.do("GET", N+"/lvm", a, nil)).dataMap(t)["children"].([]any)
	if last := vgs[len(vgs)-1].(map[string]any); last["name"] != "san-vg" && last["name"] != "vg2" {
		t.Fatalf("vgs %v", vgs)
	}
	if ex := run("DELETE", N+"/lvm/pve", nil); !strings.Contains(ex, "thin pool 'data'") {
		t.Fatal(ex)
	}
	if ex := run("DELETE", N+"/lvm/vg2?cleanup-disks=1", nil); ex != "OK" {
		t.Fatal(ex)
	}
	if ex := run("DELETE", N+"/lvm/vg2", nil); ex != "no such volume group 'vg2'" {
		t.Fatal(ex)
	}
	if ex := run("POST", N+"/directory", url.Values{"name": {"backup2"}, "device": {"/dev/sdc"}, "filesystem": {"xfs"}, "add_storage": {"1"}}); ex != "OK" {
		t.Fatal(ex)
	}
	dirs := e.mustOK(e.do("GET", N+"/directory", a, nil)).dataList(t)
	if len(dirs) != 2 || dirs[1]["path"] != "/mnt/pve/backup2" || dirs[1]["type"] != "xfs" || dirs[1]["device"] != "/dev/sdc1" {
		t.Fatalf("dirs %v", dirs)
	}
	if ex := run("DELETE", N+"/directory/backup2?cleanup-config=1&cleanup-disks=1", nil); ex != "OK" || e.srv.storageByID("backup2") != nil {
		t.Fatalf("dir remove %s", ex)
	}
	if ex := run("DELETE", N+"/directory/nope", nil); ex != "command 'systemctl stop mnt-pve-nope.mount' failed: exit code 5" {
		t.Fatal(ex)
	}
	if u := e.mustOK(e.do("GET", N+"/list?type=unused", a, nil)).dataList(t); len(u) != 2 {
		t.Fatalf("disks not freed %v", u)
	}
}
