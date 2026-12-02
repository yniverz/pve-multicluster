package mock

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (e *testEnv) backupOf(a *auth, node, store string, vmid string) []map[string]any {
	e.t.Helper()
	return e.mustOK(e.do("GET", "/nodes/"+node+"/storage/"+store+"/content", a,
		url.Values{"content": {"backup"}, "vmid": {vmid}})).dataList(e.t)
}

func TestVzdumpAndExtractConfig(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)

	// refused targets
	if r := e.do("POST", "/nodes/pve1/vzdump", root, url.Values{"vmid": {"105"}, "storage": {"local-lvm"}}); r.code != 500 || !strings.Contains(r.raw, "does not support backups") {
		t.Fatalf("no backup content: %s", r.raw)
	}
	if r := e.do("POST", "/nodes/pve1/vzdump", root, url.Values{"storage": {"nas-backup"}}); r.code != 400 {
		t.Fatalf("no selection: %s", r.raw)
	}

	before := len(e.backupOf(root, "pve1", "nas-backup", "105"))
	up := e.mustOK(e.do("POST", "/nodes/pve1/vzdump", root, url.Values{"vmid": {"105"}, "storage": {"nas-backup"},
		"compress": {"zstd"}, "notes-template": {"{{guestname}} on {{node}} ({{vmid}}) {{cluster}}"}, "protected": {"1"}})).data().(string)
	if !strings.Contains(up, ":vzdump:105:") {
		t.Fatalf("upid %s", up)
	}
	exit, log := e.finish(root, up)
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "backup mode: stop") {
		t.Fatalf("vzdump: %s %v", exit, log)
	}
	list := e.backupOf(root, "pve1", "nas-backup", "105")
	if len(list) != before+1 {
		t.Fatalf("backups %d -> %d", before, len(list))
	}
	var nb map[string]any
	for _, b := range list {
		if b["protected"] != nil {
			nb = b
		}
	}
	if nb == nil || nb["format"] != "vma.zst" || nb["subtype"] != "qemu" ||
		!strings.Contains(nb["volid"].(string), "vzdump-qemu-105-") {
		t.Fatalf("new backup %v", nb)
	}
	if !strings.Contains(nb["notes"].(string), "on pve1 (105) lab") {
		t.Fatalf("notes %v", nb["notes"])
	}

	// the config stored in the backup
	cfg := e.mustOK(e.do("GET", "/nodes/pve1/vzdump/extractconfig", root, url.Values{"volume": {nb["volid"].(string)}})).data().(string)
	if !strings.Contains(cfg, "scsi0: ") || !strings.Contains(cfg, "#qmdump#map:scsi0:drive-scsi0:") {
		t.Fatalf("extractconfig %q", cfg)
	}

	// multi-line notes: lists show the first line, the volume all of it
	path := "/nodes/pve1/storage/nas-backup/content/" + url.PathEscape(nb["volid"].(string))
	e.mustOK(e.do("PUT", path, root, url.Values{"notes": {"line1\nline2"}}))
	for _, b := range e.backupOf(root, "pve1", "nas-backup", "105") {
		if b["volid"] == nb["volid"] && b["notes"] != "line1" {
			t.Fatalf("list notes %v", b["notes"])
		}
	}
	if n := e.mustOK(e.do("GET", path, root, nil)).dataMap(t)["notes"]; n != "line1\nline2" {
		t.Fatalf("volume notes %v", n)
	}

	// defaults carry the storage's retention
	d := e.mustOK(e.do("GET", "/nodes/pve1/vzdump/defaults", root, url.Values{"storage": {"nas-backup"}})).dataMap(t)
	if d["prune-backups"] != "keep-daily=7,keep-weekly=4,keep-monthly=3" || d["mode"] != "snapshot" {
		t.Fatalf("defaults %v", d)
	}
}

func TestPrune(t *testing.T) {
	day := func(d int, h int) int64 {
		return time.Date(2026, 11, 20-d, h, 0, 0, 0, time.UTC).Unix()
	}
	var g []*volume
	for d := 0; d < 6; d++ {
		for _, h := range []int{2, 14} {
			g = append(g, &volume{VolID: "s:backup/" + time.Unix(day(d, h), 0).UTC().Format("2006-01-02T15"), CTime: day(d, h)})
		}
	}
	g[3].Protect = true // day 1, 14:00
	marks := map[string]string{}
	for _, m := range pruneMarks(g, parseRetention("keep-last=1,keep-daily=3")) {
		marks[m.v.VolID] = m.mark
	}
	want := map[string]string{
		"s:backup/2026-11-20T14": "keep",      // last
		"s:backup/2026-11-20T02": "remove",    // same day as the kept "last"
		"s:backup/2026-11-19T14": "protected", // never removed, not counted
		"s:backup/2026-11-19T02": "keep",      // daily 1
		"s:backup/2026-11-18T14": "keep",      // daily 2
		"s:backup/2026-11-18T02": "remove",
		"s:backup/2026-11-17T14": "keep", // daily 3
		"s:backup/2026-11-15T02": "remove",
	}
	for k, v := range want {
		if marks[k] != v {
			t.Errorf("%s: %s, want %s", k, marks[k], v)
		}
	}
	if m := pruneMarks(g, parseRetention("keep-all=1")); m[len(m)-1].mark != "keep" {
		t.Fatalf("keep-all %v", m)
	}

	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	sim := e.mustOK(e.do("GET", "/nodes/pve1/storage/nas-backup/prunebackups", root, url.Values{
		"prune-backups": {"keep-last=1"}, "vmid": {"101"}, "type": {"qemu"}})).dataList(t)
	if len(sim) != 3 || sim[0]["mark"] != "keep" || sim[1]["mark"] != "remove" {
		t.Fatalf("simulation %v", sim)
	}
	// local has no retention configured
	if r := e.do("GET", "/nodes/pve1/storage/local/prunebackups", root, nil); r.code != 500 || !strings.Contains(r.raw, "no prune-backups options configured for storage 'local'") {
		t.Fatalf("no options: %s", r.raw)
	}
	up := e.mustOK(e.do("DELETE", "/nodes/pve1/storage/nas-backup/prunebackups", root, url.Values{
		"prune-backups": {"keep-last=1"}, "vmid": {"101"}, "type": {"qemu"}})).data().(string)
	if !strings.Contains(up, ":prunebackups:101@nas-backup:") {
		t.Fatalf("upid %s", up)
	}
	if exit, _ := e.finish(root, up); exit != "OK" {
		t.Fatal(exit)
	}
	if n := len(e.backupOf(root, "pve1", "nas-backup", "101")); n != 1 {
		t.Fatalf("after prune %d", n)
	}
	up = e.mustOK(e.do("DELETE", "/nodes/pve1/storage/local/prunebackups", root, url.Values{"vmid": {"101"}})).data().(string)
	if exit, _ := e.finish(root, up); !strings.Contains(exit, "no prune-backups options") {
		t.Fatalf("task error %s", exit)
	}
}

func TestRestore(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)

	// back up the stopped CT 203 to local (pve1)
	up := e.mustOK(e.do("POST", "/nodes/pve1/vzdump", root, url.Values{"vmid": {"203"}, "storage": {"local"}, "compress": {"zstd"}})).data().(string)
	if exit, _ := e.finish(root, up); exit != "OK" {
		t.Fatal(exit)
	}
	arch := e.backupOf(root, "pve1", "local", "203")[0]["volid"].(string)
	if !strings.HasSuffix(arch, ".tar.zst") {
		t.Fatalf("archive %s", arch)
	}

	// CT restore needs a storage for container directories (the default is 'local')
	r := e.do("POST", "/nodes/pve1/lxc", root, url.Values{"vmid": {"9203"}, "ostemplate": {arch}, "restore": {"1"}})
	if r.code != 400 || !strings.Contains(r.errors()["storage"].(string), "does not support container directories") {
		t.Fatalf("storage: %s", r.raw)
	}
	up = e.mustOK(e.do("POST", "/nodes/pve1/lxc", root, url.Values{"vmid": {"9203"}, "ostemplate": {arch}, "restore": {"1"},
		"storage": {"local-lvm"}, "unique": {"1"}, "hostname": {"renamed"}, "memory": {"768"}})).data().(string)
	if !strings.Contains(up, ":vzrestore:9203:") {
		t.Fatalf("upid %s", up)
	}
	if exit, _ := e.finish(root, up); exit != "OK" {
		t.Fatal(exit)
	}
	c := e.mustOK(e.do("GET", "/nodes/pve1/lxc/9203/config", root, nil)).dataMap(t)
	if c["hostname"] != "renamed" || num64(c["memory"]) != 768 || !strings.HasPrefix(c["rootfs"].(string), "local-lvm:vm-9203-disk-") {
		t.Fatalf("restored config %v", c)
	}
	orig := e.srv.st.guests[203].Config["net0"]
	if strings.Contains(c["net0"].(string), parseProp(orig).get("hwaddr")) {
		t.Fatalf("unique kept the MAC: %v", c["net0"])
	}

	// existing guests: refused without force, protected ones always
	if r := e.do("POST", "/nodes/pve1/lxc", root, url.Values{"vmid": {"203"}, "ostemplate": {arch}, "restore": {"1"}, "storage": {"local-lvm"}}); r.code != 500 || !strings.Contains(r.raw, "CT 203 already exists on node 'pve1'") {
		t.Fatalf("exists: %s", r.raw)
	}
	vmArch := e.backupOf(root, "pve2", "nas-backup", "103")[0]["volid"].(string)
	if r := e.do("POST", "/nodes/pve2/qemu", root, url.Values{"vmid": {"103"}, "archive": {vmArch}, "force": {"1"}}); r.code != 500 || !strings.Contains(r.raw, "protection mode enabled") {
		t.Fatalf("protected: %s", r.raw)
	}

	// identity: a backup of another guest is only restored with allow-identity-mismatch
	e.srv.st.guests[9203].Config["meta"] = "ctime=1,uid=aaaaaaaaaaaaaaaaaaaa"
	e.srv.findVolume(arch).Conf["meta"] = "ctime=1,uid=bbbbbbbbbbbbbbbbbbbb"
	form := url.Values{"vmid": {"9203"}, "ostemplate": {arch}, "restore": {"1"}, "storage": {"local-lvm"}, "force": {"1"}}
	up = e.mustOK(e.do("POST", "/nodes/pve1/lxc", root, form)).data().(string)
	if exit, _ := e.finish(root, up); !strings.Contains(exit, "backup belongs to another guest") {
		t.Fatalf("mismatch: %s", exit)
	}
	form.Set("allow-identity-mismatch", "1")
	up = e.mustOK(e.do("POST", "/nodes/pve1/lxc", root, form)).data().(string)
	if exit, _ := e.finish(root, up); exit != "OK" {
		t.Fatal(exit)
	}
	if m := e.srv.st.guests[9203].Config["meta"]; !strings.Contains(m, "uid=aaaaaaaaaaaaaaaaaaaa") {
		t.Fatalf("uid not kept: %s", m)
	}

	// VMs: disks go back to their original storage when none is given; live restore needs PBS
	up = e.mustOK(e.do("POST", "/nodes/pve2/qemu", root, url.Values{"vmid": {"9103"}, "archive": {vmArch}, "live-restore": {"1"}})).data().(string)
	if exit, _ := e.finish(root, up); !strings.Contains(exit, "only compatible with backup images from a Proxmox Backup Server") {
		t.Fatalf("live: %s", exit)
	}
	up = e.mustOK(e.do("POST", "/nodes/pve2/qemu", root, url.Values{"vmid": {"9103"}, "archive": {vmArch}, "name": {"copy"}, "cores": {"2"}})).data().(string)
	if !strings.Contains(up, ":qmrestore:9103:") {
		t.Fatalf("upid %s", up)
	}
	if exit, _ := e.finish(root, up); exit != "OK" {
		t.Fatal(exit)
	}
	vc := e.mustOK(e.do("GET", "/nodes/pve2/qemu/9103/config", root, nil)).dataMap(t)
	if vc["name"] != "copy" || !strings.HasPrefix(vc["scsi0"].(string), "ceph-vm:vm-9103-disk-") {
		t.Fatalf("vm config %v", vc)
	}
}

func TestFileRestoreAndIdentity(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	list := e.backupOf(root, "pve1", "pbs-store", "200")
	if len(list) != 4 || list[0]["format"] != "pbs-ct" || list[0]["encrypted"] == nil {
		t.Fatalf("pbs backups %v", list)
	}
	if v, _ := list[0]["verification"].(map[string]any); v["state"] != "ok" {
		t.Fatalf("verification %v", list[0])
	}
	vol := list[0]["volid"].(string)
	ls := func(p string) []map[string]any {
		return e.mustOK(e.do("GET", "/nodes/pve1/storage/pbs-store/file-restore/list", root,
			url.Values{"volume": {vol}, "filepath": {p}})).dataList(t)
	}
	top := ls("/")
	if len(top) != 1 || top[0]["text"] != "root.pxar.didx" || top[0]["type"] != "v" {
		t.Fatalf("top %v", top)
	}
	dirs := ls(top[0]["filepath"].(string))
	var etc string
	for _, d := range dirs {
		if d["text"] == "etc" {
			etc = d["filepath"].(string)
		}
	}
	files := ls(etc)
	var host map[string]any
	for _, f := range files {
		if f["text"] == "hostname" {
			host = f
		}
	}
	if host == nil || host["leaf"] != true || host["type"] != "f" || num64(host["size"]) == 0 {
		t.Fatalf("etc %v", files)
	}
	get := func(q url.Values) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", e.hs.URL+"/api2/json/nodes/pve1/storage/pbs-store/file-restore/download?"+q.Encode(), nil)
		req.AddCookie(&http.Cookie{Name: "PVEAuthCookie", Value: url.QueryEscape(root.ticket)})
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}
	res, body := get(url.Values{"volume": {vol}, "filepath": {host["filepath"].(string)}})
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Disposition"), `filename="hostname"`) || len(body) == 0 {
		t.Fatalf("file download %d %v %q", res.StatusCode, res.Header, body)
	}
	res, body = get(url.Values{"volume": {vol}, "filepath": {etc}})
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil || !strings.Contains(res.Header.Get("Content-Disposition"), "etc.zip") || len(zr.File) < 3 {
		t.Fatalf("zip %v %v", err, res.Header)
	}
	res, _ = get(url.Values{"volume": {vol}, "filepath": {etc}, "tar": {"1"}})
	if !strings.Contains(res.Header.Get("Content-Disposition"), "etc.tar.zst") {
		t.Fatalf("tar %v", res.Header)
	}

	// VMs list their disks, then partitions
	vm := e.backupOf(root, "pve2", "pbs-store", "102")[0]["volid"].(string)
	vol = vm
	if top := ls("/"); len(top) == 0 || !strings.HasPrefix(top[0]["text"].(string), "drive-") {
		t.Fatalf("vm top %v", top)
	}
	if r := e.do("GET", "/nodes/pve1/storage/pbs-store/file-restore/list", root, url.Values{"volume": {vm},
		"filepath": {base64.StdEncoding.EncodeToString([]byte("/nope"))}}); r.code != 500 {
		t.Fatalf("missing path: %s", r.raw)
	}
	// only PBS
	nas := e.backupOf(root, "pve1", "nas-backup", "101")[0]["volid"].(string)
	if r := e.do("GET", "/nodes/pve1/storage/nas-backup/file-restore/list", root, url.Values{"volume": {nas}, "filepath": {"/"}}); r.code != 500 {
		t.Fatalf("non-PBS: %s", r.raw)
	}

	id := e.mustOK(e.do("GET", "/nodes/pve1/storage/pbs-store/identity", root, nil)).dataMap(t)
	if id["type"] != "pbs" || id["id"] == "" {
		t.Fatalf("identity %v", id)
	}
	if r := e.do("GET", "/nodes/pve1/storage/local/identity", root, nil); r.code != 500 || !strings.Contains(r.raw, "get_identity not implemented") {
		t.Fatalf("identity local: %s", r.raw)
	}
}
