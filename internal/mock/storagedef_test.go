package mock

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestStorageDefinitions(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)

	e.mustOK(e.do("POST", "/storage", root, url.Values{"storage": {"scratch"}, "type": {"dir"}, "path": {"/srv/scratch"},
		"content": {"iso,backup"}, "nodes": {"pve1,pve2"}, "prune-backups": {"keep-last=3"}}))
	got := e.mustOK(e.do("GET", "/storage/scratch", root, nil)).dataMap(t)
	if got["path"] != "/srv/scratch" || got["nodes"] != "pve1,pve2" || got["prune-backups"] != "keep-last=3" {
		t.Fatalf("created: %v", got)
	}
	if r := e.do("POST", "/storage", root, url.Values{"storage": {"scratch"}, "type": {"dir"}, "path": {"/x"}}); r.code != 500 || !strings.Contains(r.status, "already defined") {
		t.Fatalf("duplicate: %s", r.status)
	}
	if r := e.do("POST", "/storage", root, url.Values{"storage": {"n1"}, "type": {"nfs"}, "server": {"x"}}); r.code != 400 || r.errors()["export"] == nil {
		t.Fatalf("required: %s", r.raw)
	}
	if r := e.do("POST", "/storage", root, url.Values{"storage": {"n1"}, "type": {"dir"}, "path": {"/x"}, "content": {"backup,vm-vol,pbs"}}); r.code != 400 {
		t.Fatalf("content: %s", r.raw)
	}

	// edit: digest, fixed parameters, delete
	dg := got["digest"].(string)
	if r := e.do("PUT", "/storage/scratch", root, url.Values{"path": {"/y"}}); r.code != 400 {
		t.Fatalf("fixed: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/storage/scratch", root, url.Values{"digest": {dg}, "delete": {"nodes,prune-backups"}, "disable": {"1"}}))
	got = e.mustOK(e.do("GET", "/storage/scratch", root, nil)).dataMap(t)
	if got["nodes"] != nil || got["prune-backups"] != nil || got["disable"] != float64(1) {
		t.Fatalf("edited: %v", got)
	}
	if r := e.do("PUT", "/storage/scratch", root, url.Values{"digest": {dg}, "disable": {"0"}}); r.code != 500 || !strings.Contains(r.status, "modified configuration") {
		t.Fatalf("digest: %s", r.status)
	}
	e.mustOK(e.do("DELETE", "/storage/scratch", root, nil))
	if r := e.do("GET", "/storage/scratch", root, nil); r.code != 500 {
		t.Fatal("still defined")
	}

	// network storage check on create, PBS fingerprint and key
	if r := e.do("POST", "/storage", root, url.Values{"storage": {"n1"}, "type": {"nfs"}, "server": {"nas.invalid"}, "export": {"/x"}}); r.code != 500 || !strings.Contains(r.status, "not online") {
		t.Fatalf("offline: %s", r.status)
	}
	pbs := url.Values{"storage": {"pbs1"}, "type": {"pbs"}, "server": {"pbs.lab"}, "datastore": {"store1"}, "username": {"root@pam"}, "password": {"secret"}, "encryption-key": {"autogen"}}
	r := e.do("POST", "/storage", root, pbs)
	if r.code != 500 || !strings.Contains(r.status, "not verified") {
		t.Fatalf("fingerprint: %s", r.status)
	}
	pbs.Set("fingerprint", pbsFingerprint("pbs.lab"))
	cfg := e.mustOK(e.do("POST", "/storage", root, pbs)).dataMap(t)["config"].(map[string]any)
	var key map[string]any
	if err := json.Unmarshal([]byte(cfg["encryption-key"].(string)), &key); err != nil || key["fingerprint"] == nil {
		t.Fatalf("key: %v", cfg)
	}
	got = e.mustOK(e.do("GET", "/storage/pbs1", root, nil)).dataMap(t)
	if got["encryption-key"] != key["fingerprint"] || got["password"] != nil || got["shared"] != float64(1) {
		t.Fatalf("pbs stored: %v", got)
	}
	e.mustOK(e.do("DELETE", "/storage/pbs1", root, nil))
}

func TestStorageScansAndPlugins(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	scan := func(p string, q url.Values) resp { return e.do("GET", "/nodes/pve1/scan/"+p, root, q) }
	if l := e.mustOK(scan("nfs", url.Values{"server": {"10.10.0.5"}})).dataList(t); l[0]["path"] != "/mnt/tank/pve" {
		t.Fatalf("nfs %v", l)
	}
	if r := scan("pbs", url.Values{"server": {"pbs.lab"}, "username": {"root@pam"}, "password": {"secret"}}); r.code != 500 || !strings.Contains(r.status, pbsFingerprint("pbs.lab")) {
		t.Fatalf("pbs fingerprint: %s", r.status)
	}
	if l := e.mustOK(scan("pbs", url.Values{"server": {"pbs.lab"}, "username": {"root@pam"}, "password": {"secret"}, "fingerprint": {pbsFingerprint("pbs.lab")}})).dataList(t); l[0]["store"] != "store1" {
		t.Fatalf("pbs %v", l)
	}
	if l := e.mustOK(scan("lvmthin", url.Values{"vg": {"pve"}})).dataList(t); l[0]["lv"] != "data" {
		t.Fatalf("thin %v", l)
	}
	if l := e.mustOK(e.do("GET", "/nodes/pve1/ceph/pool", root, nil)).dataList(t); len(l) == 0 {
		t.Fatal("pools")
	}
	pl := e.mustOK(e.do("GET", "/plugins/storage/plugin", root, nil)).dataList(t)
	ext := false
	for _, p := range pl {
		if p["type"] == "glusterfs" {
			t.Fatal("glusterfs on 9.x")
		}
		if p["origin"] == "external" {
			ext = true
		}
	}
	if !ext {
		t.Fatal("no external plugin")
	}
	old := newEnv(t, Options{Version: "8.4"})
	oroot := old.login("root@pam", RootPassword)
	if r := old.do("GET", "/plugins/storage/plugin", oroot, nil); r.code != 501 {
		t.Fatalf("8.4 plugins: %s", r.status)
	}
	if r := old.do("GET", "/nodes/pve1/scan/glusterfs", oroot, url.Values{"server": {"x"}}); r.code != 200 {
		t.Fatalf("8.4 gluster: %s", r.raw)
	}
}
