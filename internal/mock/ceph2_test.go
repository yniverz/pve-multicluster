package mock

import (
	"net/url"
	"strings"
	"testing"
)

func poolNames(t *testing.T, e *testEnv, a *auth) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, p := range e.mustOK(e.do("GET", "/nodes/pve1/ceph/pool", a, nil)).dataList(t) {
		out[p["pool_name"].(string)] = p
	}
	return out
}

func TestCephPools(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	P := "/nodes/pve1/ceph/pool"
	// the default 128 PGs would exceed 250 PGs per OSD on three OSDs
	exit, _ := runTask(t, e, a, e.do("POST", P, a, url.Values{"name": {"big"}}))
	if !strings.Contains(exit, "exceeds the mon_max_pg_per_osd value of 250") {
		t.Fatal(exit)
	}
	wantErr(t, e.do("POST", P, a, url.Values{"name": {"a/b"}}), 400, "regex")
	exit, log := runTask(t, e, a, e.do("POST", P, a, url.Values{"name": {"tank"}, "pg_num": {"16"}, "pg_autoscale_mode": {"off"}, "target_size": {"10G"}}))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "pool tank: applying pg_autoscale_mode = off") ||
		!strings.Contains(strings.Join(log, "\n"), "applying target_size_bytes = 10737418240") {
		t.Fatalf("create %s %v", exit, log)
	}
	p := poolNames(t, e, a)["tank"]
	if p["type"] != "replicated" || num64(p["pg_num"]) != 16 || num64(p["target_size"]) != 10737418240 {
		t.Fatalf("tank %v", p)
	}
	// creating it again applies the options
	runTask(t, e, a, e.do("POST", P, a, url.Values{"name": {"tank"}, "pg_num": {"8"}}))
	if p = poolNames(t, e, a)["tank"]; p["pg_autoscale_mode"] != "warn" || num64(p["pg_num"]) != 8 {
		t.Fatalf("re-create %v", p)
	}
	exit, log = runTask(t, e, a, e.do("PUT", P+"/tank", a, url.Values{"size": {"2"}, "min_size": {"3"}}))
	if exit != "Could not set: min_size" || !strings.Contains(strings.Join(log, "\n"), "pool min_size must be between 1 and size, which is set to 2") {
		t.Fatalf("min_size %s %v", exit, log)
	}
	exit, _ = runTask(t, e, a, e.do("PUT", P+"/nope", a, url.Values{"size": {"2"}}))
	if exit != "error with 'osd pool get': mon_cmd failed - unrecognized pool 'nope'" {
		t.Fatal(exit)
	}
	st := e.mustOK(e.do("GET", P+"/tank/status?verbose=1", a, nil)).dataMap(t)
	if num64(st["size"]) != 2 || st["statistics"] == nil || st["crush_rule"] != "replicated_rule" {
		t.Fatalf("status %v", st)
	}
	if l := e.mustOK(e.do("GET", P+"/tank", a, nil)).dataList(t); len(l) != 1 || l[0]["name"] != "status" {
		t.Fatalf("index %v", l)
	}
	runTask(t, e, a, e.do("DELETE", P+"/tank", a, nil))

	// erasure coded: data and metadata pools, rule, profile, storage
	exit, _ = runTask(t, e, a, e.do("POST", P, a, url.Values{"name": {"ec"}, "pg_num": {"8"}, "erasure-coding": {"k=2,m=1"}}))
	if exit != "OK" {
		t.Fatal(exit)
	}
	pools := poolNames(t, e, a)
	if pools["ec-data"]["type"] != "erasure" || num64(pools["ec-data"]["size"]) != 3 || pools["ec-data"]["erasure_code_profile"] != "pve_ec_ec" || pools["ec-metadata"]["type"] != "replicated" {
		t.Fatalf("ec %v %v", pools["ec-data"], pools["ec-metadata"])
	}
	if !strings.Contains(e.mustOK(e.do("GET", "/nodes/pve1/ceph/rules", a, nil)).raw, "ec-data") {
		t.Fatal("ec rule missing")
	}
	if s := e.mustOK(e.do("GET", "/storage/ec", a, nil)).dataMap(t); s["data-pool"] != "ec-data" {
		t.Fatalf("storage %v", s)
	}
	exit, log = runTask(t, e, a, e.do("DELETE", P+"/ec-data", a, url.Values{"remove_storages": {"1"}}))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "destroying erasure coded profile 'pve_ec_ec'") {
		t.Fatalf("ec destroy %s %v", exit, log)
	}
	runTask(t, e, a, e.do("DELETE", P+"/ec-metadata", a, nil))
	if strings.Contains(e.mustOK(e.do("GET", "/nodes/pve1/ceph/rules", a, nil)).raw, "ec-data") {
		t.Fatal("ec rule left")
	}
	wantErr(t, e.do("GET", "/storage/ec", a, nil), 500, "")
	exit, _ = runTask(t, e, a, e.do("DELETE", P+"/cephfs_data", a, nil))
	if !strings.Contains(exit, "is in use by CephFS") {
		t.Fatal(exit)
	}
	wantErr(t, e.do("POST", P, a, url.Values{"name": {"x"}, "erasure-coding": {"k=1,m=1"}}), 400, "minimum value of 2")
}

func TestCephFS(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	exit, log := runTask(t, e, a, e.do("POST", "/nodes/pve1/ceph/fs/fs2", a, url.Values{"pg_num": {"16"}, "add-storage": {"1"}}))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "Successfully create CephFS 'fs2'") {
		t.Fatalf("create %s %v", exit, log)
	}
	fs := e.mustOK(e.do("GET", "/nodes/pve1/ceph/fs", a, nil)).dataList(t)
	if len(fs) != 2 || fs[1]["data_pool"] != "fs2_data" || fs[1]["metadata_pool"] != "fs2_metadata" {
		t.Fatalf("fs %v", fs)
	}
	if p := poolNames(t, e, a)["fs2_metadata"]; num64(p["pg_num"]) != 8 {
		t.Fatalf("metadata pgs %v", p)
	}
	active := map[string]string{}
	for _, m := range e.mustOK(e.do("GET", "/nodes/pve1/ceph/mds", a, nil)).dataList(t) {
		if f, ok := m["fs_name"].(string); ok {
			active[f] = m["name"].(string)
		}
	}
	if active["cephfs"] != "pve1" || active["fs2"] != "pve2" {
		t.Fatalf("mds roles %v", active)
	}
	wantErr(t, e.do("DELETE", "/nodes/pve1/ceph/fs/nope", a, nil), 500, "no such cephfs 'nope'")
	exit, _ = runTask(t, e, a, e.do("DELETE", "/nodes/pve1/ceph/fs/fs2", a, nil))
	if !strings.Contains(exit, "all MDS daemons must be inactive/failed") {
		t.Fatal(exit)
	}
	// stop the MDS that would take over, then fs2's own: fs2 is offline and can go
	runTask(t, e, a, e.do("POST", "/nodes/pve3/ceph/stop", a, url.Values{"service": {"mds.pve3"}}))
	runTask(t, e, a, e.do("POST", "/nodes/pve2/ceph/stop", a, url.Values{"service": {"mds.pve2"}}))
	if c := cephHealth(t, e, a)["checks"].(map[string]any)["MDS_ALL_DOWN"]; c == nil {
		t.Fatal("fs2 should be offline")
	}
	exit, log = runTask(t, e, a, e.do("DELETE", "/nodes/pve1/ceph/fs/fs2", a, url.Values{"remove-pools": {"1"}, "remove-storages": {"1"}}))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "removing data pool 'fs2_data'") {
		t.Fatalf("destroy %s %v", exit, log)
	}
	if _, ok := poolNames(t, e, a)["fs2_data"]; ok {
		t.Fatal("pool left")
	}
	wantErr(t, e.do("GET", "/storage/fs2", a, nil), 500, "")
}

func TestCephInstallAndInit(t *testing.T) {
	e := newEnv(t, Options{Scenario: "single"})
	a := e.login("root@pam", RootPassword)
	n := e.mustOK(e.do("GET", "/nodes", a, nil)).dataList(t)[0]["node"].(string)
	N := "/nodes/" + n + "/ceph"
	wantErr(t, e.do("GET", N+"/status", a, nil), 500, "binary not installed")
	rel := e.mustOK(e.do("GET", N+"/releases", a, nil)).dataList(t)
	def := ""
	for _, r := range rel {
		if num64(r["is-default"]) == 1 {
			def = r["release"].(string)
		}
	}
	if def != "tentacle" || rel[len(rel)-1]["release"] != "umbrella" {
		t.Fatalf("releases %v", rel)
	}
	e.srv.mu.Lock()
	out := e.srv.cephInstall(n, "--version\x00tentacle\x00--repository\x00no-subscription\x00")
	bad := e.srv.cephInstall(n, "--version\x00octopus\x00")
	e.srv.mu.Unlock()
	if !strings.Contains(out, "installed Ceph 20.2 Tentacle successfully!") || !strings.Contains(bad, "value 'octopus'") {
		t.Fatalf("install %q / %q", out, bad)
	}
	wantErr(t, e.do("GET", N+"/status", a, nil), 500, "pveceph configuration not initialized")
	wantErr(t, e.do("POST", N+"/init", a, url.Values{"network": {"10.0.0.0/33"}}), 400, "valid CIDR")
	e.mustOK(e.do("POST", N+"/init", a, url.Values{"network": {"192.168.10.0/24"}, "size": {"3"}, "min_size": {"2"}}))
	wantErr(t, e.do("POST", N+"/init", a, nil), 500, "already exists")
	if exit, _ := runTask(t, e, a, e.do("POST", N+"/mon/"+n, a, nil)); exit != "OK" {
		t.Fatal(exit)
	}
	if exit, _ := runTask(t, e, a, e.do("POST", N+"/mgr/"+n, a, nil)); exit != "OK" {
		t.Fatal(exit)
	}
	h := cephHealth(t, e, a)
	if h["checks"].(map[string]any)["TOO_FEW_OSDS"] == nil {
		t.Fatalf("health %v", h)
	}
	if !strings.Contains(e.mustOK(e.do("GET", N+"/cfg/raw", a, nil)).data().(string), "public_network = 192.168.10.0/24") {
		t.Fatal("network")
	}
	if _, ok := poolNames2(t, e, a, n)[".mgr"]; !ok {
		t.Fatal(".mgr pool")
	}
}

func poolNames2(t *testing.T, e *testEnv, a *auth, n string) map[string]bool {
	out := map[string]bool{}
	for _, p := range e.mustOK(e.do("GET", "/nodes/"+n+"/ceph/pool", a, nil)).dataList(t) {
		out[p["pool_name"].(string)] = true
	}
	return out
}
