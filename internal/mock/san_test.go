package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestImportSources(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)

	// OVA: no storage prefix in the volume, disks addressed inside the archive, EFI as efidisk0: 1
	r := e.do("GET", "/nodes/pve1/storage/local/import-metadata", root, url.Values{"volume": {"local:import/appliance.ova"}})
	if r.code != 500 || !strings.Contains(r.raw, "unable to parse directory volume name") {
		t.Fatalf("prefixed volume: %s", r.raw)
	}
	m := e.mustOK(e.do("GET", "/nodes/pve1/storage/local/import-metadata", root, url.Values{"volume": {"import/appliance.ova"}})).dataMap(t)
	disks := m["disks"].(map[string]any)
	if disks["efidisk0"] != float64(1) || disks["scsi0"].(map[string]any)["volid"] != "local:import/appliance.ova/appliance-disk1.vmdk" {
		t.Fatalf("ova disks: %v", disks)
	}
	if m["source"] != "import/appliance.ova" || m["create-args"].(map[string]any)["memory"] != "2048" {
		t.Fatalf("ova meta: %v", m)
	}
	// OVF: disks next to the descriptor
	m = e.mustOK(e.do("GET", "/nodes/pve1/storage/local/import-metadata", root, url.Values{"volume": {"import/router.ovf"}})).dataMap(t)
	if m["disks"].(map[string]any)["sata0"].(map[string]any)["volid"] != "local:import/router-disk1.vmdk" || len(m["net"].(map[string]any)) != 3 {
		t.Fatalf("ovf meta: %v", m)
	}
	// ESXi guest: source esxi, MACs, warnings
	m = e.mustOK(e.do("GET", "/nodes/pve2/storage/esxi-lab/import-metadata", root,
		url.Values{"volume": {"ha-datacenter/datastore1/web01/web01.vmx"}})).dataMap(t)
	if m["source"] != "esxi" || m["net"].(map[string]any)["net0"].(map[string]any)["macaddr"] != "00:50:56:a1:12:01" || len(m["warnings"].([]any)) != 2 {
		t.Fatalf("esxi meta: %v", m)
	}
	l := e.mustOK(e.do("GET", "/nodes/pve2/storage/esxi-lab/content", root, nil)).dataList(t)
	if len(l) != 3 || l[0]["format"] != "vmx" || l[0]["size"] != nil {
		t.Fatalf("esxi content: %v", l)
	}

	// OVA disks need a file-based storage with images to extract to
	create := func(extra url.Values) resp {
		v := url.Values{"vmid": {"9301"}, "name": {"imp"}, "memory": {"2048"},
			"scsi0": {"local-lvm:0,import-from=local:import/appliance.ova/appliance-disk1.vmdk"}}
		for k, x := range extra {
			v[k] = x
		}
		return e.do("POST", "/nodes/pve1/qemu", root, v)
	}
	if r := create(nil); r.code != 400 || !strings.Contains(r.errors()["scsi0"].(string), "import working storage 'local' does not support 'images'") {
		t.Fatalf("default working storage: %s", r.raw)
	}
	if r := create(url.Values{"import-working-storage": {"local-lvm"}}); r.code != 400 || r.errors()["import-working-storage"] == nil {
		t.Fatalf("block working storage: %s", r.raw)
	}
	upid := e.mustOK(create(url.Values{"import-working-storage": {"nas-vm"}})).data().(string)
	e.clock.Advance(5 * time.Second)
	if _, exit := e.taskStatus(root, upid); exit != "OK" {
		t.Fatalf("import task: %s", exit)
	}
	log := strings.Join(e.taskLogLines(root, upid), "\n")
	if !strings.Contains(log, "extracting local:import/appliance.ova/appliance-disk1.vmdk") {
		t.Fatalf("log: %s", log)
	}
	cfg := e.mustOK(e.do("GET", "/nodes/pve1/qemu/9301/config", root, nil)).dataMap(t)
	if !strings.Contains(cfg["scsi0"].(string), "size=16G") {
		t.Fatalf("imported disk: %v", cfg["scsi0"])
	}
	// ESXi with live import starts the VM
	upid = e.mustOK(e.do("POST", "/nodes/pve2/qemu", root, url.Values{"vmid": {"9302"}, "live-restore": {"1"},
		"scsi0": {"local-lvm:0,import-from=esxi-lab:ha-datacenter/datastore1/web01/web01.vmdk"}})).data().(string)
	e.clock.Advance(5 * time.Second)
	if _, exit := e.taskStatus(root, upid); exit != "OK" {
		t.Fatalf("esxi import: %s", exit)
	}
	e.clock.Advance(3 * time.Second)
	st := e.mustOK(e.do("GET", "/nodes/pve2/qemu/9302/status/current", root, nil)).dataMap(t)
	if st["status"] != "running" {
		t.Fatalf("live import: %v", st["status"])
	}
	// a descriptor is no disk image
	if r := e.do("POST", "/nodes/pve1/qemu", root, url.Values{"vmid": {"9303"}, "scsi0": {"local-lvm:0,import-from=local:import/router.ovf"}}); r.code != 400 {
		t.Fatalf("ovf as image: %s", r.raw)
	}

	// storage formats and target
	ns := e.mustOK(e.do("GET", "/nodes/pve1/storage", root, url.Values{"format": {"1"}, "content": {"images"}})).dataList(t)
	for _, s := range ns {
		f := s["formats"].(map[string]any)
		if s["storage"] == "nas-vm" && f["default"] != "qcow2" || s["storage"] == "local-lvm" && f["default"] != "raw" {
			t.Fatalf("formats: %v", s)
		}
	}
	tg := e.mustOK(e.do("GET", "/nodes/pve1/storage", root, url.Values{"target": {"pve2"}, "content": {"images"}})).dataList(t)
	for _, s := range tg {
		if s["shared"] != float64(1) {
			t.Fatalf("target lists a local storage: %v", s)
		}
	}
}

func TestSAN(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	st := e.mustOK(e.do("GET", "/cluster/san/status", root, nil)).dataMap(t)
	if len(st["nodes"].(map[string]any)) != 3 {
		t.Fatalf("nodes: %v", st["nodes"])
	}
	states := map[string]string{}
	for _, l := range st["luns"].([]any) {
		m := l.(map[string]any)
		states[m["wwid"].(string)] = m["state"].(string)
	}
	if states["36589cfc000000a1b2c3d4e5f60718293"] != "degraded" || states["36589cfc000000f9e8d7c6b5a49382716"] != "optimal" ||
		states["36589cfc0000001122334455667788aa"] != "missing" || states["eui.0025385a71b04c3e"] != "optimal" {
		t.Fatalf("lun states: %v", states)
	}

	// WWID entries
	w := "3600a098038314e6b3f5d4a6b3570714a"
	e.mustOK(e.do("POST", "/cluster/multipath/wwid", root, url.Values{"wwid": {w}, "alias": {"probe"}, "paths-expected": {"2"}}))
	if r := e.do("POST", "/cluster/multipath/wwid", root, url.Values{"wwid": {w}}); r.code != 400 || r.errors()["wwid"] == nil {
		t.Fatalf("duplicate: %s", r.raw)
	}
	if r := e.do("POST", "/cluster/multipath/wwid", root, url.Values{"wwid": {"x"}, "alias": {"-bad"}, "no-path-retry": {"never"}}); r.code != 400 || len(r.errors()) != 2 {
		t.Fatalf("patterns: %s", r.raw)
	}
	g := e.mustOK(e.do("GET", "/cluster/multipath/wwid/"+w, root, nil)).dataMap(t)
	if r := e.do("PUT", "/cluster/multipath/wwid/"+w, root, url.Values{"digest": {"abc"}, "alias": {"x"}}); r.code != 500 || !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("digest: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/cluster/multipath/wwid/"+w, root, url.Values{"digest": {g["digest"].(string)}, "nodes": {"nope"}, "delete": {"paths-expected"}}))
	st = e.mustOK(e.do("GET", "/cluster/san/status", root, nil)).dataMap(t)
	for _, l := range st["luns"].([]any) {
		m := l.(map[string]any)
		if m["wwid"] == w && (m["state"] != "unknown" || len(m["nodes"].(map[string]any)) != 0) {
			t.Fatalf("entry on no node: %v", m)
		}
	}
	e.mustOK(e.do("DELETE", "/cluster/multipath/wwid/"+w, root, nil))
	if r := e.do("DELETE", "/cluster/multipath/wwid/"+w, root, nil); r.code != 500 || !strings.Contains(r.raw, "has no explicit multipath entry") {
		t.Fatalf("delete twice: %s", r.raw)
	}

	// overrides
	o := e.mustOK(e.do("GET", "/cluster/multipath/overrides", root, nil)).dataMap(t)
	if r := e.do("PUT", "/cluster/multipath/overrides", root, url.Values{"overrides": {"garbage {\n}"}}); r.code != 400 ||
		!strings.Contains(r.errors()["overrides"].(string), "unknown section 'garbage'") {
		t.Fatalf("bad overrides: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/cluster/multipath/overrides", root, url.Values{"digest": {o["digest"].(string)}, "overrides": {"defaults {\n user_friendly_names yes\n}"}}))
	if r := e.do("PUT", "/cluster/multipath/overrides", root, url.Values{"digest": {o["digest"].(string)}}); r.code != 500 {
		t.Fatalf("stale digest: %s", r.raw)
	}
	e.mustOK(e.do("PUT", "/cluster/multipath/overrides", root, nil))
	if o = e.mustOK(e.do("GET", "/cluster/multipath/overrides", root, nil)).dataMap(t); o["overrides"] != nil {
		t.Fatalf("cleared: %v", o)
	}

	// node views
	luns := e.mustOK(e.do("GET", "/nodes/pve3/san/luns", root, nil)).dataList(t)
	if len(luns) != 2 || luns[0]["state"] != "degraded" || luns[0]["multipath"] != "storage" || luns[1]["multipath"] != "manual" {
		t.Fatalf("pve3 luns: %v", luns)
	}
	tg := e.mustOK(e.do("GET", "/nodes/pve3/san/iscsi/target", root, nil)).dataList(t)
	if len(tg) != 2 || tg[1]["state"] != "recovering" {
		t.Fatalf("targets: %v", tg)
	}
	ctrls := e.mustOK(e.do("GET", "/nodes/pve1/san/nvmeof/controller", root, nil)).dataList(t)
	if len(ctrls) != 2 {
		t.Fatalf("controllers: %v", ctrls)
	}
	upid := e.mustOK(e.do("DELETE", "/nodes/pve1/san/nvmeof/controller/nvme2", root, nil)).data().(string)
	e.clock.Advance(2 * time.Second)
	if _, exit := e.taskStatus(root, upid); exit != "OK" {
		t.Fatalf("disconnect: %s", exit)
	}
	if r := e.do("DELETE", "/nodes/pve1/san/nvmeof/controller/nvme1", root, nil); r.code != 500 || !strings.Contains(r.raw, "last path") {
		t.Fatalf("last path: %s", r.raw)
	}

	// shared LVM on the spare LUN
	spare := luns[1]
	upid = e.mustOK(e.do("POST", "/nodes/pve3/disks/lvm", root, url.Values{"name": {"san-vg2"}, "device": {spare["devpath"].(string)},
		"add_storage": {"1"}})).data().(string)
	e.clock.Advance(2 * time.Second)
	if _, exit := e.taskStatus(root, upid); exit != "OK" {
		t.Fatalf("vg: %s", exit)
	}
	s := e.mustOK(e.do("GET", "/storage/san-vg2", root, nil)).dataMap(t)
	if s["type"] != "lvm" || s["shared"] != float64(1) {
		t.Fatalf("storage: %v", s)
	}
	if r := e.do("POST", "/nodes/pve3/disks/lvm", root, url.Values{"name": {"x"}, "device": {spare["devpath"].(string)}}); r.code != 500 {
		t.Fatalf("lun in use: %s", r.raw)
	}
}
