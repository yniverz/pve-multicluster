package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestQemuCreate(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)

	form := url.Values{
		"vmid": {"400"}, "name": {"web-02"}, "pool": {"lab"}, "ostype": {"l26"},
		"ide2":   {"local:iso/debian-13.2.0-amd64-netinst.iso,media=cdrom"},
		"scsihw": {"virtio-scsi-single"}, "scsi0": {"local-lvm:8,iothread=on"},
		"scsi1":    {"local-lvm:0,import-from=local:import/debian-13-genericcloud-amd64.qcow2"},
		"efidisk0": {"local-lvm:1,efitype=4m,pre-enrolled-keys=1"}, "bios": {"ovmf"},
		"tpmstate0": {"local-lvm:1,version=v2.0"},
		"cores":     {"2"}, "memory": {"2048"}, "net0": {"virtio,bridge=vmbr0,firewall=1"},
		"start": {"1"},
	}
	upid := e.mustOK(e.do("POST", "/nodes/pve1/qemu", a, form)).data().(string)
	if !strings.Contains(upid, ":qmcreate:400:root@pam:") {
		t.Fatalf("upid %s", upid)
	}
	cfg := e.mustOK(e.do("GET", "/nodes/pve1/qemu/400/config", a, nil)).dataMap(t)
	if cfg["lock"] != "create" {
		t.Fatalf("not locked while creating: %v", cfg["lock"])
	}
	e.clock.Advance(2 * time.Second)
	cfg = e.mustOK(e.do("GET", "/nodes/pve1/qemu/400/config", a, nil)).dataMap(t)
	if cfg["lock"] != nil || cfg["name"] != "web-02" {
		t.Fatalf("after create: %v", cfg)
	}
	for k, want := range map[string]string{
		"scsi0":     "local-lvm:vm-400-disk-",
		"efidisk0":  "efitype=4m",
		"tpmstate0": "version=v2.0",
		"net0":      "virtio=BC:24:11:",
		"smbios1":   "uuid=",
	} {
		if v, _ := cfg[k].(string); !strings.Contains(v, want) {
			t.Errorf("%s = %q, want %q in it", k, v, want)
		}
	}
	if v := cfg["scsi1"].(string); !strings.Contains(v, "size=3G") || strings.Contains(v, "import-from") {
		t.Errorf("imported disk: %s", v)
	}
	// start=1 starts the VM after the create task
	e.clock.Advance(2 * time.Second)
	if st := guestStatus(t, e, a, "/nodes/pve1/qemu/400"); st["status"] != "running" {
		t.Fatalf("not started: %v", st["status"])
	}
	// the pool lists it
	pool := e.mustOK(e.do("GET", "/pools/lab", a, nil)).dataMap(t)
	found := false
	for _, m := range pool["members"].([]any) {
		if m.(map[string]any)["vmid"] == float64(400) {
			found = true
		}
	}
	if !found {
		t.Fatal("new VM missing from pool lab")
	}

	// taken ID, unknown key, bad value, unknown pool, missing import source
	if r := e.do("POST", "/nodes/pve1/qemu", a, url.Values{"vmid": {"400"}}); r.code != 500 || !strings.Contains(r.status, "already exists") {
		t.Fatalf("taken id: %s", r.status)
	}
	r := e.do("POST", "/nodes/pve1/qemu", a, url.Values{"vmid": {"401"}, "bogus": {"1"}, "cores": {"x"}})
	if r.code != 400 || r.errors()["bogus"] == nil || r.errors()["cores"] == nil {
		t.Fatalf("bad params: %s %s", r.status, r.raw)
	}
	if r := e.do("POST", "/nodes/pve1/qemu", a, url.Values{"vmid": {"401"}, "pool": {"nope"}}); r.code != 500 {
		t.Fatalf("unknown pool: %s", r.status)
	}
	if r := e.do("POST", "/nodes/pve1/qemu", a, url.Values{"vmid": {"401"}, "scsi0": {"local-lvm:0,import-from=local:import/missing.qcow2"}}); r.code != 500 {
		t.Fatalf("missing import source: %s", r.status)
	}
	if e.srv.st.guests[401] != nil {
		t.Fatal("failed create left a guest behind")
	}

	// the auditor may not allocate
	au := e.login("auditor@pve", AuditorPassword)
	if r := e.do("POST", "/nodes/pve1/qemu", au, url.Values{"vmid": {"402"}}); r.code != 403 {
		t.Fatalf("auditor create: %s", r.status)
	}
}

func TestLxcCreate(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	form := url.Values{
		"vmid": {"410"}, "hostname": {"app-01"}, "ostemplate": {"local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst"},
		"rootfs": {"local-lvm:4"}, "mp0": {"local-lvm:2,mp=/srv"}, "password": {"secret1"},
		"net0": {"name=eth0,bridge=vmbr0,ip=dhcp"}, "features": {"nesting=1"}, "cores": {"2"},
		"unprivileged": {"1"}, "start": {"1"},
	}
	upid := e.mustOK(e.do("POST", "/nodes/pve1/lxc", a, form)).data().(string)
	if !strings.Contains(upid, ":vzcreate:410:") {
		t.Fatalf("upid %s", upid)
	}
	e.clock.Advance(2 * time.Second)
	cfg := e.mustOK(e.do("GET", "/nodes/pve1/lxc/410/config", a, nil)).dataMap(t)
	if cfg["hostname"] != "app-01" || cfg["ostype"] != "debian" || cfg["lock"] != nil || cfg["password"] != nil {
		t.Fatalf("config: %v", cfg)
	}
	if !strings.Contains(cfg["rootfs"].(string), "vm-410-disk-") || !strings.Contains(cfg["mp0"].(string), "mp=/srv") ||
		!strings.Contains(cfg["net0"].(string), "hwaddr=") {
		t.Fatalf("volumes/nic: %v", cfg)
	}
	e.clock.Advance(2 * time.Second)
	if st := guestStatus(t, e, a, "/nodes/pve1/lxc/410"); st["status"] != "running" {
		t.Fatalf("not started: %v", st["status"])
	}
	for _, bad := range []url.Values{
		{"vmid": {"411"}, "rootfs": {"local-lvm:4"}, "ostemplate": {"local:vztmpl/nope.tar.zst"}},
		{"vmid": {"411"}, "ostemplate": {"local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst"}, "rootfs": {"local-lvm:4"}, "password": {"abc"}},
		{"vmid": {"411"}, "ostemplate": {"local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst"}},
	} {
		if r := e.do("POST", "/nodes/pve1/lxc", a, bad); r.code == 200 {
			t.Fatalf("accepted %v", bad)
		}
	}
	if e.srv.st.guests[411] != nil {
		t.Fatal("failed create left a guest")
	}
}

// ha-managed adds the new guest to HA, started only when the create also starts it (9.3.1).
func TestCreateHAManaged(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	for vmid, start := range map[string]string{"410": "0", "411": "1"} {
		e.mustOK(e.do("POST", "/nodes/pve1/qemu", a, url.Values{"vmid": {vmid}, "memory": {"128"}, "ha-managed": {"1"}, "start": {start}}))
	}
	e.clock.Advance(3 * time.Second)
	for vmid, want := range map[string]string{"410": "stopped", "411": "started"} {
		r := e.mustOK(e.do("GET", "/cluster/ha/resources/vm:"+vmid, a, nil)).dataMap(t)
		if r["state"] != want {
			t.Fatalf("vm:%s state %v, want %s", vmid, r["state"], want)
		}
	}
}
