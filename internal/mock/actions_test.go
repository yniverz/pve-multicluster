package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCloneTemplateMigrateDestroy(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/105" // stopped, local-lvm disk

	// linked clones need a template
	if r := e.do("POST", vm+"/clone", a, url.Values{"newid": {"300"}, "full": {"0"}}); r.code != 500 {
		t.Fatalf("linked clone of a VM: %d", r.code)
	}
	e.mustOK(e.do("POST", vm+"/clone", a, url.Values{"newid": {"300"}, "name": {"copy"}}))
	e.clock.Advance(2 * time.Second)
	cfg := e.mustOK(e.do("GET", "/nodes/pve1/qemu/300/config", a, nil)).dataMap(t)
	if cfg["name"] != "copy" || !strings.Contains(cfg["scsi0"].(string), "vm-300-disk-") || cfg["lock"] != nil {
		t.Fatalf("clone config: %v", cfg)
	}
	if r := e.do("POST", vm+"/clone", a, url.Values{"newid": {"300"}}); r.code != 500 {
		t.Fatalf("clone onto existing id: %d", r.code)
	}

	// template, then a linked clone works
	e.mustOK(e.do("POST", "/nodes/pve1/qemu/300/template", a, nil))
	e.clock.Advance(time.Second)
	cfg = e.mustOK(e.do("GET", "/nodes/pve1/qemu/300/config", a, nil)).dataMap(t)
	if cfg["template"] != float64(1) || !strings.Contains(cfg["scsi0"].(string), "base-300-disk-") {
		t.Fatalf("template: %v", cfg)
	}

	// migrate precondition and migration (stopped, local disk)
	pre := e.mustOK(e.do("GET", vm+"/migrate", a, nil)).dataMap(t)
	if len(pre["local_disks"].([]any)) == 0 || len(pre["allowed_nodes"].([]any)) != 2 {
		t.Fatalf("precondition: %v", pre)
	}
	e.mustOK(e.do("POST", vm+"/migrate", a, url.Values{"target": {"pve2"}}))
	e.clock.Advance(3 * time.Second)
	e.mustOK(e.do("GET", "/nodes/pve2/qemu/105/config", a, nil))
	e.mustOK(e.do("POST", "/nodes/pve2/qemu/105/migrate", a, url.Values{"target": {"pve1"}}))
	e.clock.Advance(3 * time.Second)

	// destroy refuses protection, then removes the guest and its volumes
	e.mustOK(e.do("PUT", "/nodes/pve1/qemu/300/config", a, url.Values{"protection": {"1"}}))
	if r := e.do("DELETE", "/nodes/pve1/qemu/300", a, nil); r.code != 500 {
		t.Fatalf("destroy protected: %d", r.code)
	}
	e.mustOK(e.do("PUT", "/nodes/pve1/qemu/300/config", a, url.Values{"delete": {"protection"}}))
	e.mustOK(e.do("DELETE", "/nodes/pve1/qemu/300", a, url.Values{"purge": {"1"}}))
	e.clock.Advance(time.Second)
	if r := e.do("GET", "/nodes/pve1/qemu/300/config", a, nil); r.code != 500 {
		t.Fatalf("destroyed guest still there: %d", r.code)
	}
}

func TestMigrateOptions(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)

	// a VM's precondition: allowed nodes also listed under not_allowed_nodes (9.3.1), dbus-vmstate
	pre := e.mustOK(e.do("GET", "/nodes/pve1/qemu/101/migrate", a, nil)).dataMap(t)
	if pre["has-dbus-vmstate"] != float64(1) || len(pre["not_allowed_nodes"].(map[string]any)) != 2 {
		t.Fatalf("precondition: %v", pre)
	}

	// target storage must exist on the target; local disks then land there
	vm := "/nodes/pve1/qemu/105"
	if r := e.do("POST", vm+"/migrate", a, url.Values{"target": {"pve2"}, "targetstorage": {"nope"}}); r.code != 400 {
		t.Fatalf("unknown target storage: %d", r.code)
	}
	e.mustOK(e.do("POST", vm+"/migrate", a, url.Values{"target": {"pve2"}, "targetstorage": {"ceph-vm"}}))
	e.clock.Advance(3 * time.Second)
	cfg := e.mustOK(e.do("GET", "/nodes/pve2/qemu/105/config", a, nil)).dataMap(t)
	if !strings.HasPrefix(cfg["scsi0"].(string), "ceph-vm:vm-105-disk-") {
		t.Fatalf("disk not moved to ceph-vm: %v", cfg["scsi0"])
	}

	// HA-managed guests: an hamigrate request, then the HA manager's migration task
	upid := e.mustOK(e.do("POST", "/nodes/pve1/qemu/101/migrate", a, url.Values{"target": {"pve2"}, "online": {"1"}, "with-conntrack-state": {"1"}})).data().(string)
	if !strings.Contains(upid, ":hamigrate:101:") {
		t.Fatalf("expected an hamigrate task: %s", upid)
	}
	e.clock.Advance(time.Second)
	e.mustOK(e.do("GET", "/cluster/tasks", a, nil)) // the request ends; the HA manager starts the migration
	e.clock.Advance(3 * time.Second)
	e.mustOK(e.do("GET", "/nodes/pve2/qemu/101/config", a, nil))
	tasks := e.mustOK(e.do("GET", "/nodes/pve1/tasks", a, url.Values{"vmid": {"101"}})).data().([]any)
	found := false
	for _, x := range tasks {
		m := x.(map[string]any)
		if m["type"] == "qmigrate" && m["user"] == "root@pam" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no HA migration task: %v", tasks)
	}

	// containers: restart migration with timeout and target-storage
	upid = e.mustOK(e.do("POST", "/nodes/pve1/lxc/203/migrate", a, url.Values{"target": {"pve3"}, "restart": {"1"}, "timeout": {"30"}, "target-storage": {"local-lvm"}})).data().(string)
	if !strings.Contains(upid, ":vzmigrate:203:") {
		t.Fatalf("ct migrate: %s", upid)
	}
	e.clock.Advance(3 * time.Second)
	e.mustOK(e.do("GET", "/nodes/pve3/lxc/203/config", a, nil))
}

func TestFeatureCheck(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	q := func(path, feature string) (bool, map[string]any) {
		d := e.mustOK(e.do("GET", path+"/feature", a, url.Values{"feature": {feature}})).dataMap(t)
		return d["hasFeature"] == float64(1), d
	}
	if ok, d := q("/nodes/pve1/qemu/105", "snapshot"); !ok || d["nodes"] == nil {
		t.Fatalf("VM 105 on local-lvm should snapshot: %v", d)
	}
	if ok, _ := q("/nodes/pve3/qemu/107", "snapshot"); ok {
		t.Fatal("a passed-through disk rules out snapshots")
	}
	if r := e.do("POST", "/nodes/pve3/qemu/107/snapshot", a, url.Values{"snapname": {"x1"}}); r.code != 500 {
		t.Fatalf("snapshot of VM 107: %d", r.code)
	}
	if ok, d := q("/nodes/pve1/lxc/203", "clone"); ok || d["nodes"] != nil {
		t.Fatalf("linked clone needs a template; containers list no nodes: %v", d)
	}
	if r := e.do("GET", "/nodes/pve1/qemu/105/feature", a, url.Values{"feature": {"fly"}}); r.code != 400 {
		t.Fatalf("unknown feature: %d", r.code)
	}
}
