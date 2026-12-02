package mock

import (
	"net/url"
	"strings"
	"testing"
)

func TestRawDevicesNeedRoot(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/105"
	e.mustOK(e.do("PUT", vm+"/config", root, url.Values{"usb0": {"10c4:ea60"}}))
	e.mustOK(e.do("PUT", vm+"/config", root, url.Values{"delete": {"usb0"}}))
	if l := e.mustOK(e.do("GET", "/nodes/pve1/hardware/usb", root, nil)).dataList(t); len(l) == 0 {
		t.Fatal("no usb devices")
	}
	if l := e.mustOK(e.do("GET", "/cluster/mapping/pci", root, nil)).dataList(t); len(l) == 0 {
		t.Fatal("no pci mappings")
	}
	if !strings.Contains(e.mustOK(e.do("GET", "/nodes/pve1/hardware/pci", root, nil)).raw, "0000:01:00.0") {
		t.Fatal("pci list")
	}
}

func TestPCIMdev(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	l := e.mustOK(e.do("GET", "/nodes/pve1/hardware/pci/0000%3A00%3A02.0/mdev", root, nil)).dataList(t)
	if len(l) != 2 || l[0]["available"] != float64(2) {
		t.Fatalf("mdev types: %v", l)
	}
	if l := e.mustOK(e.do("GET", "/nodes/pve1/hardware/pci/01:00.0/mdev", root, nil)).dataList(t); len(l) != 0 {
		t.Fatalf("no mdev on the NVIDIA card: %v", l)
	}
}

func TestCPUFlagsAndModels(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	all := e.mustOK(e.do("GET", "/cluster/qemu/cpu-flags", root, nil)).dataList(t)
	node := e.mustOK(e.do("GET", "/nodes/pve1/capabilities/qemu/cpu-flags", root, nil)).dataList(t)
	if len(all) <= len(node) {
		t.Fatalf("cluster list (%d) should be longer than the node's (%d)", len(all), len(node))
	}
	for _, f := range all {
		if f["name"] == "amd-ssbd" && len(f["supported-on"].([]any)) != 2 {
			t.Fatalf("amd-ssbd should not be on the Intel node: %v", f)
		}
	}
	arm := e.mustOK(e.do("GET", "/nodes/pve1/capabilities/qemu/cpu", root, url.Values{"arch": {"aarch64"}})).dataList(t)
	if arm[0]["vendor"] != "ARM" {
		t.Fatalf("aarch64 models: %v", arm)
	}
}
