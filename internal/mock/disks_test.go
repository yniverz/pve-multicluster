package mock

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDiskResizeMoveUnlink(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/105" // stopped, scsi0 20G on local-lvm

	// grow by 2G; shrinking is refused
	upid := e.mustOK(e.do("PUT", vm+"/resize", a, url.Values{"disk": {"scsi0"}, "size": {"+2G"}})).data()
	if s, _ := upid.(string); !strings.HasPrefix(s, "UPID:") {
		t.Fatalf("resize: %v", upid)
	}
	e.clock.Advance(time.Second)
	cfg := e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	if !strings.Contains(cfg["scsi0"].(string), "size=22G") {
		t.Fatalf("after resize: %v", cfg["scsi0"])
	}
	if r := e.do("PUT", vm+"/resize", a, url.Values{"disk": {"scsi0"}, "size": {"10G"}}); r.code != 500 {
		t.Fatalf("shrink: %d", r.code)
	}
	if r := e.do("PUT", vm+"/resize", a, url.Values{"disk": {"net0"}, "size": {"+1G"}}); r.code != 400 {
		t.Fatalf("resize non-disk: %d", r.code)
	}

	// move to another storage, keeping the source as unused
	e.mustOK(e.do("POST", vm+"/move_disk", a, url.Values{"disk": {"scsi0"}, "storage": {"ceph-vm"}}))
	e.clock.Advance(2 * time.Second)
	cfg = e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	if !strings.HasPrefix(cfg["scsi0"].(string), "ceph-vm:") || cfg["unused0"] == nil {
		t.Fatalf("after move: %v / %v", cfg["scsi0"], cfg["unused0"])
	}

	// unlink the unused volume
	e.mustOK(e.do("PUT", vm+"/unlink", a, url.Values{"idlist": {"unused0"}, "force": {"1"}}))
	cfg = e.mustOK(e.do("GET", vm+"/config", a, nil)).dataMap(t)
	if cfg["unused0"] != nil {
		t.Fatalf("unused0 still there: %v", cfg["unused0"])
	}

	// capabilities
	if l := e.mustOK(e.do("GET", "/nodes/pve1/capabilities/qemu/cpu", a, nil)).dataList(t); len(l) == 0 {
		t.Fatal("no cpu models")
	}
}
