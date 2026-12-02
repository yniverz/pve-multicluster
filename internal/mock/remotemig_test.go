package mock

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// remotePair is a source mock (cluster scenario) and a target mock (fresh) served over TLS.
type remotePair struct {
	src, dst         *testEnv
	host, port, fp   string
	srcAuth, dstAuth *auth
}

func newRemotePair(t *testing.T) *remotePair {
	t.Helper()
	src := newEnv(t, Options{})
	dst := newEnv(t, Options{Scenario: "fresh"})
	ts := httptest.NewTLSServer(dst.srv)
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	sum := sha256.Sum256(ts.Certificate().Raw)
	var fp []string
	for _, b := range sum {
		fp = append(fp, fmt.Sprintf("%02X", b))
	}
	return &remotePair{src: src, dst: dst, host: u.Hostname(), port: u.Port(), fp: strings.Join(fp, ":"),
		srcAuth: src.login("root@pam", RootPassword), dstAuth: dst.login("root@pam", RootPassword)}
}

// token makes an API token for user on the target and returns "user!id=secret".
func (p *remotePair) token(t *testing.T, user, id string, privsep bool) string {
	t.Helper()
	ps := "0"
	if privsep {
		ps = "1"
	}
	r := p.dst.mustOK(p.dst.do("POST", "/access/users/"+url.PathEscape(user)+"/token/"+id, p.dstAuth, url.Values{"privsep": {ps}}))
	return user + "!" + id + "=" + r.dataMap(t)["value"].(string)
}

func (p *remotePair) endpoint(token, fp string) string {
	e := "apitoken=PVEAPIToken=" + token + ",host=" + p.host + ",port=" + p.port
	if fp != "" {
		e += ",fingerprint=" + fp
	}
	return e
}

// wait advances the source clock until the task ended (the transfer runs in the background).
func (p *remotePair) wait(t *testing.T, upid string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		p.src.clock.Advance(time.Second)
		if st, exit := p.src.taskStatus(p.srcAuth, upid); st == "stopped" {
			return exit
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("task %s did not end", upid)
	return ""
}

func TestRemoteMigrate(t *testing.T) {
	p := newRemotePair(t)
	tok := p.token(t, "root@pam", "mig", false)
	path := "/nodes/pve1/qemu/101/remote_migrate"

	// running VM without online
	r := p.src.do("POST", path, p.srcAuth, url.Values{"target-endpoint": {p.endpoint(tok, p.fp)},
		"target-storage": {"local-lvm"}, "target-bridge": {"vmbr0"}})
	if r.code != 500 || !strings.Contains(r.status, "without --online") {
		t.Fatalf("running VM without online: %s", r.status)
	}
	// a broken endpoint is a parameter error
	r = p.src.do("POST", path, p.srcAuth, url.Values{"target-endpoint": {"host=x"},
		"target-storage": {"local-lvm"}, "target-bridge": {"vmbr0"}, "online": {"1"}})
	if r.code != 400 || r.errors()["target-endpoint"] == nil {
		t.Fatalf("broken endpoint: %s %s", r.status, r.raw)
	}

	// a wrong fingerprint: the task fails and the guest stays as it was
	wrong := strings.Repeat("AB:", 31) + "AB"
	r = p.src.mustOK(p.src.do("POST", path, p.srcAuth, url.Values{"target-endpoint": {p.endpoint(tok, wrong)},
		"target-storage": {"local-lvm"}, "target-bridge": {"vmbr0"}, "online": {"1"}}))
	upid := r.data().(string)
	if !strings.Contains(upid, ":qmigrate:101:root@pam:") {
		t.Fatalf("upid %s", upid)
	}
	if exit := p.wait(t, upid); exit != "migration aborted" {
		t.Fatalf("wrong fingerprint: exit %q", exit)
	}
	if log := strings.Join(p.src.taskLogLines(p.srcAuth, upid), "\n"); !strings.Contains(log, "fingerprint mismatch") {
		t.Fatalf("log: %s", log)
	}
	if g := p.src.srv.st.guests[101]; g.Config["lock"] != "" || !g.running() {
		t.Fatalf("source after failure: lock %q running %v", g.Config["lock"], g.running())
	}

	// a token with privilege separation and no permissions on the target
	limited := p.token(t, "root@pam", "limited", true)
	r = p.src.mustOK(p.src.do("POST", path, p.srcAuth, url.Values{"target-endpoint": {p.endpoint(limited, p.fp)},
		"target-storage": {"local-lvm"}, "target-bridge": {"vmbr0"}, "online": {"1"}}))
	upid = r.data().(string)
	p.wait(t, upid)
	if log := strings.Join(p.src.taskLogLines(p.srcAuth, upid), "\n"); !strings.Contains(log, "Permission check failed") {
		t.Fatalf("limited token log: %s", log)
	}

	// an unknown bridge on the target
	r = p.src.mustOK(p.src.do("POST", path, p.srcAuth, url.Values{"target-endpoint": {p.endpoint(tok, p.fp)},
		"target-storage": {"local-lvm"}, "target-bridge": {"vmbr0:vmbr9"}, "online": {"1"}}))
	p.wait(t, r.data().(string))
	if p.dst.srv.st.guests[101] != nil {
		t.Fatal("guest created despite the unknown bridge")
	}

	// success: the guest arrives on the target, running, with new volumes; the source is stopped
	r = p.src.mustOK(p.src.do("POST", path, p.srcAuth, url.Values{"target-endpoint": {p.endpoint(tok, p.fp)},
		"target-storage": {"ceph-vm:local-lvm"}, "target-bridge": {"1"}, "online": {"1"}, "target-vmid": {"150"}}))
	upid = r.data().(string)
	if exit := p.wait(t, upid); exit != "OK" {
		t.Fatalf("migration: %q %v", exit, p.src.taskLogLines(p.srcAuth, upid))
	}
	ng := p.dst.srv.st.guests[150]
	if ng == nil || ng.Node != "pve-new" || !ng.running() {
		t.Fatalf("target guest: %+v", ng)
	}
	if !strings.HasPrefix(ng.Config["scsi0"], "local-lvm:vm-150-disk-") || !strings.Contains(ng.Config["net0"], "bridge=vmbr0") {
		t.Fatalf("target config: scsi0 %q net0 %q", ng.Config["scsi0"], ng.Config["net0"])
	}
	if g := p.src.srv.st.guests[101]; g == nil || g.running() || g.Config["lock"] != "" {
		t.Fatal("source guest should be kept, stopped and unlocked")
	}
	// the same VMID again: it exists on the target now
	r = p.src.mustOK(p.src.do("POST", path, p.srcAuth, url.Values{"target-endpoint": {p.endpoint(tok, p.fp)},
		"target-storage": {"local-lvm"}, "target-bridge": {"vmbr0"}, "target-vmid": {"150"}}))
	upid = r.data().(string)
	p.wait(t, upid)
	if log := strings.Join(p.src.taskLogLines(p.srcAuth, upid), "\n"); !strings.Contains(log, "already exists") {
		t.Fatalf("existing VMID log: %s", log)
	}
}

func TestRemoteMigrateDeleteCT(t *testing.T) {
	p := newRemotePair(t)
	tok := p.token(t, "root@pam", "mig", false)
	// the CT runs: restart migration
	r := p.src.mustOK(p.src.do("POST", "/nodes/pve1/lxc/200/remote_migrate", p.srcAuth, url.Values{
		"target-endpoint": {p.endpoint(tok, p.fp)}, "target-storage": {"local-lvm"}, "target-bridge": {"vmbr0"},
		"restart": {"1"}, "delete": {"1"}}))
	if exit := p.wait(t, r.data().(string)); exit != "OK" {
		t.Fatalf("exit %q", exit)
	}
	if p.src.srv.st.guests[200] != nil {
		t.Fatal("source CT should be removed with delete=1")
	}
	if g := p.dst.srv.st.guests[200]; g == nil || !strings.HasPrefix(g.Config["rootfs"], "local-lvm:vm-200-disk-") {
		t.Fatalf("target CT: %+v", g)
	}
}

func TestTokenCannotActAsOwner(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	// a privilege-separated token of root with only a narrow role cannot create tokens for root
	r := e.mustOK(e.do("POST", "/access/users/root@pam/token/narrow", root, url.Values{"privsep": {"1"}}))
	tok := &auth{token: "root@pam!narrow=" + r.dataMap(t)["value"].(string)}
	e.mustOK(e.do("PUT", "/access/acl", root, url.Values{"path": {"/"}, "roles": {"PVEAuditor"}, "tokens": {"root@pam!narrow"}}))
	r = e.do("POST", "/access/users/root@pam/token/other", tok, url.Values{"privsep": {"1"}})
	if r.code != 403 {
		t.Fatalf("token creating a token of its owner: %s", r.status)
	}
}
