package mock

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLoginTicketAndCSRF(t *testing.T) {
	e := newEnv(t, Options{})

	r := e.do("GET", "/version", nil, nil)
	if r.code != 401 || r.status != "401 No ticket" {
		t.Fatalf("unauthenticated /version: %s", r.status)
	}
	if r := e.do("GET", "/access/domains", nil, nil); r.code != 200 || len(r.dataList(t)) != 2 {
		t.Fatalf("/access/domains must be public: %s %s", r.status, r.raw)
	}

	r = e.do("POST", "/access/ticket", nil, url.Values{"username": {"root@pam"}, "password": {"wrong"}})
	if r.code != 401 || r.status != "401 authentication failure" {
		t.Fatalf("wrong password: %s", r.status)
	}

	// Realm passed separately.
	r = e.mustOK(e.do("POST", "/access/ticket", nil, url.Values{"username": {"root"}, "realm": {"pam"}, "password": {RootPassword}}))
	d := r.dataMap(t)
	ticket := d["ticket"].(string)
	if !regexp.MustCompile(`^PVE:root@pam:[0-9A-F]{8}::\S+$`).MatchString(ticket) {
		t.Fatalf("ticket format: %q", ticket)
	}
	if d["clustername"] != "lab" || d["username"] != "root@pam" {
		t.Fatalf("login result: %v", d)
	}
	if cp, ok := d["cap"].(map[string]any); !ok || cp["vms"].(map[string]any)["VM.PowerMgmt"] != float64(1) {
		t.Fatalf("cap missing VM.PowerMgmt: %v", d["cap"])
	}
	a := &auth{ticket: ticket, csrf: d["CSRFPreventionToken"].(string)}

	if r := e.do("GET", "/version", a, nil); r.code != 200 || r.dataMap(t)["release"] != "9.3" {
		t.Fatalf("/version: %s %s", r.status, r.raw)
	}

	// Writes with a cookie need the CSRF token.
	noCSRF := &auth{ticket: ticket}
	r = e.do("POST", "/nodes/pve1/qemu/105/status/start", noCSRF, url.Values{})
	if r.code != 401 || !strings.Contains(r.status, "invalid csrf token") {
		t.Fatalf("missing CSRF: %s", r.status)
	}
	bad := &auth{ticket: ticket, csrf: "6B0A0E28:AAAA"}
	if r := e.do("POST", "/nodes/pve1/qemu/105/status/start", bad, url.Values{}); r.code != 401 {
		t.Fatalf("bad CSRF accepted: %s", r.status)
	}
	e.mustOK(e.do("POST", "/nodes/pve1/qemu/105/status/start", a, url.Values{}))

	// JSON login body.
	req, _ := http.NewRequest("POST", e.hs.URL+"/api2/json/access/ticket", strings.NewReader(`{"username":"auditor@pve","password":"auditpass"}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("JSON login: %v %v", err, res.Status)
	}
	res.Body.Close()

	// Disabled user.
	if r := e.do("POST", "/access/ticket", nil, url.Values{"username": {"bob@pve"}, "password": {"bobpass"}}); r.code != 401 {
		t.Fatalf("disabled user logged in: %s", r.status)
	}
}

func TestTFAChallengeFlow(t *testing.T) {
	e := newEnv(t, Options{})
	r := e.mustOK(e.do("POST", "/access/ticket", nil, url.Values{"username": {"alice@pve"}, "password": {AlicePassword}}))
	d := r.dataMap(t)
	if d["NeedTFA"] != float64(1) {
		t.Fatalf("NeedTFA not set: %v", d)
	}
	challenge := d["ticket"].(string)
	if !strings.HasPrefix(challenge, "PVE:!tfa!") {
		t.Fatalf("TFA ticket format: %q", challenge)
	}
	// The half-ticket is not a login.
	if r := e.do("GET", "/version", &auth{ticket: challenge}, nil); r.code != 401 {
		t.Fatalf("TFA ticket accepted as login: %s", r.status)
	}
	// Wrong code.
	r = e.do("POST", "/access/ticket", nil, url.Values{"username": {"alice@pve"}, "tfa-challenge": {challenge}, "password": {"totp:000000"}})
	if r.code != 401 {
		t.Fatalf("wrong TOTP accepted: %s", r.status)
	}
	// Challenge bound to the user.
	r = e.do("POST", "/access/ticket", nil, url.Values{"username": {"auditor@pve"}, "tfa-challenge": {challenge}, "password": {"totp:123456"}})
	if r.code != 401 {
		t.Fatalf("challenge replayed for other user: %s", r.status)
	}
	r = e.mustOK(e.do("POST", "/access/ticket", nil, url.Values{"username": {"alice@pve"}, "tfa-challenge": {challenge}, "password": {"totp:123456"}}))
	d = r.dataMap(t)
	if d["NeedTFA"] != nil || !strings.HasPrefix(d["ticket"].(string), "PVE:alice@pve:") {
		t.Fatalf("full login after TFA: %v", d)
	}
	a := &auth{ticket: d["ticket"].(string), csrf: d["CSRFPreventionToken"].(string)}
	e.mustOK(e.do("GET", "/cluster/resources", a, nil))

	// Challenges expire.
	r = e.mustOK(e.do("POST", "/access/ticket", nil, url.Values{"username": {"alice@pve"}, "password": {AlicePassword}}))
	challenge = r.dataMap(t)["ticket"].(string)
	e.clock.Advance(3 * time.Minute)
	r = e.do("POST", "/access/ticket", nil, url.Values{"username": {"alice@pve"}, "tfa-challenge": {challenge}, "password": {"totp:123456"}})
	if r.code != 401 {
		t.Fatalf("expired challenge accepted: %s", r.status)
	}
}

func TestTicketRenewalAndExpiry(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)

	e.clock.Advance(90 * time.Minute)
	r := e.mustOK(e.do("POST", "/access/ticket", nil, url.Values{"username": {"root@pam"}, "password": {a.ticket}}))
	renewed := &auth{ticket: r.dataMap(t)["ticket"].(string), csrf: r.dataMap(t)["CSRFPreventionToken"].(string)}
	if renewed.ticket == a.ticket {
		t.Fatal("renewal returned the same ticket")
	}
	// Renewal for a different user name is refused.
	if r := e.do("POST", "/access/ticket", nil, url.Values{"username": {"alice@pve"}, "password": {a.ticket}}); r.code != 401 {
		t.Fatalf("ticket renewed for another user: %s", r.status)
	}

	e.clock.Advance(31 * time.Minute) // original ticket now 2h01m old
	if r := e.do("GET", "/version", a, nil); r.code != 401 {
		t.Fatalf("expired ticket accepted: %s", r.status)
	}
	if r := e.do("POST", "/access/ticket", nil, url.Values{"username": {"root@pam"}, "password": {a.ticket}}); r.code != 401 {
		t.Fatalf("expired ticket renewed: %s", r.status)
	}
	e.mustOK(e.do("GET", "/version", renewed, nil))
}

func TestAPIToken(t *testing.T) {
	e := newEnv(t, Options{})
	tok := &auth{token: CITokenID + "=" + CITokenSecret}
	e.mustOK(e.do("GET", "/cluster/status", tok, nil))
	// No CSRF needed for token writes.
	r := e.mustOK(e.do("POST", "/nodes/pve1/qemu/105/status/start", tok, url.Values{}))
	if upid := r.data().(string); !strings.HasSuffix(upid, ":root@pam!ci:") {
		t.Fatalf("token task user: %s", upid)
	}
	if r := e.do("GET", "/version", &auth{token: CITokenID + "=11111111-0000-0000-0000-000000000000"}, nil); r.code != 401 {
		t.Fatalf("wrong secret accepted: %s", r.status)
	}

	// Privilege-separated token: only what both user and token ACL allow.
	mon := &auth{token: "alice@pve!monitor=11111111-1111-1111-1111-111111111111"}
	e.mustOK(e.do("GET", "/nodes/pve1/qemu/101/status/current", mon, nil))
	if r := e.do("GET", "/cluster/status", mon, nil); r.code != 403 {
		t.Fatalf("privsep token got Sys.Audit on /: %s", r.status)
	}
}

func TestPermissions(t *testing.T) {
	e := newEnv(t, Options{})
	aud := e.login("auditor@pve", AuditorPassword)
	r := e.mustOK(e.do("GET", "/cluster/resources", aud, nil))
	if len(r.dataList(t)) < 20 {
		t.Fatalf("auditor sees too few resources: %d", len(r.dataList(t)))
	}
	r = e.do("POST", "/nodes/pve1/qemu/101/status/stop", aud, url.Values{})
	if r.code != 403 || r.status != "403 Permission check failed (/vms/101, VM.PowerMgmt)" {
		t.Fatalf("auditor stop: %s", r.status)
	}
	r = e.mustOK(e.do("GET", "/access/permissions", aud, url.Values{"path": {"/vms/101"}}))
	p := r.dataMap(t)["/vms/101"].(map[string]any)
	if p["VM.Audit"] != float64(1) || p["VM.PowerMgmt"] != nil {
		t.Fatalf("auditor privs on /vms/101: %v", p)
	}
	// Users list without User.Modify/Sys.Audit on /access/groups: only self.
	// (PVEAuditor includes Sys.Audit, so the auditor sees all users.)
	if n := len(e.mustOK(e.do("GET", "/access/users", aud, nil)).dataList(t)); n != 4 {
		t.Fatalf("auditor user list: %d", n)
	}

	alice := e.loginAlice()
	// Pool "prod" grants PVEVMAdmin through group ops.
	e.mustOK(e.do("POST", "/nodes/pve2/qemu/102/status/reset", alice, url.Values{}))
	if r := e.do("POST", "/nodes/pve3/qemu/106/status/stop", alice, url.Values{}); r.code != 403 {
		t.Fatalf("alice stopped non-pool VM: %s", r.status)
	}
	perms := e.mustOK(e.do("GET", "/access/permissions", alice, nil)).dataMap(t)
	if _, ok := perms["/pool/prod"]; !ok {
		t.Fatalf("permissions lack /pool/prod: %v", perms)
	}
	if perms["/vms/101"].(map[string]any)["VM.PowerMgmt"] != float64(1) {
		t.Fatalf("pool member privileges missing: %v", perms["/vms/101"])
	}
}

func TestStatusLineReason(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	r := e.do("GET", "/nodes/pve1/qemu/999/config", a, nil)
	if r.status != "500 Configuration file 'nodes/pve1/qemu-server/999.conf' does not exist" {
		t.Fatalf("status line: %q", r.status)
	}
	if r.body["data"] != nil || !strings.HasSuffix(r.body["message"].(string), "\n") {
		t.Fatalf("error body: %s", r.raw)
	}
	r = e.do("GET", "/nodes/nosuch/status", a, nil)
	if r.code != 500 || !strings.Contains(r.status, "hostname lookup 'nosuch' failed") {
		t.Fatalf("unknown node: %s", r.status)
	}
	r = e.do("GET", "/nodes/pve1/qemu/abc/config", a, nil)
	if r.code != 400 || r.errors()["vmid"] == nil {
		t.Fatalf("bad vmid: %s %s", r.status, r.raw)
	}
}

func TestPermissionsPropagate(t *testing.T) {
	e := newEnv(t, Options{})
	e.srv.mu.Lock()
	e.srv.st.acl = append(e.srv.st.acl, &aclEntry{Path: "/storage", Type: "user", UGID: "auditor@pve", Role: "PVEDatastoreAdmin"})
	e.srv.mu.Unlock()
	aud := e.login("auditor@pve", AuditorPassword)
	perms := e.mustOK(e.do("GET", "/access/permissions", aud, nil)).dataMap(t)
	st := perms["/storage"].(map[string]any)
	if st["Datastore.Allocate"] != float64(0) {
		t.Fatalf("non-propagating privilege reported as %v", st["Datastore.Allocate"])
	}
	if perms["/"].(map[string]any)["Sys.Audit"] != float64(1) {
		t.Fatalf("propagating privilege: %v", perms["/"])
	}
}
