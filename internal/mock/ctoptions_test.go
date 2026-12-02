package mock

import (
	"net/url"
	"testing"
)

// Container options: features need root@pam (except nesting), env round-trips with NUL separators,
// time zones are checked. Behaviour observed on PVE 9.3.1.
func TestContainerOptions(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	tok := &auth{token: CITokenID + "=" + CITokenSecret} // root's token is not root@pam
	ct := "/nodes/pve1/lxc/203/config"

	e.mustOK(e.do("PUT", ct, tok, url.Values{"features": {"nesting=0"}}))
	if r := e.do("PUT", ct, tok, url.Values{"features": {"nesting=1,keyctl=1"}}); r.code != 403 {
		t.Fatalf("keyctl by a token: %d", r.code)
	}
	e.mustOK(e.do("PUT", ct, root, url.Values{"features": {"nesting=1,keyctl=1"}}))
	if r := e.do("PUT", ct, tok, url.Values{"delete": {"features"}}); r.code != 403 {
		t.Fatalf("removing keyctl by a token: %d", r.code)
	}
	e.mustOK(e.do("PUT", ct, root, url.Values{"features": {"nesting=1"}}))

	e.mustOK(e.do("PUT", ct, root, url.Values{"env": {"FOO=1\x00BAR=two words"}, "timezone": {"host"}}))
	cfg := e.mustOK(e.do("GET", ct, root, nil)).dataMap(t)
	if cfg["env"] != "FOO=1\x00BAR=two words" || cfg["timezone"] != "host" {
		t.Fatalf("env/timezone: %q %q", cfg["env"], cfg["timezone"])
	}
	if r := e.do("PUT", ct, root, url.Values{"timezone": {"nowhere"}}); r.code != 400 {
		t.Fatalf("bad time zone: %d", r.code)
	}
	e.mustOK(e.do("PUT", ct, root, url.Values{"delete": {"env,timezone"}}))
}

func TestContainerMounts(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	tok := &auth{token: CITokenID + "=" + CITokenSecret}
	ct := "/nodes/pve3/lxc/202/config"
	cfg := e.mustOK(e.do("GET", ct, root, nil)).dataMap(t)
	if cfg["mp0"] != "/srv/prometheus,mp=/var/lib/prometheus,backup=0" {
		t.Fatalf("bind mount: %v", cfg["mp0"])
	}
	if r := e.do("PUT", ct, tok, url.Values{"mp0": {"/srv/prometheus,mp=/var/lib/prometheus,backup=0,ro=1"}}); r.code != 403 {
		t.Fatalf("bind mount change by a token: %d", r.code)
	}
	e.mustOK(e.do("PUT", ct, root, url.Values{"mp0": {"/srv/prometheus,mp=/var/lib/prometheus,backup=0,shared=1"}}))

	// an unused volume whose storage is gone can still be removed (9.3)
	e.srv.st.guests[202].Config["unused0"] = "gone:vm-202-disk-9"
	e.mustOK(e.do("PUT", ct, root, url.Values{"delete": {"unused0"}}))
	if cfg := e.mustOK(e.do("GET", ct, root, nil)).dataMap(t); cfg["unused0"] != nil {
		t.Fatalf("unused0 still there: %v", cfg["unused0"])
	}
}
