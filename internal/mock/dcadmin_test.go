package mock

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDatacenterOptions(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	e.mustOK(e.do("PUT", "/cluster/options", a, url.Values{
		"bwlimit":         {"default=1000,clone=2048.5"},
		"next-id":         {"lower=200,upper=300,unique=1"},
		"user-tag-access": {"user-allow=list,user-allow-list=a;b"},
		"registered-tags": {"reg1;reg2"},
		"token-policy":    {"require-expiry=1,max-lifetime=86400"},
		"max_workers":     {"4"},
		"consent-text":    {base64.StdEncoding.EncodeToString([]byte("# Hi"))},
	}))
	o := e.mustOK(e.do("GET", "/cluster/options", a, nil)).dataMap(t)
	if o["bwlimit"] != "default=1000,clone=2048.5" || o["max_workers"] != "4" {
		t.Fatalf("strings %v %v", o["bwlimit"], o["max_workers"])
	}
	nid := o["next-id"].(map[string]any)
	if nid["lower"] != "200" || num64(nid["unique"]) != 1 {
		t.Fatalf("next-id %v", nid)
	}
	uta := o["user-tag-access"].(map[string]any)
	if l, _ := uta["user-allow-list"].([]any); len(l) != 2 {
		t.Fatalf("user-allow-list %v", uta)
	}
	if l, _ := o["registered-tags"].([]any); len(l) != 2 {
		t.Fatalf("registered-tags %v", o["registered-tags"])
	}
	tags := o["allowed-tags"].([]any)
	if !strings.Contains(strings.Trim(strings.Join(anyStrings(tags), ","), ","), "reg1") {
		t.Fatalf("allowed-tags %v", tags)
	}
	if lab, _ := o["location"].(string); !strings.HasPrefix(lab, "latitude=") {
		t.Fatalf("location %v", o["location"])
	}
	for _, c := range []struct {
		k, v, want string
	}{
		{"consent-text", "plain text", "regex"},
		{"mac_prefix", "03:00", "unicast"},
		{"location", "lat=1,lon=2", "location.latitude: property is missing"},
		{"crs", "ha=fast", "enumeration"},
		{"keyboard", "xx", "enumeration"},
	} {
		r := e.do("PUT", "/cluster/options", a, url.Values{c.k: {c.v}})
		if r.code != 400 || !strings.Contains(r.raw, c.want) {
			t.Fatalf("%s=%s: %d %s", c.k, c.v, r.code, r.raw)
		}
	}
	if r := e.do("PUT", "/cluster/options", a, url.Values{"next-id": {"lower=300,upper=200"}}); r.code != 500 ||
		!strings.Contains(r.raw, "upper boundary (200) must be greater than lower boundary (300)") {
		t.Fatalf("next-id order: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", "/cluster/options", a, url.Values{"delete": {"next-id,registered-tags"}}))
	o = e.mustOK(e.do("GET", "/cluster/options", a, nil)).dataMap(t)
	if o["next-id"] != nil || o["registered-tags"] != nil {
		t.Fatalf("delete %v", o)
	}
}

func anyStrings(l []any) []string {
	out := []string{}
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func TestACME(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	tok := &auth{token: CITokenID + "=" + CITokenSecret}
	if r := e.do("GET", "/cluster/acme/account/default", tok, nil); r.code != 403 || !strings.Contains(r.raw, "user != root@pam") {
		t.Fatalf("token account read: %d %s", r.code, r.raw)
	}
	acc := e.mustOK(e.do("GET", "/cluster/acme/account/default", a, nil)).dataMap(t)
	if acc["directory"] != leProd || acc["account"].(map[string]any)["status"] != "valid" {
		t.Fatalf("account %v", acc)
	}
	meta := e.mustOK(e.do("GET", "/cluster/acme/meta", a, url.Values{"directory": {mockCA}})).dataMap(t)
	if num64(meta["externalAccountRequired"]) != 1 {
		t.Fatalf("meta %v", meta)
	}
	// without accepting the terms the registration fails, with them it works
	up := e.mustOK(e.do("POST", "/cluster/acme/account", a, url.Values{"name": {"staging"}, "contact": {"a@b.example"},
		"directory": {leStaging}})).data().(string)
	e.clock.Advance(3 * time.Second)
	if _, exit := e.taskStatus(a, up); !strings.Contains(exit, "terms of service") {
		t.Fatalf("no tos: %s", exit)
	}
	up = e.mustOK(e.do("POST", "/cluster/acme/account", a, url.Values{"name": {"eab"}, "contact": {"a@b.example"},
		"directory": {mockCA}, "tos_url": {acmeCAs[mockCA].tos}})).data().(string)
	e.clock.Advance(3 * time.Second)
	if _, exit := e.taskStatus(a, up); !strings.Contains(exit, "External Account Binding") {
		t.Fatalf("no eab: %s", exit)
	}
	up = e.mustOK(e.do("POST", "/cluster/acme/account", a, url.Values{"name": {"staging"}, "contact": {"a@b.example"},
		"directory": {leStaging}, "tos_url": {acmeCAs[leStaging].tos}})).data().(string)
	e.clock.Advance(3 * time.Second)
	if _, exit := e.taskStatus(a, up); exit != "OK" {
		t.Fatalf("register: %s", exit)
	}
	if l := e.mustOK(e.do("GET", "/cluster/acme/account", tok, nil)).dataList(t); len(l) != 2 {
		t.Fatalf("accounts %v", l)
	}
	up = e.mustOK(e.do("DELETE", "/cluster/acme/account/staging", a, nil)).data().(string)
	e.clock.Advance(2 * time.Second)
	if r := e.do("GET", "/cluster/acme/account/staging", a, nil); r.code != 500 {
		t.Fatalf("deactivated: %d", r.code)
	}

	// plugins: data goes in base64 and comes back decoded; standalone is built in
	data := base64.StdEncoding.EncodeToString([]byte("HETZNER_TOKEN=x"))
	e.mustOK(e.do("POST", "/cluster/acme/plugins", tok, url.Values{"id": {"hz"}, "type": {"dns"}, "api": {"hetznercloud"}, "data": {data}}))
	p := e.mustOK(e.do("GET", "/cluster/acme/plugins/hz", tok, nil)).dataMap(t)
	if p["data"] != "HETZNER_TOKEN=x" || p["digest"] == nil {
		t.Fatalf("plugin %v", p)
	}
	if r := e.do("POST", "/cluster/acme/plugins", tok, url.Values{"id": {"hz"}, "type": {"dns"}, "api": {"cf"}}); !strings.Contains(r.raw, "already exists") {
		t.Fatalf("dup: %s", r.raw)
	}
	if r := e.do("PUT", "/cluster/acme/plugins/hz", tok, url.Values{"validation-delay": {"5"}, "digest": {"x"}}); !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("digest: %s", r.raw)
	}
	if r := e.do("PUT", "/cluster/acme/plugins/standalone", tok, url.Values{"validation-delay": {"5"}}); !strings.Contains(r.raw, "unexpected property 'validation-delay'") {
		t.Fatalf("standalone: %s", r.raw)
	}
	e.mustOK(e.do("DELETE", "/cluster/acme/plugins/hz", tok, nil))
	l := e.mustOK(e.do("GET", "/cluster/acme/plugins", tok, nil)).dataList(t)
	if len(l) != 2 || l[0]["plugin"] != "standalone" {
		t.Fatalf("plugins %v", l)
	}
	if r := e.do("GET", "/cluster/acme/plugins/nope", tok, nil); !strings.Contains(r.raw, "ACME plugin 'nope' not defined") {
		t.Fatalf("missing: %s", r.raw)
	}
}

func TestMetricServers(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	l := e.mustOK(e.do("GET", "/cluster/metrics/server", a, nil)).dataList(t)
	if len(l) != 2 || l[1]["id"] != "influx" || l[1]["token"] != nil || num64(l[1]["disable"]) != 1 {
		t.Fatalf("list %v", l)
	}
	g := e.mustOK(e.do("GET", "/cluster/metrics/server/influx", a, nil)).dataMap(t)
	if g["token"] != nil || g["bucket"] != "pve" || g["digest"] != nil {
		t.Fatalf("get %v", g)
	}
	if r := e.do("POST", "/cluster/metrics/server/o1", a, url.Values{"type": {"opentelemetry"}, "server": {"192.0.2.1"}, "port": {"4318"}, "disable": {"1"}}); !strings.Contains(r.raw, "Connection test failed") {
		t.Fatalf("otel test: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/cluster/metrics/server/o1", a, url.Values{"type": {"opentelemetry"}, "server": {"otel.lab.example"}, "port": {"4318"},
		"otel-headers": {base64.StdEncoding.EncodeToString([]byte(`{"X-A":"1"}`))}}))
	if r := e.do("PUT", "/cluster/metrics/server/o1", a, url.Values{"port": {"4319"}}); r.code != 400 {
		t.Fatalf("server missing: %d", r.code)
	}
	if r := e.do("PUT", "/cluster/metrics/server/o1", a, url.Values{"server": {"x"}, "port": {"1"}, "path": {"a"}}); !strings.Contains(r.raw, "unexpected property 'path'") {
		t.Fatalf("wrong type key: %s", r.raw)
	}
	if r := e.do("PUT", "/cluster/metrics/server/influx", a, url.Values{"server": {"192.0.2.9"}, "port": {"8086"}, "delete": {"disable"}}); !strings.Contains(r.raw, "Can't connect") {
		t.Fatalf("enable test: %s", r.raw)
	}
	e.mustOK(e.do("DELETE", "/cluster/metrics/server/o1", a, nil))
	if r := e.do("DELETE", "/cluster/metrics/server/o1", a, nil); !strings.Contains(r.raw, "cannot lookup undefined type") {
		t.Fatalf("delete missing: %s", r.raw)
	}
}

func TestMappings(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	// two entries, each with commas inside: array items must survive the form encoding
	e.mustOK(e.do("POST", "/cluster/mapping/pci", a, url.Values{"id": {"nic"}, "description": {"I210"},
		"map": {"node=pve1,path=0000:02:00.0,id=8086:1533,iommugroup=3", "node=pve2,path=0000:02:00.0,id=1111:2222,iommugroup=3"}}))
	m := e.mustOK(e.do("GET", "/cluster/mapping/pci/nic", a, nil)).dataMap(t)
	if l, _ := m["map"].([]any); len(l) != 2 {
		t.Fatalf("map %v", m)
	}
	checks := func(kind, node, id string) []any {
		for _, x := range e.mustOK(e.do("GET", "/cluster/mapping/"+kind, a, url.Values{"check-node": {node}})).dataList(t) {
			if x["id"] == id {
				if kind == "usb" {
					return x["errors"].([]any)
				}
				return x["checks"].([]any)
			}
		}
		t.Fatalf("%s %s missing", kind, id)
		return nil
	}
	if c := checks("pci", "pve1", "nic"); len(c) != 0 {
		t.Fatalf("pve1 checks %v", c)
	}
	if c := checks("pci", "pve2", "nic"); len(c) != 1 || !strings.Contains(c[0].(map[string]any)["message"].(string), "'id' does not match") {
		t.Fatalf("pve2 checks %v", c)
	}
	if c := checks("pci", "pve3", "nic"); len(c) != 1 || c[0].(map[string]any)["severity"] != "warning" {
		t.Fatalf("pve3 checks %v", c)
	}
	if c := checks("dir", "pve2", "shared"); len(c) != 0 {
		t.Fatalf("dir pve2 %v", c)
	}
	if c := checks("usb", "pve1", "zigbee"); len(c) != 0 {
		t.Fatalf("usb pve1 %v", c)
	}
	if r := e.do("PUT", "/cluster/mapping/pci/nic", a, url.Values{"description": {"x"}}); !strings.Contains(r.raw, "missing value for required option 'map'") {
		t.Fatalf("put without map: %s", r.raw)
	}
	if r := e.do("PUT", "/cluster/mapping/pci/nic", a, url.Values{"map": {"node=pve1,path=zz,id=8086:1533"}}); r.code != 400 || r.errors()["map[0]"] == nil {
		t.Fatalf("bad entry: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", "/cluster/mapping/pci/nic", a, url.Values{"map": {"node=pve3,path=0000:02:00.0,id=8086:1533,iommugroup=3"}, "mdev": {"1"}}))
	m = e.mustOK(e.do("GET", "/cluster/mapping/pci/nic", a, nil)).dataMap(t)
	if l, _ := m["map"].([]any); len(l) != 1 || m["description"] != "I210" || num64(m["mdev"]) != 1 {
		t.Fatalf("replaced %v", m)
	}
	if r := e.do("POST", "/cluster/mapping/pci", a, url.Values{"id": {"nic"}, "map": {"node=pve1,path=0000:02:00.0,id=8086:1533"}}); !strings.Contains(r.raw, "pci ID 'nic' already defined") {
		t.Fatalf("dup: %s", r.raw)
	}
	if r := e.do("POST", "/cluster/mapping/dir", a, url.Values{"id": {"d2"}, "map": {"node=pve1,path=/nothere"}}); !strings.Contains(r.raw, "Path /nothere does not exist") {
		t.Fatalf("dir path: %s", r.raw)
	}
	if r := e.do("POST", "/cluster/mapping/usb", a, url.Values{"id": {"u2"}}); r.code != 400 {
		t.Fatalf("usb without map: %d", r.code)
	}
	e.mustOK(e.do("DELETE", "/cluster/mapping/pci/nic", a, nil))
	e.mustOK(e.do("DELETE", "/cluster/mapping/pci/nic", a, nil)) // PVE: no error
	if r := e.do("GET", "/cluster/mapping/pci/nic", a, nil); !strings.Contains(r.raw, "mapping 'nic' not found") {
		t.Fatalf("gone: %s", r.raw)
	}
}

func TestCustomCPUModels(t *testing.T) {
	old := newEnv(t, Options{Version: "9.1"})
	oa := old.login("root@pam", RootPassword)
	if r := old.do("GET", "/cluster/qemu/custom-cpu-models", oa, nil); r.code != 501 {
		t.Fatalf("9.1: %d", r.code)
	}
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	if r := e.do("POST", "/cluster/qemu/custom-cpu-models", a, url.Values{"cputype": {"x2"}}); r.errors()["reported-model"] == nil {
		t.Fatalf("reported-model required: %s", r.raw)
	}
	e.mustOK(e.do("POST", "/cluster/qemu/custom-cpu-models", a, url.Values{"cputype": {"custom-win"}, "reported-model": {"kvm64"},
		"hidden": {"1"}, "flags": {"+aes"}, "hv-vendor-id": {"proxmox"}}))
	if r := e.do("POST", "/cluster/qemu/custom-cpu-models", a, url.Values{"cputype": {"win"}, "reported-model": {"kvm64"}}); !strings.Contains(r.raw, "custom CPU model 'win' already exists") {
		t.Fatalf("dup: %s", r.raw)
	}
	m := e.mustOK(e.do("GET", "/cluster/qemu/custom-cpu-models/win", a, nil)).dataMap(t)
	if m["cputype"] != "custom-win" || num64(m["hidden"]) != 1 {
		t.Fatalf("get %v", m)
	}
	e.mustOK(e.do("PUT", "/cluster/qemu/custom-cpu-models/custom-win", a, url.Values{"delete": {"hidden,flags"}, "level": {"13"}, "digest": {m["digest"].(string)}}))
	if r := e.do("PUT", "/cluster/qemu/custom-cpu-models/win", a, url.Values{"level": {"1"}, "digest": {m["digest"].(string)}}); !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("stale: %s", r.raw)
	}
	caps := e.mustOK(e.do("GET", "/nodes/pve1/capabilities/qemu/cpu", a, nil)).dataList(t)
	found := false
	for _, c := range caps {
		found = found || c["name"] == "custom-win" && num64(c["custom"]) == 1
	}
	if !found {
		t.Fatalf("not offered to VMs: %v", caps)
	}
	e.mustOK(e.do("DELETE", "/cluster/qemu/custom-cpu-models/win", a, nil))
	if r := e.do("DELETE", "/cluster/qemu/custom-cpu-models/win", a, nil); !strings.Contains(r.raw, "does not exist") {
		t.Fatalf("delete missing: %s", r.raw)
	}
}

func TestSubscriptionWrites(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	if r := e.do("PUT", "/nodes/pve2/subscription", a, url.Values{"key": {"nope"}}); r.code != 400 {
		t.Fatalf("pattern: %d", r.code)
	}
	if r := e.do("PUT", "/nodes/pve2/subscription", a, url.Values{"key": {"pve4b-1234567890"}}); r.code != 500 {
		t.Fatalf("invalid key: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", "/nodes/pve2/subscription", a, url.Values{"key": {"pve4b-0234567890"}}))
	s := e.mustOK(e.do("GET", "/nodes/pve2/subscription", a, nil)).dataMap(t)
	if s["status"] != "active" || s["level"] != "b" || num64(s["sockets"]) != 4 {
		t.Fatalf("active %v", s)
	}
	e.mustOK(e.do("POST", "/nodes/pve2/subscription", a, url.Values{"force": {"1"}}))
	e.mustOK(e.do("DELETE", "/nodes/pve2/subscription", a, nil))
	if s := e.mustOK(e.do("GET", "/nodes/pve2/subscription", a, nil)).dataMap(t); s["status"] != "notfound" {
		t.Fatalf("removed %v", s)
	}
}
