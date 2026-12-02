package mock

import (
	"net/url"
	"strings"
	"testing"
)

// miniSchema is a tiny hand-written tree in the shape of the PVE schema JSON.
const miniSchema = `[
 {"path":"/cluster","text":"cluster","info":{"GET":{"returns":{"type":"array"}}},"children":[
  {"path":"/cluster/fallback","text":"fallback","info":{},"children":[
   {"path":"/cluster/fallback/items","text":"rules","info":{
     "GET":{"parameters":{"additionalProperties":0},"returns":{"type":"array","items":{"type":"object"}}},
     "POST":{"parameters":{"additionalProperties":0,"properties":{"action":{"type":"string"}}},"returns":{"type":"null"}}}},
   {"path":"/cluster/fallback/settings","text":"options","info":{"GET":{"returns":{"type":"object"}}}}
  ]},
  {"path":"/cluster/nextid","text":"nextid","info":{"GET":{"parameters":{"additionalProperties":0,"properties":{"vmid":{"type":"integer","optional":1,"minimum":100}}},"returns":{"type":"integer"}}}},
  {"path":"/cluster/ha","text":"ha","info":{"GET":{"returns":{"type":"array"}}},"children":[
   {"path":"/cluster/ha/rules","text":"rules","info":{"GET":{"returns":{"type":"array"}}}}
  ]},
  {"path":"/cluster/sdn","text":"sdn","info":{"GET":{"returns":{"type":"array"}}},"children":[
   {"path":"/cluster/sdn/fabrics","text":"fabrics","info":{"GET":{"returns":{"type":"array"}}},"children":[
    {"path":"/cluster/sdn/fabrics/node","text":"node","info":{"GET":{"returns":{"type":"array"}}}}
   ]}
  ]}
 ]},
 {"path":"/nodes","text":"nodes","info":{"GET":{"returns":{"type":"array"}}},"children":[
  {"path":"/nodes/{node}","text":"{node}","info":{"GET":{"returns":{"type":"array"}}},"children":[
   {"path":"/nodes/{node}/time","text":"time","info":{"GET":{"returns":{"type":"object"}},"PUT":{"returns":{"type":"null"}}}}
  ]}
 ]}
]`

func TestVersionDifferences(t *testing.T) {
	v9 := newEnv(t, Options{Version: "9.1", SchemaJSON: []byte(miniSchema)})
	a9 := v9.login("root@pam", RootPassword)
	if v := v9.mustOK(v9.do("GET", "/version", a9, nil)).dataMap(t); v["release"] != "9.1" || v["version"] != "9.1.1" {
		t.Fatalf("9.1 version: %v", v)
	}
	if rules := v9.mustOK(v9.do("GET", "/cluster/ha/rules", a9, nil)).dataList(t); len(rules) == 0 || rules[0]["type"] != "node-affinity" {
		t.Fatalf("9.1 ha rules: %v", rules)
	}
	if r := v9.do("GET", "/cluster/ha/groups", a9, nil); r.code != 500 {
		t.Fatalf("9.1 ha groups should be migrated to rules: %s", r.raw)
	}
	v9.mustOK(v9.do("GET", "/cluster/sdn/fabrics", a9, nil))
	v9.mustOK(v9.do("GET", "/cluster/sdn/fabrics/node", a9, nil)) // via schema fallback

	v8 := newEnv(t, Options{Version: "8.4", SchemaJSON: []byte(miniSchema)})
	a8 := v8.login("root@pam", RootPassword)
	if v := v8.mustOK(v8.do("GET", "/version", a8, nil)).dataMap(t); v["release"] != "8.4" {
		t.Fatalf("8.4 version: %v", v)
	}
	for _, p := range []string{"/cluster/ha/rules", "/cluster/sdn/fabrics", "/cluster/sdn/fabrics/node"} {
		r := v8.do("GET", p, a8, nil)
		if r.code != 501 || r.status != "501 Method 'GET "+p+"' not implemented" {
			t.Fatalf("8.4 %s: %s", p, r.status)
		}
	}
	groups := v8.mustOK(v8.do("GET", "/cluster/ha/groups", a8, nil)).dataList(t)
	if len(groups) != 1 || groups[0]["group"] != "prod-nodes" {
		t.Fatalf("8.4 ha groups: %v", groups)
	}
	for _, r := range v8.mustOK(v8.do("GET", "/cluster/ha/resources", a8, nil)).dataList(t) {
		if r["group"] != "prod-nodes" {
			t.Fatalf("8.4 ha resource without group: %v", r)
		}
	}
	ns := v8.mustOK(v8.do("GET", "/nodes/pve1/status", a8, nil)).dataMap(t)
	if !strings.HasPrefix(ns["pveversion"].(string), "pve-manager/8.4") {
		t.Fatalf("8.4 pveversion: %v", ns["pveversion"])
	}
	// 8.4 has no "decade" RRD timeframe.
	if r := v8.do("GET", "/nodes/pve1/rrddata", a8, url.Values{"timeframe": {"decade"}}); r.code != 400 {
		t.Fatalf("8.4 decade timeframe: %s", r.status)
	}
	roles := v8.mustOK(v8.do("GET", "/access/roles", a8, nil)).dataList(t)
	for _, r := range roles {
		if r["roleid"] == "Administrator" && !strings.Contains(r["privs"].(string), "VM.Monitor") {
			t.Fatalf("8.4 Administrator privs lack VM.Monitor: %v", r["privs"])
		}
	}
}

func TestExtJSWrapper(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	r := e.do("GET", "/api2/extjs/version", a, nil)
	if r.code != 200 || r.body["success"] != float64(1) || r.dataMap(t)["release"] != "9.3" {
		t.Fatalf("extjs success: %s %s", r.status, r.raw)
	}
	r = e.do("GET", "/api2/extjs/nodes/pve1/qemu/999/config", a, nil)
	if r.code != 200 || r.body["success"] != float64(0) || r.body["data"] != nil ||
		!strings.Contains(r.body["message"].(string), "does not exist") || r.body["status"] != float64(500) {
		t.Fatalf("extjs error: %s %s", r.status, r.raw)
	}
	r = e.do("PUT", "/api2/extjs/nodes/pve1/qemu/105/config", a, url.Values{"cores": {"x"}})
	if r.code != 200 || r.body["success"] != float64(0) || r.errors()["cores"] == nil {
		t.Fatalf("extjs param error: %s %s", r.status, r.raw)
	}
	r = e.do("GET", "/api2/extjs/nodes/pve1/tasks", a, url.Values{"limit": {"2"}})
	if r.body["total"] == nil || len(r.dataList(t)) != 2 {
		t.Fatalf("extjs total: %s", r.raw)
	}
	// Unauthenticated extjs requests also use the wrapper.
	r = e.do("GET", "/api2/extjs/version", nil, nil)
	if r.code != 200 || r.body["success"] != float64(0) || r.body["status"] != float64(401) {
		t.Fatalf("extjs 401: %s %s", r.status, r.raw)
	}
}

func TestSchemaFallback(t *testing.T) {
	e := newEnv(t, Options{SchemaJSON: []byte(miniSchema)})
	a := e.login("root@pam", RootPassword)

	if l := e.mustOK(e.do("GET", "/cluster/fallback/items", a, nil)).data(); l == nil || len(l.([]any)) != 0 {
		t.Fatalf("array fallback: %v", l)
	}
	if m := e.mustOK(e.do("GET", "/cluster/fallback/settings", a, nil)).data(); m == nil || len(m.(map[string]any)) != 0 {
		t.Fatalf("object fallback: %v", m)
	}
	e.mustOK(e.do("GET", "/nodes/pve2/time", a, nil))
	r := e.do("POST", "/cluster/fallback/items", a, url.Values{"action": {"ACCEPT"}})
	if r.code != 501 || !strings.Contains(r.status, "valid PVE API call but not implemented by the mock") {
		t.Fatalf("write fallback: %s", r.status)
	}
	r = e.do("DELETE", "/cluster/fallback/items", a, nil)
	if r.code != 501 || r.status != "501 Method 'DELETE /cluster/fallback/items' not implemented" {
		t.Fatalf("undefined method: %s", r.status)
	}
	r = e.do("GET", "/no/such/path", a, nil)
	if r.code != 501 || r.status != "501 Method 'GET /no/such/path' not implemented" {
		t.Fatalf("unknown path: %s", r.status)
	}
	// Fallback paths still need authentication.
	if r := e.do("GET", "/cluster/fallback/items", nil, nil); r.code != 401 {
		t.Fatalf("fallback without auth: %s", r.status)
	}
	// Implemented endpoints are validated against the schema when loaded.
	r = e.do("GET", "/cluster/nextid", a, url.Values{"vmid": {"abc"}})
	if r.code != 400 || r.errors()["vmid"] != "type check ('integer') failed - got 'abc'" {
		t.Fatalf("schema validation: %s %s", r.status, r.raw)
	}
	r = e.do("GET", "/cluster/nextid", a, url.Values{"vmid": {"5"}})
	if r.code != 400 || r.errors()["vmid"] != "value must have a minimum value of 100" {
		t.Fatalf("schema minimum: %s %s", r.status, r.raw)
	}
	r = e.do("GET", "/cluster/nextid", a, url.Values{"bogus": {"1"}})
	if r.code != 400 || r.errors()["bogus"] == nil {
		t.Fatalf("schema additionalProperties: %s %s", r.status, r.raw)
	}

	// Without a schema, unimplemented paths are 501 too.
	plain := newEnvSchema(t, Options{}, false)
	pa := plain.login("root@pam", RootPassword)
	if r := plain.do("GET", "/cluster/fallback/items", pa, nil); r.code != 501 {
		t.Fatalf("no-schema fallback: %s", r.status)
	}
}
