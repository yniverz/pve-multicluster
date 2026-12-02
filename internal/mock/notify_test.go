package mock

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func notifNames(l []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, x := range l {
		out[x["name"].(string)] = x
	}
	return out
}

func TestNotificationTargets(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	B := "/cluster/notifications"
	ts := notifNames(e.mustOK(e.do("GET", B+"/targets", a, nil)).dataList(t))
	if ts["mail-to-root"]["origin"] != "builtin" || ts["phone"]["type"] != "gotify" || ts["chat-hook"] == nil {
		t.Fatalf("targets %v", ts)
	}
	// recipients required, names shared with matchers, user IDs checked
	if r := e.do("POST", B+"/endpoints/sendmail", a, url.Values{"name": {"t1"}}); r.code != 400 || !strings.Contains(r.raw, "at least provide one recipient") {
		t.Fatalf("no recipient: %d %s", r.code, r.raw)
	}
	if r := e.do("POST", B+"/endpoints/sendmail", a, url.Values{"name": {"backup-failures"}, "mailto": {"a@b.example"}}); r.code != 400 || !strings.Contains(r.raw, "same name already exists") {
		t.Fatalf("dup: %d %s", r.code, r.raw)
	}
	if r := e.do("POST", B+"/endpoints/sendmail", a, url.Values{"name": {"t1"}, "mailto-user": {"nouser"}}); r.code != 400 || r.errors()["mailto-user[0]"] == nil {
		t.Fatalf("user: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("POST", B+"/endpoints/sendmail", a, url.Values{"name": {"t1"}, "mailto": {"a@b.example", "c@d.example"}, "author": {"X"}}))
	g := e.mustOK(e.do("GET", B+"/endpoints/sendmail/t1", a, nil)).dataMap(t)
	if l, _ := g["mailto"].([]any); len(l) != 2 || g["origin"] != "user-created" || len(g["digest"].(string)) != 64 {
		t.Fatalf("get %v", g)
	}
	// delete is an array of key names; unknown names fail like PVE's serde error
	if r := e.do("PUT", B+"/endpoints/sendmail/t1", a, url.Values{"delete": {"server"}}); r.code != 500 || !strings.Contains(r.raw, "unknown variant `server`, expected one of `author`") {
		t.Fatalf("bad delete: %d %s", r.code, r.raw)
	}
	if r := e.do("PUT", B+"/endpoints/sendmail/t1", a, url.Values{"digest": {strings.Repeat("0", 64)}, "comment": {"x"}}); r.code != 400 || !strings.Contains(r.raw, "detected modified configuration") {
		t.Fatalf("digest: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", B+"/endpoints/sendmail/t1", a, url.Values{"delete": {"author", "comment"}, "disable": {"1"}, "digest": {g["digest"].(string)}}))
	g = e.mustOK(e.do("GET", B+"/endpoints/sendmail/t1", a, nil)).dataMap(t)
	if g["author"] != nil || num64(g["disable"]) != 1 {
		t.Fatalf("after put %v", g)
	}
	if r := e.do("PUT", B+"/endpoints/sendmail/t1", a, url.Values{"delete": {"mailto"}}); r.code != 400 {
		t.Fatalf("last recipient: %d %s", r.code, r.raw)
	}
	// secrets never come back; SMTP mode cannot be deleted, port is a u16
	s := e.mustOK(e.do("GET", B+"/endpoints/smtp/office-smtp", a, nil)).dataMap(t)
	if s["password"] != nil || s["mode"] != "starttls" {
		t.Fatalf("smtp %v", s)
	}
	if r := e.do("PUT", B+"/endpoints/smtp/office-smtp", a, url.Values{"delete": {"mode"}}); r.code != 500 {
		t.Fatalf("delete mode: %d %s", r.code, r.raw)
	}
	if r := e.do("PUT", B+"/endpoints/smtp/office-smtp", a, url.Values{"port": {"70000"}}); r.code != 500 || !strings.Contains(r.raw, "expected u16") {
		t.Fatalf("port: %d %s", r.code, r.raw)
	}
	if r := e.do("GET", B+"/endpoints/gotify/office-smtp", a, nil); r.code != 404 {
		t.Fatalf("wrong type: %d", r.code)
	}
	// webhook: headers base64 inside the property string, secrets kept by name
	w := e.mustOK(e.do("GET", B+"/endpoints/webhook/chat-hook", a, nil)).dataMap(t)
	if sec, _ := w["secret"].([]any); len(sec) != 1 || sec[0] != "name=token" {
		t.Fatalf("secret %v", w["secret"])
	}
	if r := e.do("PUT", B+"/endpoints/webhook/chat-hook", a, url.Values{"header": {"name=X,value=!!"}}); r.code != 400 || !strings.Contains(r.raw, "valid base64") {
		t.Fatalf("header: %d %s", r.code, r.raw)
	}
	if r := e.do("PUT", B+"/endpoints/webhook/chat-hook", a, url.Values{"secret": {"name=ghost"}}); r.code != 400 || !strings.Contains(r.raw, "secret 'ghost' not known") {
		t.Fatalf("secret: %d %s", r.code, r.raw)
	}
	before := w["digest"]
	e.mustOK(e.do("PUT", B+"/endpoints/webhook/chat-hook", a, url.Values{"secret": {"name=token", "name=new,value=" + base64.StdEncoding.EncodeToString([]byte("n"))}}))
	w = e.mustOK(e.do("GET", B+"/endpoints/webhook/chat-hook", a, nil)).dataMap(t)
	if sec, _ := w["secret"].([]any); len(sec) != 2 || w["digest"] != before {
		t.Fatalf("secrets kept %v, digest %v→%v", w["secret"], before, w["digest"])
	}
	// tests: disabled targets are tested too; unreachable servers report the connection error
	e.mustOK(e.do("POST", B+"/targets/t1/test", a, nil))
	e.mustOK(e.do("PUT", B+"/endpoints/gotify/phone", a, url.Values{"server": {"http://127.0.0.1:1"}}))
	if r := e.do("POST", B+"/targets/phone/test", a, nil); r.code != 500 || !strings.Contains(r.raw, "could not test target: HTTP request failed") {
		t.Fatalf("test: %d %s", r.code, r.raw)
	}
	if r := e.do("POST", B+"/targets/nope/test", a, nil); r.code != 404 {
		t.Fatalf("test missing: %d", r.code)
	}
	// referenced targets cannot be removed; built-ins reset
	if r := e.do("DELETE", B+"/endpoints/gotify/phone", a, nil); r.code != 400 || !strings.Contains(r.raw, "referenced by: backup-failures") {
		t.Fatalf("referenced: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", B+"/endpoints/sendmail/mail-to-root", a, url.Values{"comment": {"changed"}}))
	if o := e.mustOK(e.do("GET", B+"/endpoints/sendmail/mail-to-root", a, nil)).dataMap(t)["origin"]; o != "modified-builtin" {
		t.Fatalf("origin %v", o)
	}
	e.mustOK(e.do("DELETE", B+"/endpoints/sendmail/mail-to-root", a, nil))
	m := e.mustOK(e.do("GET", B+"/endpoints/sendmail/mail-to-root", a, nil)).dataMap(t)
	if m["origin"] != "builtin" || !strings.HasPrefix(m["comment"].(string), "Send mails") {
		t.Fatalf("reset %v", m)
	}
	e.mustOK(e.do("DELETE", B+"/endpoints/sendmail/mail-to-root", a, nil))
	e.mustOK(e.do("DELETE", B+"/endpoints/sendmail/t1", a, nil))
	if r := e.do("DELETE", B+"/endpoints/sendmail/t1", a, nil); r.code != 404 {
		t.Fatalf("delete twice: %d", r.code)
	}
}

func TestNotificationMatchers(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	B := "/cluster/notifications"
	ms := notifNames(e.mustOK(e.do("GET", B+"/matchers", a, nil)).dataList(t))
	if ms["default-matcher"]["origin"] != "builtin" || ms["night-escalation"]["expression"] == nil {
		t.Fatalf("matchers %v", ms)
	}
	for _, c := range []struct {
		k, v, code, want string
	}{
		{"target", "ghost", "404", "endpoint 'ghost' does not exist"},
		{"match-field", "type=vzdump", "500", "invalid match-field statement"},
		{"match-field", "regex:type=([a", "500", "invalid regex"},
		{"match-severity", "fatal", "500", "invalid severity fatal"},
		{"match-calendar", "sat,sun", "500", "could not parse schedule"},
		{"match-calendar", "sat 22-6", "500", "end time before start time"},
		{"expression", `{"foo":1}`, "400", "unknown variant `foo`"},
		{"expression", `{"all-of":[]}`, "400", "may not contain an empty 'all-of' rule"},
		{"expression", `{"match":{"type":"field","field":"type","value":"x"}}`, "400", "untagged enum FieldMatcher"},
		{"expression", `{"match":{"type":"severity"}}`, "400", "missing field `severities`"},
	} {
		r := e.do("POST", B+"/matchers", a, url.Values{"name": {"m1"}, c.k: {c.v}})
		if itoa(r.code) != c.code || !strings.Contains(r.raw, c.want) {
			t.Fatalf("%s=%s: %d %s", c.k, c.v, r.code, r.raw)
		}
	}
	if r := e.do("POST", B+"/matchers", a, url.Values{"name": {"m1"}, "mode": {"any"}, "expression": {`{"constant":true}`}}); r.code != 400 || !strings.Contains(r.raw, "mutually exclusive with: mode") {
		t.Fatalf("exclusive: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("POST", B+"/matchers", a, url.Values{"name": {"m1"}, "mode": {"any"}, "invert-match": {"1"},
		"match-field": {"exact:type=vzdump,replication"}, "match-severity": {"error,warning"}, "match-calendar": {"mon..fri 8-17"},
		"target": {"phone", "chat-hook"}}))
	// flat → expression needs the flat keys deleted in the same request
	if r := e.do("PUT", B+"/matchers/m1", a, url.Values{"expression": {`{"constant":true}`}}); r.code != 400 ||
		!strings.Contains(r.raw, "mutually exclusive with: invert-match, mode, match-field, match-severity, match-calendar") {
		t.Fatalf("convert: %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", B+"/matchers/m1", a, url.Values{"expression": {`{ "any-of": [ {"constant": true} ] }`},
		"delete": {"invert-match", "mode", "match-field", "match-severity", "match-calendar"}}))
	m := e.mustOK(e.do("GET", B+"/matchers/m1", a, nil)).dataMap(t)
	if m["expression"] != `{"any-of":[{"constant":true}]}` || m["mode"] != nil {
		t.Fatalf("expr %v", m)
	}
	// field values: types, backup jobs, nodes
	vals := e.mustOK(e.do("GET", B+"/matcher-field-values", a, nil)).dataList(t)
	seen := map[string]bool{}
	for _, v := range vals {
		seen[v["field"].(string)] = true
	}
	if !seen["type"] || !seen["hostname"] || !seen["job-id"] {
		t.Fatalf("values %v", vals)
	}
	// built-in matcher resets; expression is 9.3+
	e.mustOK(e.do("PUT", B+"/matchers/default-matcher", a, url.Values{"disable": {"1"}}))
	e.mustOK(e.do("DELETE", B+"/matchers/default-matcher", a, nil))
	if d := e.mustOK(e.do("GET", B+"/matchers/default-matcher", a, nil)).dataMap(t); d["disable"] != nil || d["origin"] != "builtin" {
		t.Fatalf("reset %v", d)
	}
	old := newEnv(t, Options{Version: "8.4"})
	oa := old.login("root@pam", RootPassword)
	if r := old.do("POST", B+"/matchers", oa, url.Values{"name": {"m1"}, "expression": {`{"constant":true}`}}); r.code != 400 || r.errors()["expression"] == nil {
		t.Fatalf("8.4 expression: %d %s", r.code, r.raw)
	}
}
