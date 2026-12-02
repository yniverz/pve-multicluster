package mock

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

var testEpoch = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

type testEnv struct {
	t     *testing.T
	srv   *Server
	hs    *httptest.Server
	clock *FakeClock
}

func newEnv(t *testing.T, opts Options) *testEnv {
	t.Helper()
	return newEnvSchema(t, opts, true)
}

func newEnvSchema(t *testing.T, opts Options, envSchema bool) *testEnv {
	t.Helper()
	clock := NewFakeClock(testEpoch)
	opts.Clock = clock
	// PVE_MOCK_TEST_SCHEMA=/path/schema.json runs the suite with parameter
	// validation against the real schema.
	if p := os.Getenv("PVE_MOCK_TEST_SCHEMA"); p != "" && opts.SchemaJSON == nil && envSchema {
		opts.SchemaPath = p
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	return &testEnv{t: t, srv: srv, hs: hs, clock: clock}
}

// auth is how a request authenticates.
type auth struct {
	ticket string
	csrf   string
	token  string // full "user@realm!id=secret"
}

type resp struct {
	code   int
	status string // full status line text, e.g. "401 authentication failure"
	body   map[string]any
	raw    string
}

func (r resp) data() any { return r.body["data"] }

func (r resp) dataMap(t *testing.T) map[string]any {
	t.Helper()
	m, ok := r.body["data"].(map[string]any)
	if !ok {
		t.Fatalf("data is not an object: %s", r.raw)
	}
	return m
}

func (r resp) dataList(t *testing.T) []map[string]any {
	t.Helper()
	l, ok := r.body["data"].([]any)
	if !ok {
		t.Fatalf("data is not a list: %s", r.raw)
	}
	out := make([]map[string]any, 0, len(l))
	for _, e := range l {
		m, _ := e.(map[string]any)
		out = append(out, m)
	}
	return out
}

func (r resp) errors() map[string]any {
	m, _ := r.body["errors"].(map[string]any)
	return m
}

// do sends a request to /api2/json<path> (or a full /api2/... path).
func (e *testEnv) do(method, path string, a *auth, form url.Values) resp {
	e.t.Helper()
	if !strings.HasPrefix(path, "/api2/") {
		path = "/api2/json" + path
	}
	var body io.Reader
	target := e.hs.URL + path
	if form != nil {
		if method == http.MethodGet || method == http.MethodDelete {
			sep := "?"
			if strings.Contains(target, "?") {
				sep = "&"
			}
			target += sep + form.Encode()
		} else {
			body = strings.NewReader(form.Encode())
		}
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if a != nil {
		if a.ticket != "" {
			req.AddCookie(&http.Cookie{Name: "PVEAuthCookie", Value: url.QueryEscape(a.ticket)})
		}
		if a.csrf != "" {
			req.Header.Set("CSRFPreventionToken", a.csrf)
		}
		if a.token != "" {
			req.Header.Set("Authorization", "PVEAPIToken="+a.token)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := resp{code: res.StatusCode, status: res.Status, raw: string(raw)}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &r.body); err != nil {
			e.t.Fatalf("%s %s: invalid JSON %q: %v", method, path, raw, err)
		}
	}
	return r
}

func (e *testEnv) login(user, pass string) *auth {
	e.t.Helper()
	r := e.do("POST", "/access/ticket", nil, url.Values{"username": {user}, "password": {pass}})
	if r.code != 200 {
		e.t.Fatalf("login %s: %s %s", user, r.status, r.raw)
	}
	d := r.dataMap(e.t)
	if d["NeedTFA"] != nil {
		e.t.Fatalf("login %s needs TFA", user)
	}
	return &auth{ticket: d["ticket"].(string), csrf: d["CSRFPreventionToken"].(string)}
}

func (e *testEnv) loginAlice() *auth {
	e.t.Helper()
	r := e.do("POST", "/access/ticket", nil, url.Values{"username": {"alice@pve"}, "password": {AlicePassword}})
	ch := r.dataMap(e.t)["ticket"].(string)
	r = e.do("POST", "/access/ticket", nil, url.Values{"username": {"alice@pve"}, "tfa-challenge": {ch}, "password": {"totp:" + TOTPCode}})
	if r.code != 200 {
		e.t.Fatalf("alice tfa: %s %s", r.status, r.raw)
	}
	d := r.dataMap(e.t)
	return &auth{ticket: d["ticket"].(string), csrf: d["CSRFPreventionToken"].(string)}
}

func (e *testEnv) mustOK(r resp) resp {
	e.t.Helper()
	if r.code != 200 {
		e.t.Fatalf("unexpected status %s: %s", r.status, r.raw)
	}
	return r
}

// taskStatus returns the task's status and exit status.
func (e *testEnv) taskStatus(a *auth, upid string) (string, string) {
	e.t.Helper()
	node := strings.Split(upid, ":")[1]
	r := e.mustOK(e.do("GET", "/nodes/"+node+"/tasks/"+url.PathEscape(upid)+"/status", a, nil))
	d := r.dataMap(e.t)
	exit, _ := d["exitstatus"].(string)
	return d["status"].(string), exit
}

func (e *testEnv) taskLogLines(a *auth, upid string) []string {
	e.t.Helper()
	node := strings.Split(upid, ":")[1]
	r := e.mustOK(e.do("GET", "/nodes/"+node+"/tasks/"+url.PathEscape(upid)+"/log", a, nil))
	var out []string
	for _, l := range r.dataList(e.t) {
		out = append(out, l["t"].(string))
	}
	return out
}

func num64(v any) float64 {
	f, _ := v.(float64)
	return f
}
