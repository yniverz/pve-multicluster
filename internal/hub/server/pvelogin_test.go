// SPDX-License-Identifier: AGPL-3.0-or-later

package server_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
)

// form posts a URL-encoded form, as Ext JS does.
func (c *client) form(path string, v url.Values) result {
	c.h.t.Helper()
	req, _ := http.NewRequest("POST", c.h.srv.URL+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	if c.csrf != "" {
		req.Header.Set(auth.CSRFHeader, c.csrf)
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return result{status: resp.StatusCode, header: resp.Header, body: b}
}

// pveAnswer is PVE's answer shape (both formats).
type pveAnswer struct {
	Success *int              `json:"success"`
	Data    json.RawMessage   `json:"data"`
	Message string            `json:"message"`
	Status  string            `json:"status"`
	Errors  map[string]string `json:"errors"`
}

func (r result) pve(t *testing.T) pveAnswer {
	t.Helper()
	var a pveAnswer
	if err := json.Unmarshal(r.body, &a); err != nil {
		t.Fatalf("not a PVE answer: %s", r.body)
	}
	return a
}

func addHome(t *testing.T, h *hub, c *client) {
	t.Helper()
	if r := c.do("POST", "/hub/api/clusters", map[string]any{"id": "home", "name": "Home", "nodes": []map[string]string{{"url": h.fake.URL(), "fingerprint": h.fake.Fingerprint()}}}); r.status != 200 {
		t.Fatalf("add cluster: %d %s", r.status, r.body)
	}
}

func TestStockLoginThroughHub(t *testing.T) {
	h := newHub(t, true)
	c := h.admin()
	addHome(t, h, c)

	// the realm list loads before any login, without credentials at PVE
	r := c.do("GET", "/c/home/api2/json/access/domains", nil)
	if r.status != 200 || !strings.Contains(string(r.body), `"realm":"pam"`) {
		t.Fatalf("realms: %d %s", r.status, r.body)
	}
	if req, ok := h.fake.LastRequest("/api2/json/access/domains"); !ok || req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
		t.Fatalf("realm request carried credentials: %+v", req)
	}
	// anything else still needs a login
	if r := c.do("GET", "/c/home/api2/json/version", nil); r.status != 401 || r.code() != "pve_login_required" {
		t.Fatalf("version before login: %d %s", r.status, r.body)
	}

	// wrong password, extjs format: HTTP 200, success 0, PVE's message and status
	r = c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "password": {"wrong"}, "realm": {"pam"}, "new-format": {"1"}})
	a := r.pve(t)
	if r.status != 200 || a.Success == nil || *a.Success != 0 || a.Status != "401" || !strings.HasPrefix(a.Message, "authentication failure") {
		t.Fatalf("wrong password: %d %s", r.status, r.body)
	}
	// json format: the HTTP status
	r = c.form("/c/home/api2/json/access/ticket", url.Values{"username": {"root"}, "password": {"wrong"}, "realm": {"pam"}})
	if r.status != 401 || r.pve(t).Success != nil {
		t.Fatalf("wrong password, json: %d %s", r.status, r.body)
	}
	// missing fields are field errors
	r = c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "realm": {"pam"}})
	if a := r.pve(t); a.Status != "400" || a.Errors["password"] == "" {
		t.Fatalf("missing password: %s", r.body)
	}

	// success: user, caps and cluster name, but no ticket and no CSRF token
	r = c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "password": {"secret"}, "realm": {"pam"}, "new-format": {"1"}})
	a = r.pve(t)
	var data map[string]json.RawMessage
	_ = json.Unmarshal(a.Data, &data)
	if a.Success == nil || *a.Success != 1 || string(data["username"]) != `"root@pam"` || string(data["clustername"]) != `"lab"` ||
		!strings.Contains(string(data["cap"]), `"VM.Allocate":1`) || string(data["ticket"]) != `"PVE:hub-held"` || string(data["nodename"]) != `"pve1"` {
		t.Fatalf("login: %s", r.body)
	}
	if _, ok := data["CSRFPreventionToken"]; ok || strings.Contains(string(r.body), "sig") {
		t.Fatalf("ticket material reached the browser: %s", r.body)
	}
	if r := c.do("GET", "/c/home/api2/json/version", nil); r.status != 200 {
		t.Fatalf("version after login: %d %s", r.status, r.body)
	}
	// the login info for the override layer
	var info struct {
		Username    string
		ClusterName string
		NodeName    string
		Cap         map[string]any
	}
	c.do("GET", "/hub/api/clusters/home/login-info", nil).data(t, &info)
	if info.Username != "root@pam" || info.ClusterName != "lab" || info.NodeName != "pve1" || info.Cap["vms"] == nil {
		t.Fatalf("login info: %+v", info)
	}

	// audit: one failure per refused attempt, then the login
	var list []struct{ Action, PVEUser string }
	c.do("GET", "/hub/api/audit", nil).data(t, &list)
	if len(list) < 2 || list[0].Action != "cluster_login" || list[0].PVEUser != "root@pam" || list[1].Action != "cluster_login_failed" {
		t.Fatalf("audit: %+v", list)
	}
}

func TestStockTFALoginThroughHub(t *testing.T) {
	h := newHub(t, true)
	c := h.admin()
	addHome(t, h, c)
	h.fake.SetTOTP("root@pam", "424242")

	r := c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "password": {"secret"}, "realm": {"pam"}, "new-format": {"1"}})
	var data struct{ Username, Ticket string }
	_ = json.Unmarshal(r.pve(t).Data, &data)
	// the stock window parses the challenge out of the ticket: split(':')[1] minus '!tfa!', URI-decoded
	if !strings.HasPrefix(data.Ticket, "PVE:!tfa!") || data.Username != "root@pam" {
		t.Fatalf("tfa answer: %s", r.body)
	}
	part := strings.Split(data.Ticket, ":")[1]
	dec, err := url.PathUnescape(strings.TrimPrefix(part, "!tfa!"))
	var chal map[string]json.RawMessage
	if err != nil || json.Unmarshal([]byte(dec), &chal) != nil || string(chal["totp"]) != "true" {
		t.Fatalf("challenge %q: %v", dec, err)
	}
	if strings.Contains(data.Ticket, "halfsig") {
		t.Fatal("the half ticket reached the browser")
	}
	if r := c.do("GET", "/c/home/api2/json/version", nil); r.status != 401 {
		t.Fatalf("logged in after the first factor: %d", r.status)
	}

	tfa := func(pw string) result {
		return c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root@pam"}, "tfa-challenge": {data.Ticket}, "password": {pw}})
	}
	if a := tfa("sms:1").pve(t); a.Status != "400" || a.Errors["password"] == "" {
		t.Fatalf("unsupported factor: %+v", a)
	}
	if a := tfa("totp:000000").pve(t); a.Status != "401" {
		t.Fatalf("wrong code: %+v", a)
	}
	r = tfa("totp:424242")
	var ok map[string]json.RawMessage
	a := r.pve(t)
	_ = json.Unmarshal(a.Data, &ok)
	if a.Success == nil || *a.Success != 1 || string(ok["username"]) != `"root@pam"` || string(ok["ticket"]) != `"PVE:hub-held"` {
		t.Fatalf("second factor: %s", r.body)
	}
	if r := c.do("GET", "/c/home/api2/json/version", nil); r.status != 200 {
		t.Fatalf("version after tfa: %d", r.status)
	}
	// a second answer finds nothing pending
	if a := tfa("totp:424242").pve(t); a.Status != "409" {
		t.Fatalf("replayed second factor: %+v", a)
	}
}

func TestStockLoginPathsGuarded(t *testing.T) {
	h := newHub(t, true)
	c := h.admin()
	addHome(t, h, c)
	// the hub's CSRF header is required like on every write
	saved := c.csrf
	c.csrf = ""
	if r := c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "password": {"secret"}, "realm": {"pam"}}); r.status != 403 {
		t.Fatalf("login without hub CSRF header: %d %s", r.status, r.body)
	}
	c.csrf = saved
	// steps the hub does itself are never forwarded
	for _, p := range []string{"/c/home/api2/extjs/access/openid/login", "/c/home/api2/json/access/tfa"} {
		if r := c.form(p, url.Values{"state": {"x"}, "code": {"y"}}); !strings.Contains(string(r.body), "done by the hub") {
			t.Errorf("%s: %d %s", p, r.status, r.body)
		}
	}
	for _, req := range h.fake.Requests() {
		if strings.Contains(req.Path, "/openid/") || strings.HasSuffix(req.Path, "/access/tfa") {
			t.Errorf("forwarded to PVE: %s", req.Path)
		}
	}
	// without a hub session nothing works
	if r := h.client().form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "password": {"secret"}, "realm": {"pam"}}); r.status != 401 {
		t.Fatalf("no hub session: %d", r.status)
	}
	// rate limit: 20 refused attempts per hub user and cluster
	for i := 0; i < 20; i++ {
		c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "password": {"wrong"}, "realm": {"pam"}})
	}
	r := c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "password": {"secret"}, "realm": {"pam"}})
	if a := r.pve(t); a.Status != "429" || r.header.Get("Retry-After") == "" {
		t.Fatalf("rate limit: %s %v", r.body, r.header)
	}
}

func TestStockOpenIDStart(t *testing.T) {
	h := newHub(t, true)
	h.fake.EnableOpenID("sso", "carol@sso")
	c := h.admin()
	addHome(t, h, c)
	r := c.form("/c/home/api2/extjs/access/openid/auth-url", url.Values{"realm": {"sso"}, "redirect-url": {"http://evil.example"}})
	var authURL string
	a := r.pve(t)
	_ = json.Unmarshal(a.Data, &authURL)
	u, err := url.Parse(authURL)
	// the redirect URL is the hub's callback, never the one the browser names
	if err != nil || a.Success == nil || *a.Success != 1 || !strings.HasSuffix(u.Query().Get("redirect_uri"), "/hub/openid/callback") {
		t.Fatalf("auth-url: %s", r.body)
	}
	if a := c.form("/c/home/api2/extjs/access/openid/auth-url", url.Values{"realm": {"pam"}}).pve(t); a.Success == nil || *a.Success != 0 || !strings.Contains(a.Message, "wrong realm type") {
		t.Fatalf("pam realm: %+v", a)
	}
}

func TestLoginInfoOfATokenLogin(t *testing.T) {
	h := newHub(t, true)
	c := h.admin()
	addHome(t, h, c)
	h.fake.AddToken("root@pam!hub", "11111111-2222-3333-4444-555555555555")
	if r := c.do("POST", "/hub/api/clusters/home/token", map[string]string{"tokenId": "root@pam!hub", "secret": "11111111-2222-3333-4444-555555555555"}); r.status != 200 {
		t.Fatalf("token: %d %s", r.status, r.body)
	}
	// a token login has no capability summary from PVE: the hub builds it from PVE's
	// permission report, and takes the cluster name from /cluster/status
	var info struct {
		Username    string
		ClusterName string
		NodeName    string
		Cap         map[string]map[string]int
	}
	c.do("GET", "/hub/api/clusters/home/login-info", nil).data(t, &info)
	if info.Username != "root@pam" || info.ClusterName != "lab" || info.NodeName != "pve1" {
		t.Fatalf("login info: %+v", info)
	}
	if info.Cap["vms"]["VM.Allocate"] != 1 || info.Cap["dc"]["Sys.Audit"] != 1 || info.Cap["storage"]["Datastore.Audit"] != 1 || len(info.Cap) != 7 {
		t.Fatalf("cap: %+v", info.Cap)
	}
}

// PVE ignores a trailing slash when it routes: /access/ticket/ must not reach PVE with the
// user's ticket (its answer would carry a fresh ticket to the browser).
func TestStockLoginPathsWithTrailingSlash(t *testing.T) {
	h := newHub(t, true)
	c := h.admin()
	addHome(t, h, c)
	if r := c.form("/c/home/api2/extjs/access/ticket", url.Values{"username": {"root"}, "password": {"secret"}, "realm": {"pam"}}); r.status != 200 {
		t.Fatalf("login: %d %s", r.status, r.body)
	}
	for _, p := range []string{"/c/home/api2/json/access/ticket/", "/c/home/api2/extjs/access/ticket/", "/c/home/api2/json/access/openid/login/"} {
		r := c.form(p, url.Values{"username": {"root@pam"}, "password": {"secret"}})
		body := strings.ReplaceAll(string(r.body), "PVE:hub-held", "")
		if strings.Contains(body, "PVE:") || strings.Contains(body, "CSRFPreventionToken") {
			t.Fatalf("%s: a PVE ticket reached the browser: %s", p, r.body)
		}
	}
	for _, req := range h.fake.Requests() {
		if strings.HasPrefix(req.Path, "/api2/json/access/ticket/") || strings.HasPrefix(req.Path, "/api2/extjs/access/ticket/") {
			t.Fatalf("trailing-slash login path reached PVE: %+v", req)
		}
	}
}
