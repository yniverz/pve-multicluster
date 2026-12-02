package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/proxy"
	"github.com/yniverz/pve-multicluster/internal/hub/pve/pvetest"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
	"github.com/yniverz/pve-multicluster/internal/hub/store/storetest"
)

var ctx = context.Background()

type env struct {
	hub  *httptest.Server
	fake *pvetest.Fake
	m    *cluster.Manager
	user store.User
}

// setup starts a fake PVE node and a hub serving only the proxy for a
// logged-in hub user. mode is "ticket", "token" or "" (no credential).
func setup(t *testing.T, mode string) *env {
	t.Helper()
	st := storetest.New(t)
	fake := pvetest.New(t)
	m, err := cluster.New(ctx, st, cluster.Options{})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := st.CreateUser(ctx, "alice", "x", false, time.Now())
	if _, err := m.Create(ctx, cluster.Input{ID: "home", Name: "Home", Nodes: []cluster.NodeInput{{URL: fake.URL(), Fingerprint: fake.Fingerprint()}}}); err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "ticket":
		if _, err := m.Login(ctx, u.ID, "home", "root", "pam", "secret"); err != nil {
			t.Fatal(err)
		}
	case "token":
		fake.AddToken("root@pam!hub", "tok-secret")
		if _, err := m.StoreToken(ctx, u.ID, "home", "root@pam!hub", "tok-secret"); err != nil {
			t.Fatal(err)
		}
	}
	p := proxy.New(m, nil)
	cur := auth.Current{User: u}
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.ServeHTTP(w, r.WithContext(auth.WithCurrent(r.Context(), cur)))
	}))
	t.Cleanup(hub.Close)
	return &env{hub: hub, fake: fake, m: m, user: u}
}

func (e *env) do(t *testing.T, method, path string, body io.Reader, hdr map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, e.hub.URL+path, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// errorCode returns the hub's error code of an answer: hub errors under /c/<cluster>/api2/… are
// written in PVE's format with the code in a header (the body is checked to be PVE-shaped).
func errorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	var body struct {
		Message *string               `json:"message"`
		Data    json.RawMessage       `json:"data"`
		Error   struct{ Code string } `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if c := resp.Header.Get(proxy.ErrorHeader); c != "" {
		if body.Message == nil || string(body.Data) != "null" {
			t.Fatalf("hub error %s is not in PVE's format", c)
		}
		return c
	}
	return body.Error.Code
}

func TestHeaderStrippingAndTicketInjection(t *testing.T) {
	e := setup(t, "ticket")
	resp := e.do(t, http.MethodGet, "/c/home/api2/json/version?x=1&y=%2F", nil, map[string]string{
		"Cookie":              "pvemc_session=hubsecret; PVEAuthCookie=forged",
		"Authorization":       "PVEAPIToken=evil=evil",
		"X-PVEMC-CSRF":        "csrf-of-hub",
		"Origin":              "http://hub.example",
		"Referer":             "http://hub.example/x",
		"X-Forwarded-For":     "1.2.3.4",
		"X-Custom":            "nope",
		"Accept":              "application/json",
		"CSRFPreventionToken": "browser-supplied",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	req, _ := e.fake.LastRequest("/api2/json/version")
	h := req.Header
	if c := h.Values("Cookie"); len(c) != 1 || !strings.HasPrefix(c[0], "PVEAuthCookie=PVE:root@pam:") || strings.Contains(c[0], "hubsecret") || strings.Contains(c[0], "forged") {
		t.Errorf("cookie header %q", c)
	}
	for _, k := range []string{"Authorization", "X-Pvemc-Csrf", "Origin", "Referer", "X-Forwarded-For", "X-Custom", "Csrfpreventiontoken"} {
		if v := h.Get(k); v != "" {
			t.Errorf("%s forwarded: %q", k, v)
		}
	}
	if h.Get("Accept") != "application/json" {
		t.Error("Accept not forwarded")
	}
	if req.Query != "x=1&y=%2F" {
		t.Errorf("query %q", req.Query)
	}
}

func TestCSRFTokenOnlyOnWrites(t *testing.T) {
	e := setup(t, "ticket")
	var gotCSRF string
	e.fake.Handle("POST /api2/json/nodes/pve1/qemu/100/status/start", func(w http.ResponseWriter, r *http.Request) {
		gotCSRF = r.Header.Get("CSRFPreventionToken")
		io.WriteString(w, `{"data":"UPID:pve1:..."}`)
	})
	resp := e.do(t, http.MethodPost, "/c/home/api2/json/nodes/pve1/qemu/100/status/start", strings.NewReader("a=1"),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if resp.StatusCode != 200 || gotCSRF == "" {
		t.Fatalf("write: status %d, csrf %q", resp.StatusCode, gotCSRF)
	}
	e.do(t, http.MethodGet, "/c/home/api2/json/version", nil, nil)
	req, _ := e.fake.LastRequest("/api2/json/version")
	if req.Header.Get("CSRFPreventionToken") != "" {
		t.Fatal("CSRF token sent on GET")
	}
}

func TestTokenInjection(t *testing.T) {
	e := setup(t, "token")
	resp := e.do(t, http.MethodDelete, "/c/home/api2/json/version", nil, map[string]string{"Cookie": "pvemc_session=x"})
	_ = resp
	req, _ := e.fake.LastRequest("/api2/json/version")
	if req.Header.Get("Authorization") != "PVEAPIToken=root@pam!hub=tok-secret" {
		t.Fatalf("authorization %q", req.Header.Get("Authorization"))
	}
	if req.Header.Get("Cookie") != "" || req.Header.Get("CSRFPreventionToken") != "" {
		t.Fatal("ticket headers sent in token mode")
	}
}

func TestResponsePassthroughAndSetCookieStripped(t *testing.T) {
	e := setup(t, "ticket")
	e.fake.Handle("GET /api2/json/nodes/pve1/thing", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PVEAuthCookie", Value: "leak"})
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="x.vv"`)
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"errors":{"name":"bad"},"data":null}`)
	})
	resp := e.do(t, http.MethodGet, "/c/home/api2/json/nodes/pve1/thing", nil, nil)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 400 || string(body) != `{"errors":{"name":"bad"},"data":null}` {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatal("Set-Cookie passed to browser")
	}
	if resp.Header.Get("Content-Disposition") == "" || resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatal("content headers not passed through")
	} // per-user answers are never cached; what PVE serves runs sandboxed on the hub's origin
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("cache %q csp %q", resp.Header.Get("Cache-Control"), resp.Header.Get("Content-Security-Policy"))
	}
}

// Sign-in calls would hand a PVE ticket to the browser (hard rule 6).
func TestTicketCallsRefused(t *testing.T) {
	e := setup(t, "ticket")
	before := len(e.fake.Requests())
	// with a trailing slash too (PVE ignores it when it routes) and any method
	for _, p := range []string{"/c/home/api2/json/access/ticket", "/c/home/api2/extjs/access/ticket", "/c/home/api2/json/access/openid/login",
		"/c/home/api2/json/access/ticket/", "/c/home/api2/json/access/openid/login/", "/c/home/api2/json/access/openid/auth-url/"} {
		resp := e.do(t, http.MethodPost, p, strings.NewReader("username=root@pam&password=x"), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		want := http.StatusForbidden
		if strings.Contains(p, "/extjs/") {
			want = http.StatusOK // PVE's extjs format: errors in the body
		}
		if resp.StatusCode != want || errorCode(t, resp) != "not_through_proxy" {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}
	resp := e.do(t, http.MethodGet, "/c/home/api2/json/access/ticket/", nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET ticket/: %d", resp.StatusCode)
	}
	if n := len(e.fake.Requests()) - before; n != 0 {
		t.Fatalf("%d refused calls reached PVE", n)
	}
}

func TestEncodedPathPreserved(t *testing.T) {
	e := setup(t, "ticket")
	e.do(t, http.MethodGet, "/c/home/api2/json/nodes/pve1/storage/local/content/local%3Aiso%2Fdebian.iso", nil, nil)
	if _, ok := e.fake.LastRequest("/api2/json/nodes/pve1/storage/local/content/local%3Aiso%2Fdebian.iso"); !ok {
		t.Fatalf("encoded path not preserved: %+v", e.fake.Requests())
	}
}

func TestPVE401DropsTicket(t *testing.T) {
	e := setup(t, "ticket")
	e.fake.InvalidateTickets()
	resp := e.do(t, http.MethodGet, "/c/home/api2/json/version", nil, nil)
	if resp.StatusCode != 401 || errorCode(t, resp) != "pve_login_required" {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); !errors.Is(err, cluster.ErrNoCredential) {
		t.Fatalf("ticket kept after 401: %v", err)
	}
}

func TestPVE401WithToken(t *testing.T) {
	e := setup(t, "token")
	e.fake.RemoveToken("root@pam!hub")
	resp := e.do(t, http.MethodGet, "/c/home/api2/json/version", nil, nil)
	if resp.StatusCode != 401 || errorCode(t, resp) != "pve_auth_failed" {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestNoCredentialAndBadPaths(t *testing.T) {
	e := setup(t, "")
	resp := e.do(t, http.MethodGet, "/c/home/api2/json/version", nil, nil)
	if resp.StatusCode != 401 || errorCode(t, resp) != "pve_login_required" {
		t.Fatalf("no credential: %d", resp.StatusCode)
	}
	resp = e.do(t, http.MethodGet, "/c/nope/api2/json/version", nil, nil)
	if resp.StatusCode != 404 || errorCode(t, resp) != "unknown_cluster" {
		t.Fatalf("unknown cluster: %d", resp.StatusCode)
	}
	for _, p := range []string{"/c/home/api2/json/nodes/%2e%2e/%2e%2e/pve2", "/c/home/api2/html/x", "/c/home/novnc/x"} {
		resp = e.do(t, http.MethodGet, p, nil, nil)
		if resp.StatusCode != 404 {
			t.Errorf("%s: status %d", p, resp.StatusCode)
		}
	}
	if n := len(e.fake.Requests()); n != 0 {
		t.Fatalf("%d requests reached PVE without a credential or with a bad path", n)
	}
}

func TestUploadStreamsWithoutBuffering(t *testing.T) {
	e := setup(t, "ticket")
	const chunk = 1 << 20
	const total = 32 * chunk
	firstChunk := make(chan struct{})
	var received int64
	e.fake.Handle("POST /api2/json/nodes/pve1/storage/local/upload", func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, chunk)
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		close(firstChunk)
		n, _ := io.Copy(io.Discard, r.Body)
		received = int64(chunk) + n
		io.WriteString(w, `{"data":"ok"}`)
	})

	pr, pw := io.Pipe()
	go func() {
		pw.Write(make([]byte, chunk))
		// The rest is only written once PVE has seen the first chunk: a
		// buffering proxy would deadlock here.
		select {
		case <-firstChunk:
		case <-time.After(10 * time.Second):
			pw.CloseWithError(errors.New("upstream never saw the first chunk: body is buffered"))
			return
		}
		for range total/chunk - 1 {
			pw.Write(make([]byte, chunk))
		}
		pw.Close()
	}()
	resp := e.do(t, http.MethodPost, "/c/home/api2/json/nodes/pve1/storage/local/upload", pr,
		map[string]string{"Content-Type": "application/octet-stream"})
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	if received != total {
		t.Fatalf("received %d of %d bytes", received, total)
	}
}

func TestDownloadStreamsWithoutBuffering(t *testing.T) {
	e := setup(t, "ticket")
	const chunk = 64 << 10
	clientGotFirst := make(chan struct{})
	e.fake.Handle("GET /api2/json/nodes/pve1/big", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(bytes.Repeat([]byte("a"), chunk))
		w.(http.Flusher).Flush()
		select {
		case <-clientGotFirst:
		case <-time.After(10 * time.Second):
			return // test fails on the client side
		}
		w.Write(bytes.Repeat([]byte("b"), chunk))
	})
	resp := e.do(t, http.MethodGet, "/c/home/api2/json/nodes/pve1/big", nil, nil)
	first := make([]byte, chunk)
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(resp.Body, first); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first chunk did not arrive: response is buffered")
	}
	close(clientGotFirst)
	rest, _ := io.ReadAll(resp.Body)
	if len(rest) != chunk || rest[0] != 'b' {
		t.Fatalf("rest: %d bytes", len(rest))
	}
}

func TestWebSocketUpgradePassthrough(t *testing.T) {
	e := setup(t, "ticket")
	seen := make(chan http.Header, 1)
	e.fake.Handle("GET /api2/json/nodes/pve1/qemu/100/vncwebsocket", func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "no upgrade", 400)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: test\r\nSec-WebSocket-Protocol: binary\r\n\r\n")
		brw.Flush()
		io.Copy(conn, brw) // echo
	})

	conn, err := net.Dial("tcp", strings.TrimPrefix(e.hub.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(conn, "GET /c/home/api2/json/nodes/pve1/qemu/100/vncwebsocket?port=5900&vncticket=PVEVNC%3Aabc HTTP/1.1\r\n"+
		"Host: hub\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nOrigin: http://hub\r\nCookie: pvemc_session=hub\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-Websocket-Protocol") != "binary" {
		t.Fatalf("upgrade response %d %v", resp.StatusCode, resp.Header)
	}
	h := <-seen
	if !strings.HasPrefix(h.Get("Cookie"), "PVEAuthCookie=") || h.Get("Origin") != "" || h.Get("Sec-Websocket-Key") == "" {
		t.Fatalf("upstream headers: %v", h)
	}
	io.WriteString(conn, "hello vnc")
	got := make([]byte, len("hello vnc"))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "hello vnc" {
		t.Fatalf("echo: %q %v", got, err)
	}
	req, _ := e.fake.LastRequest("/api2/json/nodes/pve1/qemu/100/vncwebsocket")
	if req.Query != "port=5900&vncticket=PVEVNC%3Aabc" {
		t.Fatalf("query %q", req.Query)
	}
}

func TestUnreachableCluster(t *testing.T) {
	e := setup(t, "ticket")
	e.fake.Server.Close()
	resp := e.do(t, http.MethodGet, "/c/home/api2/json/version", nil, nil)
	if resp.StatusCode != http.StatusBadGateway || errorCode(t, resp) != "pve_unreachable" {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
