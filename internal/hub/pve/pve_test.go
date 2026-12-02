package pve_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/pve/pvetest"
)

var ctx = context.Background()

func TestNormalizeNodeURL(t *testing.T) {
	good := map[string]string{
		"pve1.example.com":         "https://pve1.example.com:8006",
		"https://PVE1.example.com": "https://pve1.example.com:8006",
		"https://10.0.0.1:8006/":   "https://10.0.0.1:8006",
		"https://[fd00::1]:443":    "https://[fd00::1]:443",
		" https://pve:8006 ":       "https://pve:8006",
	}
	for in, want := range good {
		got, err := pve.NormalizeNodeURL(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "http://pve:8006", "https://user:pw@pve", "https://pve/api2", "https://pve?x=1",
		"https://pve#f", "https://pve:0", "https://pve:99999", "https://:8006", "ftp://pve", "https://pve%2f@x"}
	for _, in := range bad {
		if got, err := pve.NormalizeNodeURL(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	want := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	for _, in := range []string{hex, strings.ToUpper(hex), want, strings.ToLower(want)} {
		got, err := pve.NormalizeFingerprint(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q %v", in, got, err)
		}
	}
	if got, err := pve.NormalizeFingerprint(""); got != "" || err != nil {
		t.Error("empty fingerprint should be empty")
	}
	for _, in := range []string{"zz", strings.Repeat("ab", 20), strings.Repeat("ab", 33)} {
		if _, err := pve.NormalizeFingerprint(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestTLSPinning(t *testing.T) {
	f := pvetest.New(t)

	ok, _ := pve.NewClient([]pve.Node{f.Node()}, pve.Options{})
	if _, err := ok.Version(ctx, nil); err == nil || !isAPIStatus(err, 401) {
		t.Fatalf("matching pin should connect (and get 401 without auth), got %v", err)
	}

	wrong := f.Node()
	wrong.Fingerprint = strings.TrimSuffix(strings.Repeat("00:", 32), ":")
	bad, _ := pve.NewClient([]pve.Node{wrong}, pve.Options{})
	_, err := bad.Version(ctx, nil)
	var fpErr *pve.FingerprintError
	if !errors.As(err, &fpErr) || !errors.Is(err, pve.ErrUnreachable) {
		t.Fatalf("mismatching pin must be rejected, got %v", err)
	}
	if len(f.Requests()) != 1 {
		t.Fatalf("request reached the node through a wrong pin: %d requests", len(f.Requests()))
	}
}

func TestTLSSystemRoots(t *testing.T) {
	f := pvetest.New(t)
	node := pve.Node{URL: f.URL()} // no pin

	trusted, _ := pve.NewClient([]pve.Node{node}, pve.Options{RootCAs: f.CertPool()})
	if _, err := trusted.Version(ctx, nil); !isAPIStatus(err, 401) {
		t.Fatalf("trusted root should connect, got %v", err)
	}
	// Real system roots do not trust the test certificate.
	untrusted, _ := pve.NewClient([]pve.Node{node}, pve.Options{})
	if _, err := untrusted.Version(ctx, nil); !errors.Is(err, pve.ErrUnreachable) {
		t.Fatalf("untrusted certificate must be rejected, got %v", err)
	}
	if err := pve.VerifySystemTrust(ctx, f.URL(), f.CertPool(), nil); err != nil {
		t.Fatalf("VerifySystemTrust: %v", err)
	}
	if err := pve.VerifySystemTrust(ctx, f.URL(), nil, nil); err == nil {
		t.Fatal("VerifySystemTrust accepted an untrusted certificate")
	}
}

func TestProbe(t *testing.T) {
	f := pvetest.New(t)
	info, err := pve.Probe(ctx, f.URL(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if info.Fingerprint != f.Fingerprint() || info.TrustedBySystem || info.NotAfter.IsZero() {
		t.Fatalf("probe: %+v", info)
	}
	info, _ = pve.Probe(ctx, f.URL(), f.CertPool(), nil)
	if !info.TrustedBySystem {
		t.Fatal("probe with trusting pool should report trusted")
	}
	if len(f.Requests()) != 0 {
		t.Fatal("probe sent an HTTP request")
	}
}

// deadNode accepts TCP connections and closes them at once, counting them.
func deadNode(t *testing.T) (pve.Node, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	return pve.Node{URL: "https://" + ln.Addr().String(), Fingerprint: strings.TrimSuffix(strings.Repeat("11:", 32), ":")}, &n
}

func TestFailoverAndSkip(t *testing.T) {
	dead, dials := deadNode(t)
	f := pvetest.New(t)
	now := time.Unix(1_800_000_000, 0)
	c, err := pve.NewClient([]pve.Node{dead, f.Node()}, pve.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	get := func() {
		t.Helper()
		if _, err := c.Version(ctx, nil); !isAPIStatus(err, 401) {
			t.Fatalf("expected answer from second node, got %v", err)
		}
	}
	get()
	if dials.Load() != 1 {
		t.Fatalf("dead node dialled %d times", dials.Load())
	}
	// Within 30 s the dead node is skipped.
	now = now.Add(29 * time.Second)
	get()
	if dials.Load() != 1 {
		t.Fatalf("dead node retried inside skip window (%d dials)", dials.Load())
	}
	if !c.Reachable() {
		t.Fatal("cluster with a live node reported unreachable")
	}
	// After the window it is tried again first.
	now = now.Add(2 * time.Second)
	get()
	if dials.Load() != 2 {
		t.Fatalf("dead node not retried after skip window (%d dials)", dials.Load())
	}
}

func TestAllNodesDown(t *testing.T) {
	dead, _ := deadNode(t)
	c, _ := pve.NewClient([]pve.Node{dead}, pve.Options{})
	if _, err := c.Version(ctx, nil); !errors.Is(err, pve.ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
	if c.Reachable() {
		t.Fatal("dead cluster reported reachable")
	}
	// A skipped node is still tried as a last resort.
	if _, err := c.Version(ctx, nil); !errors.Is(err, pve.ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
}

func TestStreamedBodyNotReplayed(t *testing.T) {
	dead, _ := deadNode(t)
	f := pvetest.New(t)
	c, _ := pve.NewClient([]pve.Node{dead, f.Node()}, pve.Options{})
	pr, pw := io.Pipe()
	go func() { pw.Write([]byte("data")); pw.Close() }()
	req, _ := http.NewRequest(http.MethodPost, "/api2/json/upload", pr)
	if _, err := c.RoundTrip(req); !errors.Is(err, pve.ErrUnreachable) {
		t.Fatalf("non-replayable body was retried on another node: %v", err)
	}
	if _, ok := f.LastRequest("/api2/json/upload"); ok {
		t.Fatal("upload reached second node")
	}
}

func TestTicketLoginAndRenew(t *testing.T) {
	f := pvetest.New(t)
	c, _ := pve.NewClient([]pve.Node{f.Node()}, pve.Options{})

	if _, err := c.Login(ctx, "root", "pam", "wrong"); !isAPIStatus(err, 401) {
		t.Fatalf("wrong password: %v", err)
	}
	res, err := c.Login(ctx, "root", "pam", "secret")
	if err != nil || res.NeedTFA || res.Username != "root@pam" || res.Ticket.Ticket == "" || res.Ticket.CSRF == "" {
		t.Fatalf("login: %+v %v", res, err)
	}
	if _, err := c.Version(ctx, res.Ticket); err != nil {
		t.Fatalf("ticket not accepted: %v", err)
	}
	renewed, err := c.Renew(ctx, res.Username, res.Ticket.Ticket)
	if err != nil || renewed.Ticket.Ticket == res.Ticket.Ticket {
		t.Fatalf("renew: %+v %v", renewed, err)
	}
	f.InvalidateTickets()
	if _, err := c.Renew(ctx, res.Username, renewed.Ticket.Ticket); !isAPIStatus(err, 401) {
		t.Fatalf("renewing invalid ticket: %v", err)
	}
}

func TestTFAFlow(t *testing.T) {
	f := pvetest.New(t)
	f.SetTOTP("root@pam", "123456")
	c, _ := pve.NewClient([]pve.Node{f.Node()}, pve.Options{})

	res, err := c.Login(ctx, "root", "pam", "secret")
	if err != nil || !res.NeedTFA {
		t.Fatalf("expected TFA challenge: %+v %v", res, err)
	}
	if string(res.Challenge["totp"]) != "true" || string(res.Challenge["recovery"]) != `"available"` {
		t.Fatalf("challenge: %v", res.Challenge)
	}
	if _, err := c.CompleteTFA(ctx, res.Username, res.Ticket.Ticket, "totp:000000"); !isAPIStatus(err, 401) {
		t.Fatalf("wrong code: %v", err)
	}
	full, err := c.CompleteTFA(ctx, res.Username, res.Ticket.Ticket, "totp:123456")
	if err != nil || full.NeedTFA || strings.Contains(full.Ticket.Ticket, "!tfa!") {
		t.Fatalf("complete: %+v %v", full, err)
	}
	if _, err := c.Version(ctx, full.Ticket); err != nil {
		t.Fatalf("full ticket not accepted: %v", err)
	}
	req, _ := f.LastRequest("/api2/json/access/ticket")
	if req.Method != http.MethodPost {
		t.Fatal("no ticket request recorded")
	}
}

func TestParseTFAChallenge(t *testing.T) {
	cases := map[string]string{
		"PVE:!tfa!%7B%22totp%22%3Atrue%7D:6745A1B2::c2ln":         "true",
		`PVE:!tfa!{"totp":true}:6745A1B2::c2ln`:                   "true",
		"PVE:root@pam!tfa!%7B%22totp%22%3Atrue%7D:6745A1B2::c2ln": "true",
		`PVE:!tfa!{"totp":true,"webauthn":{"a":"b:c"}}::c2ln`:     "true",
	}
	for in, want := range cases {
		m, err := pve.ParseTFAChallenge(in)
		if err != nil || string(m["totp"]) != want {
			t.Errorf("%q: %v %v", in, m, err)
		}
	}
	for _, in := range []string{"PVE:root@pam:6745A1B2::sig", "PVE:!tfa!notjson:1::s", "PVE:!tfa!%ZZ:1::s"} {
		if _, err := pve.ParseTFAChallenge(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestTokenAuth(t *testing.T) {
	f := pvetest.New(t)
	f.AddToken("root@pam!hub", "uuid-secret")
	c, _ := pve.NewClient([]pve.Node{f.Node()}, pve.Options{})
	if _, err := c.Version(ctx, pve.Token{ID: "root@pam!hub", Secret: "uuid-secret"}); err != nil {
		t.Fatalf("token rejected: %v", err)
	}
	if _, err := c.Version(ctx, pve.Token{ID: "root@pam!hub", Secret: "nope"}); !isAPIStatus(err, 401) {
		t.Fatalf("wrong token: %v", err)
	}
	req, _ := f.LastRequest("/api2/json/version")
	if got := req.Header.Get("Authorization"); got != "PVEAPIToken=root@pam!hub=nope" {
		t.Fatalf("authorization header %q", got)
	}
}

func isAPIStatus(err error, status int) bool {
	var apiErr *pve.APIError
	return errors.As(err, &apiErr) && apiErr.Status == status
}

// writeFailNode accepts a TLS connection, reads the request and drops it without answering, so
// the request was sent but got no reply.
func writeFailNode(t *testing.T) (pve.Node, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		c, _, _ := hj.Hijack()
		c.Close()
	}))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	var fp []string
	for _, b := range sum {
		fp = append(fp, fmt.Sprintf("%02X", b))
	}
	return pve.Node{URL: srv.URL, Fingerprint: strings.Join(fp, ":")}, &n
}

func TestWriteNotReplayedAfterSending(t *testing.T) {
	half, hits := writeFailNode(t)
	f := pvetest.New(t)
	c, _ := pve.NewClient([]pve.Node{half, f.Node()}, pve.Options{})
	req, _ := http.NewRequest(http.MethodPost, "/api2/json/nodes/pve1/qemu/101/status/start", http.NoBody)
	if _, err := c.RoundTrip(req); !errors.Is(err, pve.ErrUnreachable) {
		t.Fatalf("got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("first node hit %d times", hits.Load())
	}
	if _, ok := f.LastRequest("/api2/json/nodes/pve1/qemu/101/status/start"); ok {
		t.Fatal("a write that reached one node was sent to another")
	}
	// a read in the same situation fails over
	if _, err := c.Version(ctx, nil); !isAPIStatus(err, 401) {
		t.Fatalf("read did not fail over: %v", err)
	}
}

func TestRequestErrorKeepsNodeUp(t *testing.T) {
	f := pvetest.New(t)
	c, _ := pve.NewClient([]pve.Node{f.Node()}, pve.Options{})
	req, _ := http.NewRequest(http.MethodGet, "/api2/json/version", nil)
	req.Header.Set("Authorization", "PVEAPIToken=a\x01@pam!t=s")
	if _, err := c.RoundTrip(req); err == nil || errors.Is(err, pve.ErrUnreachable) {
		t.Fatalf("invalid header: got %v", err)
	}
	if !c.Reachable() {
		t.Fatal("a broken request marked the node down")
	}
}
