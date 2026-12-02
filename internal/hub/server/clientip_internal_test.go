package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIPTrustedProxies(t *testing.T) {
	s := &Server{opts: Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	req := func(peer string, xff ...string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		for _, v := range xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		return s.clientIP(r)
	}
	cases := []struct{ got, want string }{
		// forwarding headers from anyone else are ignored
		{req("203.0.113.5:1234", "1.2.3.4"), "203.0.113.5"},
		// from a trusted proxy: the rightmost hop that is not a trusted proxy
		{req("10.0.0.2:1234", "198.51.100.7"), "198.51.100.7"},
		{req("10.0.0.2:1234", "6.6.6.6, 198.51.100.7, 10.0.0.9"), "198.51.100.7"},
		{req("10.0.0.2:1234", "6.6.6.6", "198.51.100.7"), "198.51.100.7"},
		// no header, or a malformed chain: the proxy itself
		{req("10.0.0.2:1234"), "10.0.0.2"},
		{req("10.0.0.2:1234", "not-an-ip"), "10.0.0.2"},
		{req("[::ffff:10.0.0.2]:1234", "198.51.100.7"), "198.51.100.7"},
	}
	for i, c := range cases {
		if c.got != c.want {
			t.Errorf("case %d: got %s, want %s", i, c.got, c.want)
		}
	}
}

func TestSafeNextCleansPath(t *testing.T) {
	for in, want := range map[string]string{
		"/cluster/lab":           "/cluster/lab",
		"/x/../hub/api/session":  "/",
		"/hub/api/session":       "/",
		"/hub":                   "/",
		"//evil.example":         "/",
		"/\\evil.example":        "/",
		"https://evil.example/x": "/",
	} {
		if got := safeNext(in, "/"); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOriginAndHSTSWithPublicURL(t *testing.T) {
	s := &Server{opts: Options{PublicURL: "https://hub.example.com"}}
	req := func(origin, host string) bool {
		r := httptest.NewRequest("POST", "/hub/api/login", nil)
		r.Host = host
		r.Header.Set("Origin", origin)
		return s.originAllowed(r)
	}
	if !req("https://hub.example.com", "hub.example.com") {
		t.Error("the public origin refused")
	}
	// DNS rebinding: the attacker's host in both Origin and Host
	if req("http://evil.example", "evil.example") {
		t.Error("a rebound origin accepted")
	}
	if req("http://hub.example.com", "hub.example.com") {
		t.Error("the http origin accepted for an https public URL")
	}
	rec := httptest.NewRecorder()
	s.securityHeaders(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Error("no HSTS with an https public URL")
	}
}
