package server

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/ui"
)

// baseCSP applies to every response. The index and console pages get their own
// policy with hashes of their inline scripts (ui.PageCSP).
const baseCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; " +
	"frame-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	hsts := strings.HasPrefix(s.opts.PublicURL, "https://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// HTTPS only from now on (A8): when the hub serves TLS itself or its public URL is https
		if !s.opts.InsecureDev && (r.TLS != nil || hsts) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Set("Content-Security-Policy", baseCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", ui.PermissionsPolicy)
		next.ServeHTTP(w, r)
	})
}

// originAllowed implements the contract's Origin rule: a present Origin
// header must name this hub. With --insecure-dev, localhost origins (any
// port, e.g. the Vite dev server) are accepted too.
func (s *Server) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	// With a public URL the origin must be that URL's (A7: a DNS-rebinding page has its own
	// host in both Origin and Host); without one, the request's own host.
	if s.opts.PublicURL != "" && !s.opts.InsecureDev {
		pub, err := url.Parse(s.opts.PublicURL)
		return err == nil && strings.EqualFold(u.Scheme+"://"+u.Host, pub.Scheme+"://"+pub.Host)
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if s.opts.InsecureDev {
		switch strings.ToLower(u.Hostname()) {
		case "localhost", "127.0.0.1", "::1":
			return true
		}
	}
	return false
}

// public wraps handlers that need no session (setup, login, logout). The
// Origin check still applies.
func (s *Server) public(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.originAllowed(r) {
			httpx.WriteError(w, httpx.ErrOrigin)
			return
		}
		h(w, r)
	})
}

// authed requires a valid session, and the CSRF header on any method
// other than GET/HEAD.
func (s *Server) authed(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.originAllowed(r) {
			httpx.WriteError(w, httpx.ErrOrigin)
			return
		}
		cur, err := s.sessions.Lookup(r)
		if errors.Is(err, auth.ErrNoSession) {
			httpx.WriteError(w, httpx.ErrUnauthorized)
			return
		}
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if s.proxyMismatch(r, cur.User) {
			s.endMismatchedSession(w, r, cur)
			httpx.WriteError(w, httpx.ErrUnauthorized)
			return
		}
		if auth.NeedsCSRF(r.Method) && !auth.CheckCSRF(cur, r) {
			httpx.WriteError(w, httpx.ErrCSRF)
			return
		}
		h(w, r.WithContext(auth.WithCurrent(r.Context(), cur)))
	})
}

// admin is authed plus the admin flag.
func (s *Server) admin(h http.HandlerFunc) http.Handler {
	return s.authed(func(w http.ResponseWriter, r *http.Request) {
		cur, _ := auth.FromContext(r.Context())
		if !cur.User.Admin {
			httpx.WriteError(w, httpx.ErrForbidden)
			return
		}
		h(w, r)
	})
}

// clientIP is the client's address for rate limits and the audit log: the
// direct peer, or, when the peer is a trusted reverse proxy (--trusted-proxies),
// the rightmost X-Forwarded-For entry that is not itself a trusted proxy.
// Forwarding headers from anyone else are ignored.
func (s *Server) clientIP(r *http.Request) string {
	peer := hostOf(r.RemoteAddr)
	if !s.trusted(peer) {
		return peer
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hops = append(hops, h)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil {
			return peer // a malformed chain: do not guess
		}
		if !s.trusted(a.Unmap().String()) {
			return a.Unmap().String()
		}
	}
	return peer
}

func (s *Server) trusted(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range s.opts.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// hostOf strips the port from a RemoteAddr.
func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
