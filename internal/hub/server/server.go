// Package server wires the hub's HTTP surface: the hub API, the PVE proxy (with the hub's own
// login endpoints on PVE's login paths), the stock UI and the security middleware.
package server

import (
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/oidc"
	"github.com/yniverz/pve-multicluster/internal/hub/proxy"
	"github.com/yniverz/pve-multicluster/internal/hub/proxyauth"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
	"github.com/yniverz/pve-multicluster/internal/hub/ui"
)

// Options configure the server.
type Options struct {
	Store    *store.Store
	Clusters *cluster.Manager
	// Setup is the one-time setup token, or nil when a user exists.
	Setup *auth.SetupToken
	// UI serves the stock UI files, our overrides, the index and the console pages.
	UI *ui.Handler
	// InsecureDev allows a non-Secure cookie and localhost origins.
	InsecureDev bool
	// OIDC enables single sign-on through an OpenID provider (nil = off).
	OIDC *oidc.Provider
	// ProxyAuth enables sign-in from a trusted reverse proxy's identity headers (nil = off).
	ProxyAuth *proxyauth.Auth
	// PasswordLoginOff limits password sign-in to the break-glass admin.
	PasswordLoginOff bool
	// PublicURL is the hub's external URL ("" = the browser's origin); OpenID
	// realm logins return to <PublicURL>/hub/openid/callback.
	PublicURL string
	// BreakGlassUser names that admin ("" = the admin created at setup).
	BreakGlassUser string
	// TrustedProxies are reverse proxies whose X-Forwarded-For names the client.
	TrustedProxies []netip.Prefix
	// SourceURL is where the hub's source code is (AGPL); Version the hub's version.
	SourceURL string
	Version   string
	// Argon2 overrides auth.DefaultArgon2 (tests).
	Argon2 *auth.Argon2Params
	Log    *slog.Logger
}

// Server is the hub's HTTP handler.
type Server struct {
	opts      Options
	store     *store.Store
	clusters  *cluster.Manager
	sessions  *auth.Sessions
	proxy     *proxy.Handler
	oidc      *oidc.Provider
	proxyAuth *proxyauth.Auth
	log       *slog.Logger
	argon2    auth.Argon2Params

	loginIP   *auth.Limiter
	loginUser *auth.Limiter
	setupIP   *auth.Limiter
	oidcIP    *auth.Limiter
	// pveLogin limits sign-ins to clusters through the hub (password, second factor, token) per
	// hub user and cluster; openidUser limits OpenID realm starts per hub user.
	pveLogin   *auth.Limiter
	openidUser *auth.Limiter

	dummyHash string
	handler   http.Handler
}

// Rate limits for hub login and setup.
const (
	loginWindow       = 15 * time.Minute
	loginMaxPerIP     = 50
	loginMaxPerUser   = 10
	setupMaxPerIP     = 10
	oidcMaxPerIP      = 60
	pveLoginMax       = 20
	openidMaxPerUser  = 30
	maxUsernameLength = 64
	minPasswordLength = 10
	maxPasswordLength = 1024
)

// New builds the server.
func New(opts Options) *Server {
	s := &Server{
		opts:       opts,
		store:      opts.Store,
		clusters:   opts.Clusters,
		sessions:   auth.NewSessions(opts.Store, !opts.InsecureDev),
		log:        opts.Log,
		argon2:     auth.DefaultArgon2,
		loginIP:    auth.NewLimiter(loginMaxPerIP, loginWindow),
		loginUser:  auth.NewLimiter(loginMaxPerUser, loginWindow),
		setupIP:    auth.NewLimiter(setupMaxPerIP, loginWindow),
		oidcIP:     auth.NewLimiter(oidcMaxPerIP, loginWindow),
		pveLogin:   auth.NewLimiter(pveLoginMax, loginWindow),
		openidUser: auth.NewLimiter(openidMaxPerUser, loginWindow),
		oidc:       opts.OIDC,
		proxyAuth:  opts.ProxyAuth,
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if opts.Argon2 != nil {
		s.argon2 = *opts.Argon2
	}
	s.proxy = proxy.New(opts.Clusters, s.log)
	s.proxy.Audit = func(r *http.Request, e proxy.AuditInfo) {
		s.record(r, store.AuditEntry{Action: "pve", Cluster: e.Cluster, PVEUser: e.PVEUser, Method: r.Method, Path: e.Path, Status: e.Status, Client: hostOf(e.RemoteAddr)})
	}
	// Verifying against a dummy hash for unknown users keeps login timing
	// independent of whether the username exists.
	s.dummyHash, _ = auth.HashPassword(auth.RandomToken(16), s.argon2)
	s.handler = s.securityHeaders(s.routes())
	return s
}

// Sessions exposes the session manager (for periodic cleanup).
func (s *Server) Sessions() *auth.Sessions { return s.sessions }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/healthz/", notFound)

	// Hub API: no session needed.
	mux.Handle("GET /hub/api/setup", s.public(s.handleSetupStatus))
	mux.Handle("POST /hub/api/setup", s.public(s.handleSetup))
	mux.Handle("POST /hub/api/login", s.public(s.handleLogin))
	mux.Handle("POST /hub/api/logout", s.public(s.handleLogout))
	mux.Handle("GET /hub/api/login/options", s.public(s.handleLoginOptions))
	mux.Handle("GET /hub/api/about", s.public(s.handleAbout))
	mux.Handle("POST /hub/api/oidc/start", s.public(s.handleOIDCStart))
	mux.HandleFunc("GET /hub/oidc/callback", s.handleOIDCCallback)
	mux.Handle("DELETE /hub/api/oidc/link", s.authed(s.handleOIDCUnlink))
	mux.Handle("POST /hub/api/proxy/login", s.public(s.handleProxyLogin))
	mux.Handle("POST /hub/api/proxy/link", s.authed(s.handleProxyLink))

	// Hub API: session required.
	mux.HandleFunc("GET /hub/api/session", s.handleSessionProbe)
	mux.Handle("GET /hub/api/clusters", s.authed(s.handleListClusters))
	mux.Handle("POST /hub/api/clusters/probe", s.admin(s.handleProbe))
	mux.Handle("POST /hub/api/clusters", s.admin(s.handleCreateCluster))
	mux.Handle("PUT /hub/api/clusters/{id}", s.admin(s.handleUpdateCluster))
	mux.Handle("DELETE /hub/api/clusters/{id}", s.admin(s.handleDeleteCluster))
	mux.Handle("GET /hub/api/clusters/{id}/realms", s.authed(s.handleRealms))
	mux.Handle("GET /hub/api/clusters/{id}/reachable", s.authed(s.handleReachable))
	mux.Handle("POST /hub/api/clusters/{id}/login", s.authed(s.handleClusterLogin))
	mux.Handle("POST /hub/api/clusters/{id}/login/tfa", s.authed(s.handleClusterTFA))
	mux.Handle("POST /hub/api/clusters/{id}/token", s.authed(s.handleClusterToken))
	mux.Handle("POST /hub/api/clusters/{id}/version", s.authed(s.handleClusterVersion))
	mux.Handle("GET /hub/api/clusters/{id}/login-info", s.authed(s.handleLoginInfo))
	mux.Handle("DELETE /hub/api/clusters/{id}/credentials", s.authed(s.handleForgetCredential))
	mux.Handle("POST /hub/api/clusters/{id}/login/openid/start", s.authed(s.handleOpenIDStart))
	mux.HandleFunc("GET "+openIDCallbackPath, s.handleOpenIDCallback)
	mux.Handle("PUT /hub/api/cluster-order", s.admin(s.handleClusterOrder))
	mux.Handle("GET /hub/api/users", s.admin(s.handleListUsers))
	mux.Handle("POST /hub/api/users", s.admin(s.handleCreateUser))
	mux.Handle("PUT /hub/api/users/{id}", s.admin(s.handleUpdateUser))
	mux.Handle("DELETE /hub/api/users/{id}", s.admin(s.handleDeleteUser))
	mux.Handle("PUT /hub/api/session/password", s.authed(s.handleOwnPassword))
	mux.Handle("GET /hub/api/settings", s.admin(s.handleGetSettings))
	mux.Handle("PUT /hub/api/settings", s.admin(s.handlePutSettings))
	mux.Handle("GET /hub/api/audit", s.admin(s.handleAudit))
	mux.HandleFunc("/hub/", notFound)
	mux.HandleFunc("/hub", notFound)

	// PVE proxy, any method.
	mux.Handle("/c/", s.authed(s.handleClusterAPI))
	mux.HandleFunc("/c", notFound)

	// Console pages: the stock noVNC / xterm.js pages for one cluster.
	mux.Handle("GET /c/{id}/{$}", s.authed(s.handleConsolePage))

	// The stock UI files, ours, and the index page (no session needed, as with pveproxy).
	for _, p := range ui.StaticPrefixes() {
		mux.HandleFunc(p, s.opts.UI.ServeStatic)
	}
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("/", notFound)
	return mux
}

func notFound(w http.ResponseWriter, _ *http.Request) { httpx.WriteError(w, httpx.ErrNotFound) }
