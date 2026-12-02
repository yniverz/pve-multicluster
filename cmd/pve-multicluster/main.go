// Command pve-multicluster is the pve-multicluster hub: it serves the web UI and proxies
// the Proxmox VE API of every registered cluster.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/config"
	"github.com/yniverz/pve-multicluster/internal/hub/oidc"
	"github.com/yniverz/pve-multicluster/internal/hub/proxyauth"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/secrets"
	"github.com/yniverz/pve-multicluster/internal/hub/server"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
	"github.com/yniverz/pve-multicluster/internal/hub/tlscert"
	"github.com/yniverz/pve-multicluster/internal/hub/ui"
	"github.com/yniverz/pve-multicluster/upstream"
	"github.com/yniverz/pve-multicluster/web"
)

// version is set at build time (-ldflags "-X main.version=1.2.3").
var version = "dev"

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println("pve-multicluster", version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(log)
	cfg, err := config.Parse(os.Args[1:], os.Getenv, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := run(cfg, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfg config.Config, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Files the hub creates (database, its WAL and shared-memory files, keys, certificates) are
	// for the hub's user only (S4 in docs/security.md); an existing data directory is tightened.
	syscall.Umask(0o077)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	log.Info("pve-multicluster starting", "version", version)
	key, keySource, err := secrets.LoadKey(cfg.SecretKey, cfg.DataDir)
	if err != nil {
		return err
	}
	log.Info("secret key loaded", "source", keySource)
	box, err := secrets.NewBox(key)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, filepath.Join(cfg.DataDir, "pve-multicluster.db"), box)
	if err != nil {
		return err
	}
	defer st.Close()

	var dial pve.DialFunc
	if cfg.PVEProxy != "" {
		if dial, err = pve.SOCKS5Dialer(cfg.PVEProxy); err != nil {
			return err
		}
		u, _ := url.Parse(cfg.PVEProxy)
		log.Info("connections to the PVE nodes go through a SOCKS5 proxy", "proxy", u.Redacted())
	}
	clusters, err := cluster.New(ctx, st, cluster.Options{Log: log, Dial: dial})
	if err != nil {
		return err
	}

	var setup *auth.SetupToken
	if n, err := st.CountUsers(ctx); err != nil {
		return err
	} else if n == 0 {
		setup = auth.NewSetupToken()
		log.Warn("no hub user exists yet: open the web UI and create the first admin with this one-time setup token",
			"setup_token", setup.Value())
	}

	uiHandler, err := uiFiles(cfg, log)
	if err != nil {
		return err
	}
	if cfg.InsecureDev {
		log.Warn("insecure development mode: session cookie without Secure flag, localhost origins allowed")
	}
	sso, err := oidcProvider(cfg, log)
	if err != nil {
		return err
	}
	proxySSO, err := proxyAuth(cfg, log)
	if err != nil {
		return err
	}
	srv := server.New(server.Options{
		Store: st, Clusters: clusters, Setup: setup,
		UI: uiHandler, InsecureDev: cfg.InsecureDev, Log: log,
		OIDC: sso, ProxyAuth: proxySSO, PasswordLoginOff: !cfg.PasswordLogin, BreakGlassUser: cfg.BreakGlassUser, PublicURL: cfg.PublicURL,
		TrustedProxies: cfg.TrustedProxies, SourceURL: cfg.SourceURL, Version: version,
	})

	go clusters.RunRenewer(ctx, time.Minute)
	go cleanupSessions(ctx, srv.Sessions(), log)
	go pruneAudit(ctx, srv, log)

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		// No read/write timeouts: uploads, downloads and consoles are long-lived by design.
	}

	if cfg.TLS == "auto" {
		src, generated, err := tlscert.Load(cfg.DataDir, cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return err
		}
		httpSrv.TLSConfig = src.TLSConfig()
		if generated {
			log.Info("serving HTTPS with a self-signed certificate; check this fingerprint in the browser, or set --tls-cert/--tls-key",
				"fingerprint", src.Fingerprint())
		}
	} else if !cfg.InsecureDev {
		log.Warn("plain HTTP (--tls off): run behind a reverse proxy that terminates TLS, or the session cookie will not be stored by browsers")
	}

	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Listen, "tls", cfg.TLS)
		if httpSrv.TLSConfig != nil {
			errc <- httpSrv.ListenAndServeTLS("", "")
		} else {
			errc <- httpSrv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	return nil
}

// oidcProvider builds the single sign-on provider from the configuration, or
// returns nil when it is not configured.
func oidcProvider(cfg config.Config, log *slog.Logger) (*oidc.Provider, error) {
	o := cfg.OIDC
	if !o.Enabled() {
		return nil, nil
	}
	p, err := oidc.New(oidc.Config{
		Issuer: o.Issuer, ClientID: o.ClientID, ClientSecret: o.ClientSecret, RedirectURL: cfg.OIDCRedirectURL(),
		Name: o.Name, Scopes: oidc.SplitList(o.Scopes), UsernameClaim: o.UsernameClaim, GroupsClaim: o.GroupsClaim,
		AdminGroups: oidc.SplitList(o.AdminGroups), AllowedGroups: oidc.SplitList(o.AllowedGroups),
		AutoCreate: o.AutoCreate, CAFile: o.CAFile,
	})
	if err != nil {
		return nil, err
	}
	log.Info("single sign-on enabled", "issuer", o.Issuer, "redirect_url", cfg.OIDCRedirectURL(),
		"autocreate", o.AutoCreate, "password_login", cfg.PasswordLogin)
	if !cfg.PasswordLogin {
		who := cfg.BreakGlassUser
		if who == "" {
			who = "the admin created at setup"
		}
		log.Info("password sign-in is off except for the break-glass admin", "user", who)
	}
	return p, nil
}

func proxyAuth(cfg config.Config, log *slog.Logger) (*proxyauth.Auth, error) {
	p := cfg.ProxyAuth
	if !p.Enabled() {
		return nil, nil
	}
	a, err := proxyauth.New(proxyauth.Config{
		UserHeader: p.UserHeader, GroupsHeader: p.GroupsHeader, SecretHeader: p.SecretHeader, Secret: p.Secret,
		Name: p.Name, AdminGroups: oidc.SplitList(p.AdminGroups), AllowedGroups: oidc.SplitList(p.AllowedGroups),
		AutoCreate: p.AutoCreate,
	}, log)
	if err != nil {
		return nil, err
	}
	c := a.Config()
	log.Info("proxy sign-in enabled", "user_header", c.UserHeader, "groups_header", c.GroupsHeader,
		"secret_header", c.SecretHeader, "autocreate", p.AutoCreate, "password_login", cfg.PasswordLogin)
	if cfg.TLS == "off" {
		log.Info("proxy sign-in over plain HTTP: the shared secret crosses the hop between proxy and hub unencrypted; " +
			"keep that hop inside an encrypted tunnel or on the same host")
	}
	if !cfg.PasswordLogin {
		who := cfg.BreakGlassUser
		if who == "" {
			who = "the admin created at setup"
		}
		log.Info("password sign-in is off except for the break-glass admin", "user", who)
	}
	return a, nil
}

// uiFiles loads and verifies the stock UI files and our own browser files.
func uiFiles(cfg config.Config, log *slog.Logger) (*ui.Handler, error) {
	dist := upstream.Dist
	switch {
	case cfg.UpstreamDir != "":
		dist = os.DirFS(cfg.UpstreamDir)
		log.Info("serving the stock UI files from disk", "dir", cfg.UpstreamDir)
	case dist == nil:
		const def = "upstream/.cache/dist"
		if _, err := os.Stat(def); err != nil {
			return nil, errors.New("no stock UI files: build with -tags embedui, pass --upstream-dir, or run scripts/upstream-fetch.py in the repository")
		}
		dist = os.DirFS(def)
		log.Info("serving the stock UI files from disk", "dir", def)
	}
	mc := web.MC()
	if cfg.WebDir != "" {
		mc = os.DirFS(cfg.WebDir)
		log.Info("serving web/mc from disk", "dir", cfg.WebDir)
	}
	return ui.New(ui.Options{Dist: dist, Manifest: upstream.Manifest, MC: mc, HubVersion: version})
}

func cleanupSessions(ctx context.Context, s *auth.Sessions, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Cleanup(ctx); err != nil {
				log.Warn("session cleanup", "err", err)
			}
		}
	}
}

// pruneAudit drops audit entries past the retention period, at start and daily.
func pruneAudit(ctx context.Context, srv *server.Server, log *slog.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		if err := srv.PruneAudit(ctx); err != nil && ctx.Err() == nil {
			log.Warn("audit log cleanup", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
