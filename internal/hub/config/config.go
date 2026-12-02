// Package config reads the hub's command-line flags and environment.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config is the hub's runtime configuration.
type Config struct {
	Listen      string // address to listen on
	DataDir     string // database and key file
	InsecureDev bool   // non-Secure cookie, localhost origins
	WebDir      string // serve web/mc from this directory instead of the embedded copy (development)
	UpstreamDir string // the upstream dist tree on disk (default: embedded, else upstream/.cache/dist)
	SecretKey   string // base64 key from PVEMC_SECRET_KEY, or ""
	TLS         string // "auto" (HTTPS, self-signed unless cert/key given) or "off" (plain HTTP behind a TLS proxy)
	TLSCert     string // PEM certificate chain
	TLSKey      string // PEM private key

	// PublicURL is the hub's external base URL (for the OIDC callback; when set, request
	// origins must match it).
	PublicURL string
	// SourceURL is where the hub's source code is (AGPL-3.0 section 13: the running hub links
	// to it). Builds of modified versions must point it at their own source.
	SourceURL string
	// TrustedProxies are reverse proxies whose X-Forwarded-For names the real client (for rate
	// limits and the audit log). Empty: the direct peer is the client.
	TrustedProxies []netip.Prefix
	// PVEProxy is a SOCKS5 proxy (socks5://[user:password@]host:port) through which the hub
	// reaches the PVE nodes, e.g. a VPN client's local proxy. "": directly.
	PVEProxy  string
	OIDC      OIDC
	ProxyAuth ProxyAuth
	// PasswordLogin allows password sign-in for every user; when off, only
	// the break-glass admin may sign in with a password.
	PasswordLogin bool
	// BreakGlassUser names the local admin that keeps password sign-in
	// when PasswordLogin is off ("" = the admin created at setup).
	BreakGlassUser string
}

// OIDC configures hub sign-in through an OpenID Connect provider. It is
// enabled when Issuer is set.
type OIDC struct {
	Issuer        string
	ClientID      string
	ClientSecret  string
	Name          string
	Scopes        string
	UsernameClaim string
	GroupsClaim   string
	AdminGroups   string
	AllowedGroups string
	AutoCreate    bool
	// AllowEveryone lets AutoCreate create a hub user for every account at the provider; without
	// it, AutoCreate needs AllowedGroups.
	AllowEveryone bool
	CAFile        string
}

// Enabled reports whether OIDC sign-in is configured.
func (o OIDC) Enabled() bool { return o.Issuer != "" }

// ProxyAuth configures hub sign-in from the identity headers of a trusted
// reverse proxy (docs/sso.md). It is enabled when UserHeader is set.
type ProxyAuth struct {
	UserHeader    string
	GroupsHeader  string
	SecretHeader  string
	Secret        string
	Name          string
	AdminGroups   string
	AllowedGroups string
	AutoCreate    bool
	AllowEveryone bool
}

// Enabled reports whether proxy sign-in is configured.
func (p ProxyAuth) Enabled() bool { return p.UserHeader != "" }

// DefaultSourceURL is this project's repository.
const DefaultSourceURL = "https://github.com/yniverz/pve-multicluster"

// Environment variables. Flags override them.
const (
	EnvListen      = "PVEMC_LISTEN"
	EnvData        = "PVEMC_DATA"
	EnvInsecureDev = "PVEMC_INSECURE_DEV"
	EnvWebDir      = "PVEMC_WEB_DIR"
	EnvUpstreamDir = "PVEMC_UPSTREAM_DIR"
	EnvSecretKey   = "PVEMC_SECRET_KEY"
	EnvTLS         = "PVEMC_TLS"
	EnvTLSCert     = "PVEMC_TLS_CERT"
	EnvTLSKey      = "PVEMC_TLS_KEY"

	EnvPublicURL         = "PVEMC_PUBLIC_URL"
	EnvSourceURL         = "PVEMC_SOURCE_URL"
	EnvOIDCIssuer        = "PVEMC_OIDC_ISSUER"
	EnvOIDCClientID      = "PVEMC_OIDC_CLIENT_ID"
	EnvOIDCClientSecret  = "PVEMC_OIDC_CLIENT_SECRET"
	EnvOIDCSecretFile    = "PVEMC_OIDC_CLIENT_SECRET_FILE"
	EnvOIDCName          = "PVEMC_OIDC_NAME"
	EnvOIDCScopes        = "PVEMC_OIDC_SCOPES"
	EnvOIDCUsernameClaim = "PVEMC_OIDC_USERNAME_CLAIM"
	EnvOIDCGroupsClaim   = "PVEMC_OIDC_GROUPS_CLAIM"
	EnvOIDCAdminGroups   = "PVEMC_OIDC_ADMIN_GROUPS"
	EnvOIDCAllowedGroups = "PVEMC_OIDC_ALLOWED_GROUPS"
	EnvOIDCAutoCreate    = "PVEMC_OIDC_AUTOCREATE"
	EnvOIDCCAFile        = "PVEMC_OIDC_CA_FILE"
	EnvPasswordLogin     = "PVEMC_PASSWORD_LOGIN"
	EnvBreakGlassUser    = "PVEMC_BREAKGLASS_USER"
	EnvOIDCAllowEveryone = "PVEMC_OIDC_ALLOW_EVERYONE"
	EnvTrustedProxies    = "PVEMC_TRUSTED_PROXIES"
	EnvPVEProxy          = "PVEMC_PVE_PROXY"

	EnvProxyUserHeader    = "PVEMC_PROXY_AUTH_USER_HEADER"
	EnvProxyGroupsHeader  = "PVEMC_PROXY_AUTH_GROUPS_HEADER"
	EnvProxySecretHeader  = "PVEMC_PROXY_AUTH_SECRET_HEADER"
	EnvProxySecret        = "PVEMC_PROXY_AUTH_SECRET"
	EnvProxySecretFile    = "PVEMC_PROXY_AUTH_SECRET_FILE"
	EnvProxyName          = "PVEMC_PROXY_AUTH_NAME"
	EnvProxyAdminGroups   = "PVEMC_PROXY_AUTH_ADMIN_GROUPS"
	EnvProxyAllowedGroups = "PVEMC_PROXY_AUTH_ALLOWED_GROUPS"
	EnvProxyAutoCreate    = "PVEMC_PROXY_AUTH_AUTOCREATE"
	EnvProxyAllowEveryone = "PVEMC_PROXY_AUTH_ALLOW_EVERYONE"
)

// Parse reads flags from args (without the program name) on top of the
// environment given by getenv.
func Parse(args []string, getenv func(string) string, out io.Writer) (Config, error) {
	envBool := func(name string, def bool) (bool, error) {
		v := getenv(name)
		if v == "" {
			return def, nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		return b, nil
	}
	insecureDefault, err := envBool(EnvInsecureDev, false)
	if err != nil {
		return Config{}, err
	}
	autoCreateDefault, err := envBool(EnvOIDCAutoCreate, false)
	if err != nil {
		return Config{}, err
	}
	passwordDefault, err := envBool(EnvPasswordLogin, true)
	if err != nil {
		return Config{}, err
	}
	everyoneDefault, err := envBool(EnvOIDCAllowEveryone, false)
	if err != nil {
		return Config{}, err
	}
	proxyAutoCreateDefault, err := envBool(EnvProxyAutoCreate, false)
	if err != nil {
		return Config{}, err
	}
	proxyEveryoneDefault, err := envBool(EnvProxyAllowEveryone, false)
	if err != nil {
		return Config{}, err
	}
	var trusted string
	cfg := Config{SecretKey: getenv(EnvSecretKey)}
	// The client secret is read from the environment or a file only: flags
	// show up in process lists.
	cfg.OIDC.ClientSecret = getenv(EnvOIDCClientSecret)
	if f := getenv(EnvOIDCSecretFile); f != "" {
		if cfg.OIDC.ClientSecret != "" {
			return Config{}, fmt.Errorf("set %s or %s, not both", EnvOIDCClientSecret, EnvOIDCSecretFile)
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %w", EnvOIDCSecretFile, err)
		}
		cfg.OIDC.ClientSecret = strings.TrimSpace(string(b))
	}
	// The proxy's shared secret likewise.
	cfg.ProxyAuth.Secret = getenv(EnvProxySecret)
	if f := getenv(EnvProxySecretFile); f != "" {
		if cfg.ProxyAuth.Secret != "" {
			return Config{}, fmt.Errorf("set %s or %s, not both", EnvProxySecret, EnvProxySecretFile)
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %w", EnvProxySecretFile, err)
		}
		cfg.ProxyAuth.Secret = strings.TrimSpace(string(b))
	}
	fs := flag.NewFlagSet("pve-multicluster", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&cfg.Listen, "listen", getenv(EnvListen), "listen address, default :8080 (127.0.0.1:8080 with --insecure-dev) (env "+EnvListen+")")
	fs.StringVar(&trusted, "trusted-proxies", getenv(EnvTrustedProxies),
		"comma-separated IPs or CIDRs of reverse proxies whose X-Forwarded-For is believed (env "+EnvTrustedProxies+")")
	fs.StringVar(&cfg.PVEProxy, "pve-proxy", getenv(EnvPVEProxy),
		"SOCKS5 proxy for the connections to the PVE nodes, socks5://[user:password@]host:port; TLS and the certificate pins run end to end through it (env "+EnvPVEProxy+")")
	fs.BoolVar(&cfg.OIDC.AllowEveryone, "oidc-allow-everyone", everyoneDefault,
		"with --oidc-autocreate and no --oidc-allowed-groups: create a hub user for every account at the provider (env "+EnvOIDCAllowEveryone+")")
	fs.StringVar(&cfg.DataDir, "data", orDefault(getenv(EnvData), "./data"), "data directory (env "+EnvData+")")
	fs.BoolVar(&cfg.InsecureDev, "insecure-dev", insecureDefault,
		"development mode: session cookie without Secure (plain http) and localhost origins allowed (env "+EnvInsecureDev+")")
	fs.StringVar(&cfg.WebDir, "web-dir", getenv(EnvWebDir), "serve this project's browser files (web/mc) from this directory instead of the embedded copy, for development (env "+EnvWebDir+")")
	fs.StringVar(&cfg.UpstreamDir, "upstream-dir", getenv(EnvUpstreamDir), "the stock UI files extracted by scripts/upstream-fetch.py; default the embedded copy (build tag embedui), else upstream/.cache/dist (env "+EnvUpstreamDir+")")
	fs.StringVar(&cfg.TLS, "tls", getenv(EnvTLS),
		"auto: serve HTTPS (self-signed certificate in the data dir unless --tls-cert/--tls-key are set); off: plain HTTP for use behind a TLS-terminating proxy. Default auto, or off with --insecure-dev (env "+EnvTLS+")")
	fs.StringVar(&cfg.TLSCert, "tls-cert", getenv(EnvTLSCert), "PEM certificate chain for HTTPS, reloaded when it changes (env "+EnvTLSCert+")")
	fs.StringVar(&cfg.TLSKey, "tls-key", getenv(EnvTLSKey), "PEM private key for HTTPS (env "+EnvTLSKey+")")
	fs.StringVar(&cfg.PublicURL, "public-url", getenv(EnvPublicURL),
		"the hub's external URL as browsers reach it, e.g. https://pvemc.example.com; needed for OIDC (env "+EnvPublicURL+")")
	fs.StringVar(&cfg.SourceURL, "source-url", orDefault(getenv(EnvSourceURL), DefaultSourceURL),
		"where users get the source code of this hub (AGPL); change it when you run a modified version (env "+EnvSourceURL+")")
	fs.StringVar(&cfg.OIDC.Issuer, "oidc-issuer", getenv(EnvOIDCIssuer), "OpenID Connect issuer URL; enables single sign-on (env "+EnvOIDCIssuer+")")
	fs.StringVar(&cfg.OIDC.ClientID, "oidc-client-id", getenv(EnvOIDCClientID),
		"OIDC client ID; the client secret comes from "+EnvOIDCClientSecret+" or "+EnvOIDCSecretFile+" (env "+EnvOIDCClientID+")")
	fs.StringVar(&cfg.OIDC.Name, "oidc-name", getenv(EnvOIDCName), "provider name on the sign-in button (env "+EnvOIDCName+")")
	fs.StringVar(&cfg.OIDC.Scopes, "oidc-scopes", orDefault(getenv(EnvOIDCScopes), "openid profile email"),
		"scopes to request, space or comma separated; add the one that carries groups if your provider needs it (env "+EnvOIDCScopes+")")
	fs.StringVar(&cfg.OIDC.UsernameClaim, "oidc-username-claim", orDefault(getenv(EnvOIDCUsernameClaim), "preferred_username"),
		"claim that names a hub user created at first sign-in (env "+EnvOIDCUsernameClaim+")")
	fs.StringVar(&cfg.OIDC.GroupsClaim, "oidc-groups-claim", orDefault(getenv(EnvOIDCGroupsClaim), "groups"),
		"claim with the user's groups: a list, a string or an object whose keys are groups (env "+EnvOIDCGroupsClaim+")")
	fs.StringVar(&cfg.OIDC.AdminGroups, "oidc-admin-groups", getenv(EnvOIDCAdminGroups),
		"groups whose members are hub admins; when set, the admin flag follows them at every sign-in (env "+EnvOIDCAdminGroups+")")
	fs.StringVar(&cfg.OIDC.AllowedGroups, "oidc-allowed-groups", getenv(EnvOIDCAllowedGroups),
		"only members of these groups may sign in (env "+EnvOIDCAllowedGroups+")")
	fs.BoolVar(&cfg.OIDC.AutoCreate, "oidc-autocreate", autoCreateDefault,
		"create a hub user at the first sign-in of an unknown person; otherwise users link their account first (env "+EnvOIDCAutoCreate+")")
	fs.StringVar(&cfg.OIDC.CAFile, "oidc-ca-file", getenv(EnvOIDCCAFile), "extra PEM CA certificates for the provider's TLS certificate (env "+EnvOIDCCAFile+")")
	fs.BoolVar(&cfg.PasswordLogin, "password-login", passwordDefault,
		"allow password sign-in; when false only the break-glass admin may use a password (env "+EnvPasswordLogin+")")
	fs.StringVar(&cfg.BreakGlassUser, "breakglass-user", getenv(EnvBreakGlassUser),
		"local admin that keeps password sign-in with --password-login=false; default the admin created at setup (env "+EnvBreakGlassUser+")")
	fs.StringVar(&cfg.ProxyAuth.UserHeader, "proxy-auth-user-header", getenv(EnvProxyUserHeader),
		"header in which a trusted reverse proxy names the signed-in person; enables proxy sign-in, which needs the shared secret from "+
			EnvProxySecret+" or "+EnvProxySecretFile+" (env "+EnvProxyUserHeader+")")
	fs.StringVar(&cfg.ProxyAuth.GroupsHeader, "proxy-auth-groups-header", getenv(EnvProxyGroupsHeader),
		"header with the person's groups, comma-separated (env "+EnvProxyGroupsHeader+")")
	fs.StringVar(&cfg.ProxyAuth.SecretHeader, "proxy-auth-secret-header", orDefault(getenv(EnvProxySecretHeader), "X-PVEMC-Proxy-Secret"),
		"header in which the proxy sends the shared secret (env "+EnvProxySecretHeader+")")
	fs.StringVar(&cfg.ProxyAuth.Name, "proxy-auth-name", getenv(EnvProxyName), "name of the proxy's sign-in on the hub login window (env "+EnvProxyName+")")
	fs.StringVar(&cfg.ProxyAuth.AdminGroups, "proxy-auth-admin-groups", getenv(EnvProxyAdminGroups),
		"groups whose members are hub admins; when set, the admin flag follows them at every sign-in (env "+EnvProxyAdminGroups+")")
	fs.StringVar(&cfg.ProxyAuth.AllowedGroups, "proxy-auth-allowed-groups", getenv(EnvProxyAllowedGroups),
		"only members of these groups may sign in (env "+EnvProxyAllowedGroups+")")
	fs.BoolVar(&cfg.ProxyAuth.AutoCreate, "proxy-auth-autocreate", proxyAutoCreateDefault,
		"create a hub user at the first sign-in of an unknown person; otherwise users link their account first (env "+EnvProxyAutoCreate+")")
	fs.BoolVar(&cfg.ProxyAuth.AllowEveryone, "proxy-auth-allow-everyone", proxyEveryoneDefault,
		"with --proxy-auth-autocreate and no --proxy-auth-allowed-groups: create a hub user for everyone the proxy lets through (env "+EnvProxyAllowEveryone+")")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
		if cfg.InsecureDev {
			cfg.Listen = "127.0.0.1:8080"
		}
	}
	// development mode relaxes cookies and origins: never on an address others can reach
	if cfg.InsecureDev && !loopbackListen(cfg.Listen) {
		return Config{}, fmt.Errorf("--insecure-dev only on a loopback address (127.0.0.1, ::1, localhost), got --listen %q", cfg.Listen)
	}
	for _, p := range strings.Split(trusted, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			a, err := netip.ParseAddr(p)
			if err != nil {
				return Config{}, fmt.Errorf("--trusted-proxies: %q is no IP or CIDR", p)
			}
			cfg.TrustedProxies = append(cfg.TrustedProxies, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		pf, err := netip.ParsePrefix(p)
		if err != nil {
			return Config{}, fmt.Errorf("--trusted-proxies: %q is no IP or CIDR", p)
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, pf.Masked())
	}
	if cfg.PublicURL != "" {
		pub, err := url.Parse(cfg.PublicURL)
		if err != nil || pub.Host == "" || (pub.Scheme != "https" && pub.Scheme != "http") || (pub.Path != "" && pub.Path != "/") || pub.RawQuery != "" || pub.User != nil {
			return Config{}, fmt.Errorf("--public-url must be scheme and host only, like https://pvemc.example.com, got %q", cfg.PublicURL)
		}
		if pub.Scheme == "http" && !cfg.InsecureDev {
			return Config{}, errors.New("--public-url must use https (http only with --insecure-dev)")
		}
		cfg.PublicURL = pub.Scheme + "://" + pub.Host
	}
	if cfg.DataDir == "" {
		return Config{}, errors.New("--data must not be empty")
	}
	switch cfg.TLS {
	case "":
		cfg.TLS = "auto"
		if cfg.InsecureDev {
			cfg.TLS = "off"
		}
	case "auto", "off":
	default:
		return Config{}, fmt.Errorf("--tls must be auto or off, got %q", cfg.TLS)
	}
	if cfg.TLS == "off" && (cfg.TLSCert != "" || cfg.TLSKey != "") {
		return Config{}, errors.New("--tls-cert/--tls-key given but --tls is off")
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return Config{}, errors.New("set both --tls-cert and --tls-key, or neither")
	}
	if err := checkOIDC(&cfg); err != nil {
		return Config{}, err
	}
	if err := checkProxyAuth(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func checkProxyAuth(cfg *Config) error {
	p := cfg.ProxyAuth
	if !p.Enabled() {
		if p.Secret != "" {
			return fmt.Errorf("%s is set but --proxy-auth-user-header is not", EnvProxySecret)
		}
		return nil
	}
	if cfg.OIDC.Enabled() {
		return errors.New("use one single sign-on method: --oidc-issuer or --proxy-auth-user-header, not both")
	}
	if len(p.Secret) < 32 {
		return fmt.Errorf("--proxy-auth-user-header needs a shared secret of at least 32 characters in %s or %s "+
			"(e.g. `openssl rand -base64 32`); the proxy sends it in --proxy-auth-secret-header", EnvProxySecret, EnvProxySecretFile)
	}
	if p.AutoCreate && strings.TrimSpace(p.AllowedGroups) == "" && !p.AllowEveryone {
		return errors.New("--proxy-auth-autocreate without --proxy-auth-allowed-groups would give everyone the proxy lets through a hub user; " +
			"set --proxy-auth-allowed-groups, or --proxy-auth-allow-everyone if that is intended")
	}
	if (strings.TrimSpace(p.AllowedGroups) != "" || strings.TrimSpace(p.AdminGroups) != "") && p.GroupsHeader == "" {
		return errors.New("--proxy-auth-allowed-groups and --proxy-auth-admin-groups need --proxy-auth-groups-header")
	}
	return nil
}

func checkOIDC(cfg *Config) error {
	o := cfg.OIDC
	if !o.Enabled() {
		if !cfg.PasswordLogin && !cfg.ProxyAuth.Enabled() {
			return errors.New("--password-login=false needs single sign-on (--oidc-issuer or --proxy-auth-user-header)")
		}
		return nil
	}
	if o.ClientID == "" {
		return errors.New("--oidc-issuer needs --oidc-client-id")
	}
	iss, err := url.Parse(o.Issuer)
	if err != nil || iss.Host == "" || (iss.Scheme != "https" && iss.Scheme != "http") {
		return fmt.Errorf("--oidc-issuer must be an absolute URL, got %q", o.Issuer)
	}
	if iss.Scheme == "http" && !cfg.InsecureDev {
		return errors.New("--oidc-issuer must use https (http only with --insecure-dev)")
	}
	if cfg.PublicURL == "" {
		return errors.New("--oidc-issuer needs --public-url (the callback is <public URL>/hub/oidc/callback)")
	}
	if o.AutoCreate && strings.TrimSpace(o.AllowedGroups) == "" && !o.AllowEveryone {
		return errors.New("--oidc-autocreate without --oidc-allowed-groups would give every account at the provider a hub user; " +
			"set --oidc-allowed-groups, or --oidc-allow-everyone if that is intended")
	}
	return nil
}

// loopbackListen reports whether a listen address is reachable only from this host.
func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// OIDCRedirectURL is the callback URL to register at the provider.
func (c Config) OIDCRedirectURL() string { return c.PublicURL + "/hub/oidc/callback" }

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
