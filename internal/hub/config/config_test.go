package config

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaults(t *testing.T) {
	c, err := Parse(nil, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.DataDir != "./data" || c.InsecureDev || c.WebDir != "" {
		t.Fatalf("%+v", c)
	}
}

func TestEnvAndFlagPrecedence(t *testing.T) {
	e := env(map[string]string{EnvListen: "127.0.0.1:9000", EnvData: "/var/lib/n", EnvInsecureDev: "true", EnvSecretKey: "k"})
	c, err := Parse(nil, e, io.Discard)
	if err != nil || c.Listen != "127.0.0.1:9000" || c.DataDir != "/var/lib/n" || !c.InsecureDev || c.SecretKey != "k" {
		t.Fatalf("env: %+v %v", c, err)
	}
	c, err = Parse([]string{"--listen", "127.0.0.1:1", "--insecure-dev=false", "--web-dir", "web/build"}, e, io.Discard)
	if err != nil || c.Listen != "127.0.0.1:1" || c.InsecureDev || c.WebDir != "web/build" {
		t.Fatalf("flags: %+v %v", c, err)
	}
}

func TestErrors(t *testing.T) {
	if _, err := Parse(nil, env(map[string]string{EnvInsecureDev: "maybe"}), io.Discard); err == nil {
		t.Error("bad bool accepted")
	}
	if _, err := Parse([]string{"extra"}, env(nil), io.Discard); err == nil {
		t.Error("extra argument accepted")
	}
	// development mode only on loopback
	for _, l := range []string{":8080", "0.0.0.0:8080", "192.0.2.5:8080"} {
		if _, err := Parse([]string{"--insecure-dev", "--listen", l}, env(nil), io.Discard); err == nil {
			t.Errorf("--insecure-dev on %s accepted", l)
		}
	}
	for _, l := range []string{"127.0.0.1:8080", "[::1]:8080", "localhost:8080"} {
		if _, err := Parse([]string{"--insecure-dev", "--listen", l}, env(nil), io.Discard); err != nil {
			t.Errorf("--insecure-dev on %s: %v", l, err)
		}
	}
	if c, err := Parse([]string{"--insecure-dev"}, env(nil), io.Discard); err != nil || c.Listen != "127.0.0.1:8080" {
		t.Errorf("dev default listen: %+v %v", c.Listen, err)
	}
	if _, err := Parse([]string{"--public-url", "https://u:p@hub.example.com"}, env(nil), io.Discard); err == nil {
		t.Error("public URL with credentials accepted")
	}
	if _, err := Parse([]string{"--public-url", "http://hub.example.com"}, env(nil), io.Discard); err == nil {
		t.Error("plain http public URL accepted without --insecure-dev")
	}
}

func TestTrustedProxies(t *testing.T) {
	c, err := Parse([]string{"--trusted-proxies", "10.0.0.1, 198.51.100.0/24,fd00::/8"}, env(nil), io.Discard)
	if err != nil || len(c.TrustedProxies) != 3 || c.TrustedProxies[0].String() != "10.0.0.1/32" || c.TrustedProxies[1].String() != "198.51.100.0/24" {
		t.Fatalf("%v %v", c.TrustedProxies, err)
	}
	if _, err := Parse([]string{"--trusted-proxies", "nope"}, env(nil), io.Discard); err == nil {
		t.Error("bad proxy accepted")
	}
}

func TestTLSModes(t *testing.T) {
	c, err := Parse(nil, env(nil), io.Discard)
	if err != nil || c.TLS != "auto" {
		t.Fatalf("default: %+v %v", c, err)
	}
	c, err = Parse([]string{"--insecure-dev"}, env(nil), io.Discard)
	if err != nil || c.TLS != "off" {
		t.Fatalf("insecure-dev default: %+v %v", c, err)
	}
	c, err = Parse(nil, env(map[string]string{EnvTLS: "off"}), io.Discard)
	if err != nil || c.TLS != "off" {
		t.Fatalf("env off: %+v %v", c, err)
	}
	c, err = Parse([]string{"--tls-cert", "c", "--tls-key", "k"}, env(nil), io.Discard)
	if err != nil || c.TLS != "auto" || c.TLSCert != "c" {
		t.Fatalf("files: %+v %v", c, err)
	}
	for _, args := range [][]string{
		{"--tls", "maybe"},
		{"--tls", "off", "--tls-cert", "c", "--tls-key", "k"},
		{"--tls-cert", "c"},
	} {
		if _, err := Parse(args, env(nil), io.Discard); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestOIDC(t *testing.T) {
	base := map[string]string{EnvOIDCIssuer: "https://idp.example.com", EnvOIDCClientID: "hub", EnvOIDCClientSecret: "s", EnvPublicURL: "https://hub.example.com/"}
	c, err := Parse(nil, env(base), io.Discard)
	if err != nil || !c.OIDC.Enabled() || c.OIDCRedirectURL() != "https://hub.example.com/hub/oidc/callback" ||
		c.OIDC.Scopes != "openid profile email" || c.OIDC.GroupsClaim != "groups" || c.OIDC.UsernameClaim != "preferred_username" ||
		!c.PasswordLogin || c.OIDC.AutoCreate || c.OIDC.ClientSecret != "s" {
		t.Fatalf("oidc: %+v %v", c, err)
	}
	// auto-create needs allowed groups, or an explicit "everyone"
	if _, err := Parse([]string{"--oidc-autocreate"}, env(base), io.Discard); err == nil {
		t.Fatal("auto-create for everyone accepted without --oidc-allow-everyone")
	}
	if _, err := Parse([]string{"--oidc-autocreate", "--oidc-allow-everyone"}, env(base), io.Discard); err != nil {
		t.Fatal(err)
	}
	c, err = Parse([]string{"--password-login=false", "--oidc-autocreate", "--oidc-allowed-groups", "staff", "--oidc-admin-groups", "a,b"}, env(base), io.Discard)
	if err != nil || c.PasswordLogin || !c.OIDC.AutoCreate || c.OIDC.AdminGroups != "a,b" {
		t.Fatalf("flags: %+v %v", c, err)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secret, []byte("from-file\n"), 0o600)
	fromFile := map[string]string{EnvOIDCIssuer: "https://idp.example.com", EnvOIDCClientID: "hub", EnvOIDCSecretFile: secret, EnvPublicURL: "https://hub.example.com"}
	if c, err := Parse(nil, env(fromFile), io.Discard); err != nil || c.OIDC.ClientSecret != "from-file" {
		t.Fatalf("secret file: %+v %v", c.OIDC, err)
	}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for name, e := range map[string]map[string]string{
		"no client id":     with(EnvOIDCClientID, ""),
		"no public url":    with(EnvPublicURL, ""),
		"http issuer":      with(EnvOIDCIssuer, "http://idp.example.com"),
		"relative issuer":  with(EnvOIDCIssuer, "idp"),
		"public url path":  with(EnvPublicURL, "https://hub.example.com/sub"),
		"http public url":  with(EnvPublicURL, "http://hub.example.com"),
		"both secrets":     with(EnvOIDCSecretFile, secret),
		"bad autocreate":   with(EnvOIDCAutoCreate, "perhaps"),
		"no password, sso": {EnvPasswordLogin: "false"},
	} {
		if _, err := Parse(nil, env(e), io.Discard); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// plain http is fine in development
	dev := with(EnvOIDCIssuer, "http://127.0.0.1:18090")
	dev[EnvPublicURL] = "http://127.0.0.1:18080"
	if _, err := Parse([]string{"--insecure-dev"}, env(dev), io.Discard); err != nil {
		t.Fatalf("dev: %v", err)
	}
}

func TestProxyAuth(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	base := map[string]string{EnvProxyUserHeader: "X-User", EnvProxySecret: secret}
	c, err := Parse(nil, env(base), io.Discard)
	if err != nil || !c.ProxyAuth.Enabled() || c.ProxyAuth.SecretHeader != "X-PVEMC-Proxy-Secret" || c.ProxyAuth.Secret != secret {
		t.Fatalf("proxy auth: %+v %v", c.ProxyAuth, err)
	}
	// password sign-in can be switched off with proxy sign-in as the single sign-on
	if c, err := Parse([]string{"--password-login=false"}, env(base), io.Discard); err != nil || c.PasswordLogin {
		t.Fatalf("password off: %+v %v", c, err)
	}
	file := filepath.Join(t.TempDir(), "proxy")
	_ = os.WriteFile(file, []byte(secret+"\n"), 0o600)
	if c, err := Parse(nil, env(map[string]string{EnvProxyUserHeader: "X-User", EnvProxySecretFile: file}), io.Discard); err != nil || c.ProxyAuth.Secret != secret {
		t.Fatalf("secret file: %+v %v", c.ProxyAuth, err)
	}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for name, e := range map[string]map[string]string{
		"no secret":               {EnvProxyUserHeader: "X-User"},
		"short secret":            with(EnvProxySecret, "short"),
		"secret without header":   {EnvProxySecret: secret},
		"secret twice":            with(EnvProxySecretFile, file),
		"with oidc":               with(EnvOIDCIssuer, "https://idp.example.com", EnvOIDCClientID, "hub", EnvPublicURL, "https://hub.example.com"),
		"autocreate for everyone": with(EnvProxyAutoCreate, "true"),
		"groups without header":   with(EnvProxyAllowedGroups, "staff"),
		"admin groups, no header": with(EnvProxyAdminGroups, "admins"),
		"bad autocreate value":    with(EnvProxyAutoCreate, "maybe"),
	} {
		if _, err := Parse(nil, env(e), io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse(nil, env(with(EnvProxyAutoCreate, "true", EnvProxyAllowedGroups, "staff", EnvProxyGroupsHeader, "X-Groups")), io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestPVEProxy(t *testing.T) {
	c, err := Parse(nil, env(map[string]string{EnvPVEProxy: "socks5://vpn:1080"}), io.Discard)
	if err != nil || c.PVEProxy != "socks5://vpn:1080" {
		t.Fatalf("env: %+v %v", c, err)
	}
	if c, err := Parse([]string{"--pve-proxy", "socks5://other:1080"}, env(nil), io.Discard); err != nil || c.PVEProxy != "socks5://other:1080" {
		t.Fatalf("flag: %+v %v", c, err)
	}
}
