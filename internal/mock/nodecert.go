package mock

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Node certificates and ACME orders with the behaviour of PVE 9.3.1 (probed 2026-11-29):
//
//   - GET certificates/info lists pve-root-ca.pem, pve-ssl.pem and, when set, pveproxy-ssl.pem.
//   - POST certificates/custom: a body without a PEM certificate is 400 {certificates: "invalid
//     format - PEM chain could not be split into separate entries"}; without `key` and no stored
//     key 400 {key: "Attempted to upload custom certificate without (existing) key."}; an existing
//     custom certificate without `force` 500 "Custom certificate file exists but force flag is not
//     set." PVE does not check that the key matches the certificate. The answer is the info of the
//     new pveproxy-ssl.pem. DELETE always succeeds.
//   - ACME order (task acmenewcert) without domains in the node config fails ("ACME domain list in
//     node configuration is missing!"), with an unknown account as task error "ACME account config
//     file 'x' does not exist."; renew without a certificate is 500 "No current (custom)
//     certificate found, please order a new certificate!"; revoke without one 500 "can't open
//     '/etc/pve/nodes/<node>/pveproxy-ssl.pem' - No such file or directory".
//   - Node config `acmedomainN`: an unknown plugin is 500 "plugin 'x' for domain 'd' not found!", a
//     domain used twice 500 "duplicate domain 'd' in ACME config properties 'acmedomainA' and
//     'acmedomainB'". `acme` (account=, domains=) is not checked against the accounts.
//
// The mock signs with ECDSA keys (fast); the API node shows the certificate the mock really serves
// as its pve-ssl.pem, so the hub's pinned fingerprint matches it.

type certCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

type nodeCerts struct {
	ssl     string // pve-ssl.pem
	custom  string // pveproxy-ssl.pem ("" = none)
	key     bool   // pveproxy-ssl.key stored
	acme    bool   // the custom certificate came from an ACME order
	acmeExp time.Time
}

func pemCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func (s *Server) makeCert(subject pkix.Name, dns []string, ips []net.IP, parent *certCA, ca bool, from time.Time, life time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: subject, NotBefore: from, NotAfter: from.Add(life),
		DNSNames: dns, IPAddresses: ips, BasicConstraintsValid: true, IsCA: ca}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		panic(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key, pemCert(der)
}

func (s *Server) rootCA() *certCA {
	if s.st.rootCA == nil {
		name := pkix.Name{CommonName: "Proxmox Virtual Environment", OrganizationalUnit: []string{"8f5a1c2e-3b4d-4e6f-9a0b-1c2d3e4f5a6b"},
			Organization: []string{"PVE Cluster Manager CA"}}
		c, k, p := s.makeCert(name, nil, nil, nil, true, s.clock.Now().Add(-48*time.Hour), 10*365*24*time.Hour)
		s.st.rootCA = &certCA{cert: c, key: k, pem: p}
	}
	return s.st.rootCA
}

func (s *Server) acmeCAOf() *certCA {
	if s.st.acmeIssuer == nil {
		c, k, p := s.makeCert(pkix.Name{CommonName: "Mock ACME Intermediate", Organization: []string{"pve-mock"}}, nil, nil, nil, true,
			s.clock.Now().Add(-48*time.Hour), 5*365*24*time.Hour)
		s.st.acmeIssuer = &certCA{cert: c, key: k, pem: p}
	}
	return s.st.acmeIssuer
}

// SetServingCert tells the mock which certificate it serves over TLS; the API node shows it as
// its pve-ssl.pem.
func (s *Server) SetServingCert(der []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servingCert = pemCert(der)
}

func (s *Server) certsOf(n *node) *nodeCerts {
	if s.st.certs == nil {
		s.st.certs = map[string]*nodeCerts{}
	}
	if nc := s.st.certs[n.Name]; nc != nil {
		return nc
	}
	nc := &nodeCerts{}
	if s.servingCert != "" && n.Name == s.apiNode() {
		nc.ssl = s.servingCert
	} else {
		name := pkix.Name{OrganizationalUnit: []string{"PVE Cluster Node"}, Organization: []string{"Proxmox Virtual Environment"},
			CommonName: n.Name + ".lab.example"}
		ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
		if ip := net.ParseIP(n.IP); ip != nil {
			ips = append(ips, ip)
		}
		_, _, nc.ssl = s.makeCert(name, []string{"localhost", n.Name, n.Name + ".lab.example"}, ips, s.rootCA(),
			false, s.clock.Now().Add(-47*time.Hour), 2*365*24*time.Hour)
	}
	s.st.certs[n.Name] = nc
	return nc
}

var rdnShort = map[string]string{"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O",
	"2.5.4.11": "OU", "1.2.840.113549.1.9.1": "emailAddress"}

// oneline formats a name as OpenSSL's one-line form, in the certificate's order (/CN=a/O=b).
func oneline(names []pkix.AttributeTypeAndValue) string {
	var b strings.Builder
	for _, a := range names {
		k := rdnShort[a.Type.String()]
		if k == "" {
			k = a.Type.String()
		}
		fmt.Fprintf(&b, "/%s=%v", k, a.Value)
	}
	return b.String()
}

// ipText writes IPv6 addresses fully expanded, as PVE lists them.
func ipText(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	parts := make([]string, 8)
	for i := range parts {
		parts[i] = fmt.Sprintf("%02x%02x", ip[2*i], ip[2*i+1])
	}
	return strings.Join(parts, ":")
}

func splitPEMCerts(s string) []*pem.Block {
	var out []*pem.Block
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, b)
		}
	}
}

func certInfo(p, filename string) map[string]any {
	blocks := splitPEMCerts(p)
	if len(blocks) == 0 {
		return map[string]any{"filename": filename}
	}
	c, err := x509.ParseCertificate(blocks[0].Bytes)
	if err != nil {
		return map[string]any{"filename": filename}
	}
	san := []string{}
	for _, ip := range c.IPAddresses {
		san = append(san, ipText(ip))
	}
	san = append(san, c.DNSNames...)
	san = append(san, c.EmailAddresses...)
	for _, u := range c.URIs {
		san = append(san, u.String())
	}
	kt, bits := "unknown", 0
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		kt, bits = "rsaEncryption", k.N.BitLen()
	case *ecdsa.PublicKey:
		kt, bits = "id-ecPublicKey", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		kt, bits = "ED25519", 256
	}
	return map[string]any{"filename": filename, "subject": oneline(c.Subject.Names), "issuer": oneline(c.Issuer.Names),
		"notbefore": c.NotBefore.Unix(), "notafter": c.NotAfter.Unix(), "san": san, "fingerprint": Fingerprint(c.Raw),
		"public-key-type": kt, "public-key-bits": bits, "pem": pemCert(c.Raw)}
}

func (c *ctx) certNode(write bool) (*node, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if write {
		if err := c.require("/nodes/"+n.Name+"/certificates", "Sys.Modify"); err != nil {
			return nil, err
		}
	}
	return n, nil
}

func handleCertInfo(c *ctx) (any, *apiError) {
	n, err := c.certNode(false)
	if err != nil {
		return nil, err
	}
	nc := c.s.certsOf(n)
	out := []any{certInfo(c.s.rootCA().pem, "pve-root-ca.pem"), certInfo(nc.ssl, "pve-ssl.pem")}
	if nc.custom != "" {
		out = append(out, certInfo(nc.custom, "pveproxy-ssl.pem"))
	}
	return out, nil
}

func (s *Server) restartProxyLine(n *node, restart bool) {
	if restart {
		ns := s.sysOf(n)
		ns.Journal = append(ns.Journal, jEntry{T: s.clock.Now().UnixMicro(), ID: "pveproxy", PID: 1201, Unit: "pveproxy.service",
			Msg: "received signal TERM", P: 6, Boot: 1}, jEntry{T: s.clock.Now().Add(time.Second).UnixMicro(), ID: "systemd", PID: 1,
			Unit: "pveproxy.service", Msg: "Started pveproxy.service - PVE API Proxy Server.", P: 6, Boot: 1})
	}
}

func handleCertCustomUpload(c *ctx) (any, *apiError) {
	n, err := c.certNode(true)
	if err != nil {
		return nil, err
	}
	force, err := c.boolParam("force")
	if err != nil {
		return nil, err
	}
	restart, err := c.boolParam("restart")
	if err != nil {
		return nil, err
	}
	blocks := splitPEMCerts(c.str("certificates"))
	if len(blocks) == 0 {
		return nil, paramErr1("certificates", "invalid format - PEM chain could not be split into separate entries")
	}
	if _, perr := x509.ParseCertificate(blocks[0].Bytes); perr != nil {
		return nil, paramErr1("certificates", "invalid format - unable to parse certificate")
	}
	key := c.str("key")
	if key != "" && !strings.Contains(key, "-----BEGIN") {
		return nil, paramErr1("key", "invalid format - not a PEM string")
	}
	nc := c.s.certsOf(n)
	if key == "" && !nc.key {
		return nil, paramErr1("key", "Attempted to upload custom certificate without (existing) key.")
	}
	if nc.custom != "" && !force {
		return nil, internalErr("Custom certificate file exists but force flag is not set.\n")
	}
	var chain strings.Builder
	for _, b := range blocks {
		chain.Write(pem.EncodeToMemory(b))
	}
	nc.custom, nc.acme = chain.String(), false
	nc.key = true
	c.s.restartProxyLine(n, restart)
	return certInfo(nc.custom, "pveproxy-ssl.pem"), nil
}

func handleCertCustomDelete(c *ctx) (any, *apiError) {
	n, err := c.certNode(true)
	if err != nil {
		return nil, err
	}
	restart, err := c.boolParam("restart")
	if err != nil {
		return nil, err
	}
	nc := c.s.certsOf(n)
	nc.custom, nc.key, nc.acme = "", false, false
	c.s.restartProxyLine(n, restart)
	return nil, nil
}

type acmeDomain struct {
	Key, Domain, Plugin, Alias string
}

// acmeDomains reads acmedomainN (and the legacy `acme: domains=a;b`) from a node config.
func acmeDomains(cfg map[string]string) []acmeDomain {
	var out []acmeDomain
	for i := 0; i < 6; i++ {
		k := "acmedomain" + strconv.Itoa(i)
		v := cfg[k]
		if v == "" {
			continue
		}
		p := parseProp(v)
		d := acmeDomain{Key: k, Domain: p.first, Plugin: p.get("plugin"), Alias: p.get("alias")}
		if d.Domain == "" {
			d.Domain = p.get("domain")
		}
		if d.Plugin == "" {
			d.Plugin = "standalone"
		}
		out = append(out, d)
	}
	for _, dom := range strings.Split(parseProp(cfg["acme"]).get("domains"), ";") {
		if dom != "" {
			out = append(out, acmeDomain{Key: "acme", Domain: dom, Plugin: "standalone"})
		}
	}
	return out
}

func acmeAccountName(cfg map[string]string) string {
	if a := parseProp(cfg["acme"]).get("account"); a != "" {
		return a
	}
	return "default"
}

// checkAcmeDomains validates a node config after a change, as PVE does on PUT.
func (s *Server) checkAcmeDomains(cfg map[string]string, changed map[string]bool) *apiError {
	seen := map[string]string{}
	keys := make([]string, 0, 6)
	for k := range cfg {
		if strings.HasPrefix(k, "acmedomain") {
			keys = append(keys, k)
		}
	}
	// keys the request set come last, so a duplicate names the existing key first
	sort.Slice(keys, func(i, j int) bool {
		if changed[keys[i]] != changed[keys[j]] {
			return changed[keys[j]]
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		p := parseProp(cfg[k])
		dom, plugin := p.first, p.get("plugin")
		if dom == "" {
			dom = p.get("domain")
		}
		if dom == "" {
			return paramErr1(k, "invalid format - property 'domain' is missing")
		}
		if plugin != "" && plugin != "standalone" && s.acmePlugin(plugin) == nil {
			return internalErr("plugin '%s' for domain '%s' not found!", plugin, dom)
		}
		if o, dup := seen[strings.ToLower(dom)]; dup {
			return internalErr("duplicate domain '%s' in ACME config properties '%s' and '%s'", dom, o, k)
		}
		seen[strings.ToLower(dom)] = k
	}
	return nil
}

func acmeTaskStart(c *ctx, n *node) ([]acmeDomain, *acmeAccount, string, *apiError) {
	cfg := n.Config
	doms := acmeDomains(cfg)
	if len(doms) == 0 {
		return nil, nil, "", internalErr("ACME domain list in node configuration is missing!")
	}
	name := acmeAccountName(cfg)
	return doms, c.s.st.acmeAccounts[name], name, nil
}

func (s *Server) acmeOrderLines(doms []acmeDomain, acc *acmeAccount) []taskLine {
	at := time.Duration(0)
	step := func(d time.Duration, text string) taskLine { at += d; return taskLine{at, text} }
	ls := []taskLine{step(0, "Loading ACME account details"), step(200*time.Millisecond, "Placing ACME order")}
	base := strings.TrimSuffix(acc.Directory, "/directory")
	ls = append(ls, step(200*time.Millisecond, "Order URL: "+base+"/order/"+strconv.Itoa(1000+len(doms))))
	for _, d := range doms {
		ls = append(ls, step(150*time.Millisecond, "Getting authorization details from '"+base+"/authz/"+d.Domain+"'"))
		ls = append(ls, step(100*time.Millisecond, "The validation for "+d.Domain+" is pending!"))
		if d.Plugin == "standalone" {
			ls = append(ls, step(100*time.Millisecond, "Setting up webserver"))
		} else {
			target := d.Domain
			if d.Alias != "" {
				target = d.Alias
			}
			ls = append(ls, step(100*time.Millisecond, "["+d.Domain+"] Setting DNS record with plugin '"+d.Plugin+"' for _acme-challenge."+target))
		}
		ls = append(ls, step(100*time.Millisecond, "Triggering validation"), step(300*time.Millisecond, "Status is 'valid', domain '"+d.Domain+"' OK!"))
	}
	return append(ls, step(100*time.Millisecond, "All domains validated!"), step(100*time.Millisecond, "Creating CSR"),
		step(100*time.Millisecond, "Checking order status"), step(100*time.Millisecond, "Order is ready, finalizing order"),
		step(200*time.Millisecond, "Downloading certificate"), step(100*time.Millisecond, "Setting pveproxy certificate and key"),
		step(100*time.Millisecond, "Restarting pveproxy"))
}

func (s *Server) issueAcmeCert(n *node, doms []acmeDomain) {
	names := make([]string, 0, len(doms))
	for _, d := range doms {
		names = append(names, d.Domain)
	}
	now := s.clock.Now()
	_, _, p := s.makeCert(pkix.Name{CommonName: names[0]}, names, nil, s.acmeCAOf(), false, now, 90*24*time.Hour)
	nc := s.certsOf(n)
	nc.custom, nc.key, nc.acme, nc.acmeExp = p+s.acmeCAOf().pem, true, true, now.Add(90*24*time.Hour)
}

func handleAcmeOrder(c *ctx) (any, *apiError) {
	n, err := c.certNode(true)
	if err != nil {
		return nil, err
	}
	force, err := c.boolParam("force")
	if err != nil {
		return nil, err
	}
	doms, acc, name, err := acmeTaskStart(c, n)
	if err != nil {
		return nil, err
	}
	nc := c.s.certsOf(n)
	if nc.custom != "" && !force {
		return nil, internalErr("Custom certificate exists but 'force' is not set.")
	}
	if acc == nil {
		t := c.s.startTask(n.Name, "acmenewcert", "", c.who.authID(), 200*time.Millisecond, nil, func() string {
			return "ACME account config file '" + name + "' does not exist."
		})
		return t.UPID, nil
	}
	lines := c.s.acmeOrderLines(doms, acc)
	t := c.s.startTask(n.Name, "acmenewcert", "", c.who.authID(), lines[len(lines)-1].at+200*time.Millisecond, lines, func() string {
		c.s.issueAcmeCert(n, doms)
		return "OK"
	})
	return t.UPID, nil
}

func handleAcmeRenew(c *ctx) (any, *apiError) {
	n, err := c.certNode(true)
	if err != nil {
		return nil, err
	}
	force, err := c.boolParam("force")
	if err != nil {
		return nil, err
	}
	nc := c.s.certsOf(n)
	if nc.custom == "" {
		return nil, internalErr("No current (custom) certificate found, please order a new certificate!")
	}
	doms, acc, name, err := acmeTaskStart(c, n)
	if err != nil {
		return nil, err
	}
	if !force && (!nc.acme || nc.acmeExp.Sub(c.s.clock.Now()) > 30*24*time.Hour) {
		return nil, internalErr("Certificate does not expire within the next 30 days, and force is not set.")
	}
	if acc == nil {
		t := c.s.startTask(n.Name, "acmerenew", "", c.who.authID(), 200*time.Millisecond, nil, func() string {
			return "ACME account config file '" + name + "' does not exist."
		})
		return t.UPID, nil
	}
	lines := append([]taskLine{{0, "Renewing certificate"}}, c.s.acmeOrderLines(doms, acc)...)
	t := c.s.startTask(n.Name, "acmerenew", "", c.who.authID(), lines[len(lines)-1].at+200*time.Millisecond, lines, func() string {
		c.s.issueAcmeCert(n, doms)
		return "OK"
	})
	return t.UPID, nil
}

func handleAcmeRevoke(c *ctx) (any, *apiError) {
	n, err := c.certNode(true)
	if err != nil {
		return nil, err
	}
	nc := c.s.certsOf(n)
	if nc.custom == "" {
		return nil, internalErr("can't open '/etc/pve/nodes/%s/pveproxy-ssl.pem' - No such file or directory", n.Name)
	}
	name := acmeAccountName(n.Config)
	acc := c.s.st.acmeAccounts[name]
	lines := []taskLine{{0, "Loading ACME account details"}, {200 * time.Millisecond, "Revoking certificate"},
		{500 * time.Millisecond, "Deleting certificate files"}, {600 * time.Millisecond, "Restarting pveproxy to revert to self-signed certificates"}}
	t := c.s.startTask(n.Name, "acmerevoke", "", c.who.authID(), 800*time.Millisecond, lines, func() string {
		if acc == nil {
			return "ACME account config file '" + name + "' does not exist."
		}
		if !nc.acme {
			return "Revocation failed: certificate was not issued by this CA"
		}
		nc.custom, nc.key, nc.acme = "", false, false
		return "OK"
	})
	return t.UPID, nil
}

func (s *Server) certRoutes(r *router) {
	r.add("GET", "/nodes/{node}/certificates", func(c *ctx) (any, *apiError) {
		if _, err := c.node(); err != nil {
			return nil, err
		}
		return []any{map[string]any{"name": "acme"}, map[string]any{"name": "custom"}, map[string]any{"name": "info"}}, nil
	})
	r.add("GET", "/nodes/{node}/certificates/info", handleCertInfo)
	r.add("POST", "/nodes/{node}/certificates/custom", handleCertCustomUpload)
	r.add("DELETE", "/nodes/{node}/certificates/custom", handleCertCustomDelete)
	r.add("GET", "/nodes/{node}/certificates/acme", func(c *ctx) (any, *apiError) {
		if _, err := c.node(); err != nil {
			return nil, err
		}
		return []any{map[string]any{"name": "certificate"}}, nil
	})
	r.add("POST", "/nodes/{node}/certificates/acme/certificate", handleAcmeOrder)
	r.add("PUT", "/nodes/{node}/certificates/acme/certificate", handleAcmeRenew)
	r.add("DELETE", "/nodes/{node}/certificates/acme/certificate", handleAcmeRevoke)
}
