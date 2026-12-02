package mock

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testCertPEM(t *testing.T, cn string, sans ...string) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn, Organization: []string{"Lab"}},
		NotBefore: testEpoch, NotAfter: testEpoch.Add(30 * 24 * time.Hour), DNSNames: sans, IPAddresses: []net.IP{net.ParseIP("2001:db8::1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	return pemCert(der), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
}

func TestNodeCertificates(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	C := "/nodes/pve2/certificates"
	l := e.mustOK(e.do("GET", C+"/info", a, nil)).dataList(t)
	if len(l) != 2 || l[0]["filename"] != "pve-root-ca.pem" || l[1]["filename"] != "pve-ssl.pem" ||
		!strings.Contains(l[1]["subject"].(string), "/CN=pve2.lab.example") || l[1]["issuer"] != l[0]["subject"] {
		t.Fatalf("info %v", l)
	}
	if san := l[1]["san"].([]any); san[1] != "0000:0000:0000:0000:0000:0000:0000:0001" {
		t.Fatalf("san %v", san)
	}
	cert, key := testCertPEM(t, "pve2.example.com", "pve2.example.com")
	for _, c := range []struct {
		form url.Values
		code int
		want string
	}{
		{url.Values{"certificates": {"hello"}}, 400, "PEM chain could not be split"},
		{url.Values{"certificates": {cert}}, 400, "without (existing) key"},
	} {
		if r := e.do("POST", C+"/custom", a, c.form); r.code != c.code || !strings.Contains(r.raw, c.want) {
			t.Fatalf("%d %s", r.code, r.raw)
		}
	}
	info := e.mustOK(e.do("POST", C+"/custom", a, url.Values{"certificates": {cert}, "key": {key}, "restart": {"1"}})).dataMap(t)
	if info["filename"] != "pveproxy-ssl.pem" || info["subject"] != "/O=Lab/CN=pve2.example.com" || info["public-key-type"] != "id-ecPublicKey" {
		t.Fatalf("upload %v", info)
	}
	if r := e.do("POST", C+"/custom", a, url.Values{"certificates": {cert}}); r.code != 500 || !strings.Contains(r.raw, "force flag is not set") {
		t.Fatalf("no force %d %s", r.code, r.raw)
	}
	// with force the stored key stays
	e.mustOK(e.do("POST", C+"/custom", a, url.Values{"certificates": {cert}, "force": {"1"}}))
	if l := e.mustOK(e.do("GET", C+"/info", a, nil)).dataList(t); len(l) != 3 || l[2]["fingerprint"] != info["fingerprint"] {
		t.Fatalf("info after upload %v", l)
	}
	e.mustOK(e.do("DELETE", C+"/custom", a, url.Values{"restart": {"1"}}))
	if l := e.mustOK(e.do("GET", C+"/info", a, nil)).dataList(t); len(l) != 2 {
		t.Fatalf("after delete %v", l)
	}
	au := e.login("auditor@pve", AuditorPassword)
	if r := e.do("DELETE", C+"/custom", au, nil); r.code != 403 {
		t.Fatalf("auditor %d", r.code)
	}
}

func TestNodeAcme(t *testing.T) {
	e := newEnv(t, Options{Version: "9.3"})
	a := e.login("root@pam", RootPassword)
	C := "/nodes/pve2/certificates/acme/certificate"
	if r := e.do("POST", C, a, nil); r.code != 500 || !strings.Contains(r.raw, "domain list in node configuration is missing") {
		t.Fatalf("no domains %d %s", r.code, r.raw)
	}
	if r := e.do("PUT", "/nodes/pve2/config", a, url.Values{"acmedomain0": {"pve2.example.com,plugin=nope"}}); r.code != 500 || !strings.Contains(r.raw, "plugin 'nope' for domain 'pve2.example.com' not found!") {
		t.Fatalf("plugin %d %s", r.code, r.raw)
	}
	e.mustOK(e.do("PUT", "/nodes/pve2/config", a, url.Values{"acmedomain0": {"pve2.example.com"}, "acmedomain1": {"pve2.lab.example,plugin=cloudflare,alias=acme.example.net"}}))
	if r := e.do("PUT", "/nodes/pve2/config", a, url.Values{"acmedomain2": {"PVE2.example.com"}}); r.code != 500 || !strings.Contains(r.raw, "in ACME config properties 'acmedomain0' and 'acmedomain2'") {
		t.Fatalf("dup %d %s", r.code, r.raw)
	}
	// an unknown account fails in the task
	e.mustOK(e.do("PUT", "/nodes/pve2/config", a, url.Values{"acme": {"account=nope"}}))
	upid := e.mustOK(e.do("POST", C, a, nil)).data().(string)
	e.clock.Advance(time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "ACME account config file 'nope' does not exist." {
		t.Fatalf("account %s", ex)
	}
	e.mustOK(e.do("PUT", "/nodes/pve2/config", a, url.Values{"delete": {"acme"}}))
	if r := e.do("PUT", C, a, nil); r.code != 500 || !strings.Contains(r.raw, "No current (custom) certificate found") {
		t.Fatalf("renew none %d %s", r.code, r.raw)
	}
	upid = e.mustOK(e.do("POST", C, a, nil)).data().(string)
	if !strings.Contains(upid, ":acmenewcert:") {
		t.Fatal(upid)
	}
	e.clock.Advance(10 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "OK" {
		t.Fatalf("order %s", ex)
	}
	l := e.mustOK(e.do("GET", "/nodes/pve2/certificates/info", a, nil)).dataList(t)
	if len(l) != 3 || l[2]["issuer"] != "/O=pve-mock/CN=Mock ACME Intermediate" || len(l[2]["san"].([]any)) != 2 {
		t.Fatalf("acme cert %v", l)
	}
	if r := e.do("PUT", C, a, nil); r.code != 500 || !strings.Contains(r.raw, "force is not set") {
		t.Fatalf("renew early %d %s", r.code, r.raw)
	}
	upid = e.mustOK(e.do("PUT", C, a, url.Values{"force": {"1"}})).data().(string)
	e.clock.Advance(10 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "OK" || !strings.Contains(upid, ":acmerenew:") {
		t.Fatalf("renew %s %s", upid, ex)
	}
	upid = e.mustOK(e.do("DELETE", C, a, nil)).data().(string)
	e.clock.Advance(2 * time.Second)
	if _, ex := e.taskStatus(a, upid); ex != "OK" {
		t.Fatalf("revoke %s", ex)
	}
	if r := e.do("DELETE", C, a, nil); r.code != 500 || !strings.Contains(r.raw, "No such file or directory") {
		t.Fatalf("revoke none %d %s", r.code, r.raw)
	}
}
