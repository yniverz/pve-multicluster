package mock

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// SelfSignedCert creates an in-memory self-signed certificate for hosts and
// returns it with its SHA-256 fingerprint in PVE's notation
// (colon-separated upper-case hex).
func SelfSignedCert(hosts []string) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	name, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pve-mock", Organization: []string{"pve-mock"}, OrganizationalUnit: []string{"PVE Cluster Node"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(2 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if name != "" {
		tmpl.DNSNames = append(tmpl.DNSNames, name)
	}
	for _, h := range hosts {
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return cert, Fingerprint(der), nil
}

// Fingerprint formats the SHA-256 of a DER certificate like PVE shows it.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// TLS serving with a certificate that tests can swap (POST /mock/rotate-cert), as after a node got
// a new certificate.
type tlsState struct {
	hosts []string
	orig  *tls.Certificate
	cur   *tls.Certificate
}

// ServeTLSCert makes the mock serve cert (for hosts) through GetCertificate, so it can be
// rotated later; it also records the certificate and fingerprint shown by the API.
func (s *Server) ServeTLSCert(cert tls.Certificate, fp string, hosts []string) {
	s.SetNodeFingerprint(fp)
	s.SetServingCert(cert.Certificate[0])
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tls = &tlsState{hosts: hosts, orig: &cert, cur: &cert}
}

// GetCertificate is the TLS config's certificate callback.
func (s *Server) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tls == nil {
		return nil, fmt.Errorf("mock: no TLS certificate")
	}
	return s.tls.cur, nil
}

// serveRotateCert (POST /mock/rotate-cert): serve a new self-signed certificate, or with
// "restore=1" the one the mock started with. Answers the new SHA-256 fingerprint.
func (s *Server) serveRotateCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	st := s.tls
	s.mu.Unlock()
	if st == nil {
		http.Error(w, "not serving TLS", http.StatusConflict)
		return
	}
	cert := st.orig
	if r.FormValue("restore") != "1" {
		c, _, err := SelfSignedCert(st.hosts)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cert = &c
	}
	sum := sha256.Sum256(cert.Certificate[0])
	fp := strings.ToUpper(strings.TrimSpace(fmt.Sprintf("% x", sum[:])))
	fp = strings.ReplaceAll(fp, " ", ":")
	s.SetNodeFingerprint(fp)
	s.SetServingCert(cert.Certificate[0])
	s.mu.Lock()
	s.tls.cur = cert
	s.mu.Unlock()
	_, _ = w.Write([]byte(fp + "\n"))
}
