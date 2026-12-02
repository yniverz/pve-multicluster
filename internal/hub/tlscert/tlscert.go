// Package tlscert provides the hub's own HTTPS certificate: either files the
// admin supplies (reloaded when they change, so renewed certificates are
// picked up without a restart) or a self-signed certificate generated once
// into the data directory, the same way a fresh PVE node serves port 8006.
package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Generated certificate file names inside the data directory.
const (
	GeneratedCert = "tls.crt"
	GeneratedKey  = "tls.key"
)

// Source serves a certificate and reloads it when the files change.
type Source struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	modCert time.Time
	modKey  time.Time
	checked time.Time
	now     func() time.Time
}

// Load returns a Source for certFile/keyFile. When both are empty it uses a
// self-signed certificate in dataDir, creating it on first use. generated
// reports whether the self-signed certificate is in use.
func Load(dataDir, certFile, keyFile string) (src *Source, generated bool, err error) {
	if (certFile == "") != (keyFile == "") {
		return nil, false, errors.New("set both the TLS certificate and key, or neither")
	}
	if certFile == "" {
		certFile = filepath.Join(dataDir, GeneratedCert)
		keyFile = filepath.Join(dataDir, GeneratedKey)
		generated = true
		if _, err := os.Stat(certFile); errors.Is(err, os.ErrNotExist) {
			if err := generate(certFile, keyFile); err != nil {
				return nil, false, fmt.Errorf("generate self-signed certificate: %w", err)
			}
		}
	}
	s := &Source{certFile: certFile, keyFile: keyFile, now: time.Now}
	if err := s.reload(); err != nil {
		return nil, false, err
	}
	return s, generated, nil
}

// Fingerprint is the SHA-256 fingerprint of the current leaf certificate, in
// the colon-separated upper-case hex PVE uses.
func (s *Source) Fingerprint() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fingerprint(s.cert.Certificate[0])
}

// TLSConfig returns a server configuration that always serves the current certificate.
func (s *Source) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.current()
		},
	}
}

func (s *Source) current() (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.now().Sub(s.checked) > time.Minute {
		s.checked = s.now()
		if changed(s.certFile, s.modCert) || changed(s.keyFile, s.modKey) {
			// Keep serving the old certificate if the new files are broken or half-written.
			_ = s.reloadLocked()
		}
	}
	return s.cert, nil
}

func (s *Source) reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloadLocked()
}

func (s *Source) reloadLocked() error {
	c, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}
	s.cert = &c
	s.modCert = modTime(s.certFile)
	s.modKey = modTime(s.keyFile)
	s.checked = s.now()
	return nil
}

func modTime(path string) time.Time {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

func changed(path string, seen time.Time) bool {
	return !modTime(path).Equal(seen)
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func generate(certFile, keyFile string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	names := []string{"localhost"}
	if host != "" && host != "localhost" {
		names = append([]string{host}, names...)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: names[0], Organization: []string{"pve-multicluster (self-signed)"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              names,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return writeFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
