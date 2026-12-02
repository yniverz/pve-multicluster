package pve

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// FingerprintError reports a certificate that does not match the pin.
type FingerprintError struct {
	Want, Got string
}

func (e *FingerprintError) Error() string {
	return fmt.Sprintf("pve: certificate fingerprint %s does not match pinned %s", e.Got, e.Want)
}

// tlsConfig returns the client TLS configuration for one node.
//
// Without a fingerprint, the certificate chain and host name are verified
// against roots (nil means the system roots), exactly as crypto/tls does by
// default.
//
// With a fingerprint, the leaf certificate must match it byte for byte. The
// default chain verification is replaced (not skipped): VerifyConnection runs
// on every handshake and rejects any other certificate, so this is strictly
// narrower than trusting a CA. This is how PVE itself pins remote nodes.
func tlsConfig(host, fingerprint string, roots *x509.CertPool) (*tls.Config, error) {
	if fingerprint == "" {
		return &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}, nil
	}
	want, err := fingerprintBytes(fingerprint)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		// Chain verification is replaced by the exact pin check below,
		// which crypto/tls always runs, also when this is set.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("pve: node presented no certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(got[:], want) != 1 {
				return &FingerprintError{Want: fingerprint, Got: formatFingerprint(got[:])}
			}
			return nil
		},
	}, nil
}

// CertInfo describes a node's certificate for the admin to confirm.
type CertInfo struct {
	Fingerprint     string    `json:"fingerprint"`
	Subject         string    `json:"subject"`
	Issuer          string    `json:"issuer"`
	NotAfter        time.Time `json:"notAfter"`
	TrustedBySystem bool      `json:"trustedBySystem"`
}

// Probe performs a TLS handshake with a node and returns its certificate
// without trusting it. Nothing is sent over the connection: it is closed
// right after the handshake, so no credentials or requests can leak. roots
// nil means the system roots (used for TrustedBySystem).
func Probe(ctx context.Context, rawURL string, roots *x509.CertPool, dial DialFunc) (CertInfo, error) {
	canonical, err := NormalizeNodeURL(rawURL)
	if err != nil {
		return CertInfo{}, err
	}
	u, _ := url.Parse(canonical)
	conn, err := tlsDial(ctx, dial, u.Host, &tls.Config{
		ServerName: u.Hostname(),
		MinVersion: tls.VersionTLS12,
		// Read-only certificate inspection: the connection is closed
		// immediately after the handshake and never carries data.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return CertInfo{}, err
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return CertInfo{}, errors.New("node presented no certificate")
	}
	leaf := certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{DNSName: u.Hostname(), Roots: roots, Intermediates: inter})
	sum := sha256.Sum256(leaf.Raw)
	return CertInfo{
		Fingerprint:     formatFingerprint(sum[:]),
		Subject:         leaf.Subject.String(),
		Issuer:          leaf.Issuer.String(),
		NotAfter:        leaf.NotAfter.UTC(),
		TrustedBySystem: verr == nil,
	}, nil
}

// VerifySystemTrust connects to a node without a pin and reports an error if
// its certificate is not trusted by roots (nil: system roots).
func VerifySystemTrust(ctx context.Context, canonicalURL string, roots *x509.CertPool, dial DialFunc) error {
	u, err := url.Parse(canonicalURL)
	if err != nil {
		return err
	}
	cfg, _ := tlsConfig(u.Hostname(), "", roots)
	conn, err := tlsDial(ctx, dial, u.Host, cfg)
	if err != nil {
		return err
	}
	return conn.Close()
}
