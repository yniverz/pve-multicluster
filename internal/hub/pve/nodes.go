// Package pve is the hub's client for the Proxmox VE API of one cluster:
// node failover, TLS pinning, ticket login with TFA, renewal and API tokens.
package pve

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// DefaultPort is the PVE API port.
const DefaultPort = "8006"

// Node is one API endpoint. URL is canonical ("https://host:port").
// Fingerprint is the canonical SHA-256 of the node's leaf certificate, or ""
// to verify against the system roots.
type Node struct {
	URL         string
	Fingerprint string
}

// NormalizeNodeURL validates a node address and returns it as
// "https://host:port". A bare host is accepted; the port defaults to 8006.
// Only https, no credentials, no path beyond "/", no query or fragment.
func NormalizeNodeURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty URL")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("not a valid URL")
	}
	switch {
	case u.Scheme != "https":
		return "", errors.New("must use https")
	case u.Opaque != "" || u.User != nil:
		return "", errors.New("must not contain credentials")
	case u.Path != "" && u.Path != "/":
		return "", errors.New("must not contain a path")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "", errors.New("must not contain a query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("missing host")
	}
	if strings.ContainsAny(host, "/\\@%") {
		return "", errors.New("invalid host")
	}
	port := u.Port()
	if port == "" {
		port = DefaultPort
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", errors.New("invalid port")
	}
	return "https://" + net.JoinHostPort(host, port), nil
}

// NormalizeFingerprint accepts a SHA-256 fingerprint as 64 hex digits, with
// or without colons, and returns it uppercase and colon separated (the form
// PVE shows). An empty input returns "".
func NormalizeFingerprint(raw string) (string, error) {
	s := strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", errors.New("must be a SHA-256 fingerprint (64 hex digits)")
	}
	return formatFingerprint(b), nil
}

func formatFingerprint(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return strings.Join(parts, ":")
}

func fingerprintBytes(canonical string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ReplaceAll(canonical, ":", ""))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("pve: invalid fingerprint %q", canonical)
	}
	return b, nil
}
