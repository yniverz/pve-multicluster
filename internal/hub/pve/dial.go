package pve

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

// DialFunc opens a TCP connection to a node's address (host:port). TLS, and with it the
// certificate pin, runs on top of it, so whatever carries the connection (a SOCKS5 proxy, a VPN
// client's local proxy) cannot read or change the traffic.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// handshakeTimeout bounds connecting plus the TLS handshake of a probe.
const handshakeTimeout = 15 * time.Second

// directDialer connects without a proxy.
func directDialer() DialFunc {
	return (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
}

func (d DialFunc) orDirect() DialFunc {
	if d != nil {
		return d
	}
	return directDialer()
}

// tlsDial connects through dial and completes the TLS handshake.
func tlsDial(ctx context.Context, dial DialFunc, addr string, cfg *tls.Config) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	raw, err := dial.orDirect()(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// SOCKS5Dialer returns a DialFunc that reaches the nodes through a SOCKS5 proxy, given as
// socks5://[user:password@]host:port. Node addresses are passed to the proxy as given (IP
// addresses stay IP addresses; names are resolved by the proxy).
func SOCKS5Dialer(rawURL string) (DialFunc, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Host == "" || u.Port() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, fmt.Errorf("pve proxy must look like socks5://host:port, got %q", redactURL(rawURL))
	}
	var auth *proxy.Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: pw}
	}
	d, err := proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second})
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("pve proxy: SOCKS5 dialer without context support")
	}
	return cd.DialContext, nil
}

// redactURL drops a password from a proxy URL for messages.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparsable URL)"
	}
	return u.Redacted()
}
