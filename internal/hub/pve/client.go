package pve

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// DefaultSkipDuration is how long a node with a connection error is skipped.
const DefaultSkipDuration = 30 * time.Second

// Options configure a Client.
type Options struct {
	// RootCAs verifies nodes without a pinned fingerprint. nil: system roots.
	RootCAs *x509.CertPool
	// SkipDuration overrides DefaultSkipDuration.
	SkipDuration time.Duration
	// Now overrides time.Now (tests).
	Now func() time.Time
	// Dial connects to the nodes (nil: directly), e.g. through a SOCKS5 proxy (SOCKS5Dialer).
	Dial DialFunc
}

// Client talks to the nodes of one cluster. It is an http.RoundTripper that
// picks a node per request; callers set only the request path and query.
type Client struct {
	nodes []*node
	skip  time.Duration
	now   func() time.Time
}

type node struct {
	Node
	host      string // host:port
	rt        *http.Transport
	downUntil atomic.Int64 // unix nanos; 0 = healthy
}

// ErrUnreachable wraps the last connection error when no node answered.
var ErrUnreachable = errors.New("pve: no node reachable")

// UnreachableError is returned by RoundTrip when every node failed.
type UnreachableError struct{ Last error }

func (e *UnreachableError) Error() string   { return fmt.Sprintf("%v: %v", ErrUnreachable, e.Last) }
func (e *UnreachableError) Unwrap() []error { return []error{ErrUnreachable, e.Last} }

// NewClient builds a client for nodes (canonical URLs and fingerprints).
func NewClient(nodes []Node, opts Options) (*Client, error) {
	if len(nodes) == 0 {
		return nil, errors.New("pve: cluster has no nodes")
	}
	c := &Client{skip: opts.SkipDuration, now: opts.Now}
	if c.skip == 0 {
		c.skip = DefaultSkipDuration
	}
	if c.now == nil {
		c.now = time.Now
	}
	for _, n := range nodes {
		u, err := url.Parse(n.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("pve: invalid node URL %q", n.URL)
		}
		cfg, err := tlsConfig(u.Hostname(), n.Fingerprint, opts.RootCAs)
		if err != nil {
			return nil, err
		}
		rt := &http.Transport{
			Proxy:               nil, // never route PVE traffic through an environment proxy
			DialContext:         opts.Dial.orDirect(),
			TLSClientConfig:     cfg,
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
		}
		c.nodes = append(c.nodes, &node{Node: n, host: u.Host, rt: rt})
	}
	return c, nil
}

// Nodes returns the configured nodes.
func (c *Client) Nodes() []Node {
	out := make([]Node, len(c.nodes))
	for i, n := range c.nodes {
		out[i] = n.Node
	}
	return out
}

// Reachable reports whether at least one node is not in its skip window.
func (c *Client) Reachable() bool {
	now := c.now().UnixNano()
	for _, n := range c.nodes {
		if n.downUntil.Load() <= now {
			return true
		}
	}
	return false
}

// Close releases idle connections.
func (c *Client) Close() {
	for _, n := range c.nodes {
		n.rt.CloseIdleConnections()
	}
}

// order returns healthy nodes in configured order, then skipped nodes as a
// last resort (so a cluster whose nodes all failed recently still recovers).
func (c *Client) order() []*node {
	now := c.now().UnixNano()
	out := make([]*node, 0, len(c.nodes))
	var down []*node
	for _, n := range c.nodes {
		if n.downUntil.Load() > now {
			down = append(down, n)
		} else {
			out = append(out, n)
		}
	}
	return append(out, down...)
}

// RoundTrip sends req to the first reachable node. req.URL must carry the
// path and query only; scheme and host are set per node.
//
// Failover (docs/security.md P3, P4): only an error while connecting (dial,
// DNS, TLS handshake, pin mismatch) marks the node down and tries the next
// one, for any method, since nothing was sent. An error after the request
// went out (reset, EOF) marks the node down too, but only reads (GET, HEAD)
// are sent again, so a write never runs twice. An error in the request itself
// (for example an invalid header value) is returned at once and says nothing
// about the node. A body that cannot be replayed (no GetBody) goes to one node
// only, so a streamed upload is never duplicated.
func (c *Client) RoundTrip(req *http.Request) (*http.Response, error) {
	replayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	idempotent := req.Method == http.MethodGet || req.Method == http.MethodHead || req.Method == ""
	var last error
	for i, n := range c.order() {
		if i > 0 && !replayable {
			break
		}
		out := req.Clone(req.Context())
		if i > 0 && req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			out.Body = body
		}
		out.URL.Scheme = "https"
		out.URL.Host = n.host
		out.URL.User = nil
		out.Host = ""
		// whether any of the request reached the node decides what a failure means
		var wrote atomic.Bool
		out = out.WithContext(httptrace.WithClientTrace(out.Context(), &httptrace.ClientTrace{
			WroteHeaderField: func(string, []string) { wrote.Store(true) },
			WroteHeaders:     func() { wrote.Store(true) },
		}))
		resp, err := n.rt.RoundTrip(out)
		if err == nil {
			n.downUntil.Store(0)
			return resp, nil
		}
		if req.Context().Err() != nil {
			return nil, err
		}
		switch {
		case !wrote.Load() && (connectError(err) || networkError(err)):
			n.downUntil.Store(c.now().Add(c.skip).UnixNano())
			last = err
		case connectError(err) || networkError(err):
			n.downUntil.Store(c.now().Add(c.skip).UnixNano())
			last = err
			if !idempotent {
				return nil, &UnreachableError{Last: err}
			}
		default:
			return nil, err
		}
	}
	return nil, &UnreachableError{Last: last}
}

// connectError reports an error while connecting: no connection or no TLS
// session to the node.
func connectError(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	var dns *net.DNSError
	var fp *FingerprintError
	var rh tls.RecordHeaderError
	var cv *tls.CertificateVerificationError
	var ae tls.AlertError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	return errors.As(err, &dns) || errors.As(err, &fp) || errors.As(err, &rh) || errors.As(err, &cv) ||
		errors.As(err, &ae) || errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) ||
		strings.Contains(err.Error(), "tls: ")
}

// networkError reports a connection that failed after the request was sent.
func networkError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}
