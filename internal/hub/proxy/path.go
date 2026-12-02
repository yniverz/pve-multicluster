// Package proxy forwards /c/{cluster}/api2/{format}/... to a node of the
// cluster, unchanged except for credential injection and header filtering.
package proxy

import (
	"errors"
	"net/url"
	"strings"

	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
)

// Formats are the PVE API output formats the proxy forwards.
var Formats = map[string]bool{"json": true, "extjs": true, "png": true, "spiceconfig": true}

// Target is a parsed proxy path.
type Target struct {
	Cluster string
	Format  string
	// Path and RawPath form the upstream URL path: Path decoded, RawPath
	// escaped exactly as the browser sent it (so encoded slashes in volume
	// IDs survive). Both always start with "/api2/{format}".
	Path    string
	RawPath string
}

var errBadPath = errors.New("proxy: invalid path")

// API is the PVE API path without the /api2/{format} prefix and without a trailing slash, for
// comparisons: PVE ignores a trailing slash when it routes, so a check must too.
func (t Target) API() string {
	return strings.TrimSuffix(strings.TrimPrefix(t.Path, "/api2/"+t.Format), "/")
}

// LoginPath reports whether api is one of PVE's sign-in paths, whose answers carry a ticket and
// CSRF token: only the hub's own handlers may answer them, never the proxy (rule 6).
func LoginPath(api string) bool {
	switch api {
	case "/access/ticket", "/access/openid/login", "/access/openid/auth-url":
		return true
	}
	return false
}

// ParsePath parses the escaped request path "/c/{cluster}/api2/{format}/...".
//
// It guarantees that the result can only address /api2/{format}/... on a
// node: no "." or ".." segment (raw, percent-encoded, or double-encoded,
// also inside encoded slashes), no empty segment except a trailing slash,
// no backslashes or control characters. The host is never taken from the
// path.
func ParsePath(escaped string) (Target, error) {
	rest, ok := strings.CutPrefix(escaped, "/c/")
	if !ok {
		return Target{}, errBadPath
	}
	segs := strings.Split(rest, "/")
	if len(segs) < 3 || segs[1] != "api2" || !Formats[segs[2]] || !cluster.IDPattern.MatchString(segs[0]) {
		return Target{}, errBadPath
	}
	t := Target{Cluster: segs[0], Format: segs[2]}
	tail := segs[3:]
	for i, seg := range tail {
		if seg == "" {
			if i == len(tail)-1 {
				continue // trailing slash
			}
			return Target{}, errBadPath
		}
		if !safeSegment(seg) {
			return Target{}, errBadPath
		}
	}
	t.RawPath = "/api2/" + t.Format
	if len(tail) > 0 {
		t.RawPath += "/" + strings.Join(tail, "/")
	}
	p, err := url.PathUnescape(t.RawPath)
	if err != nil {
		return Target{}, errBadPath
	}
	t.Path = p
	return t, nil
}

// safeSegment checks one raw path segment, its decoded form, and its form
// after a second decoding (for servers that decode twice).
func safeSegment(raw string) bool {
	if !safeText(raw) {
		return false
	}
	cur := raw
	for range 2 {
		dec, err := url.PathUnescape(cur)
		if err != nil {
			// A broken escape in the raw segment is rejected; after the
			// first decoding a literal '%' is just data.
			return cur != raw
		}
		if !safeText(dec) {
			return false
		}
		for part := range strings.SplitSeq(dec, "/") {
			if part == "." || part == ".." {
				return false
			}
		}
		if dec == cur {
			break
		}
		cur = dec
	}
	return true
}

func safeText(s string) bool {
	if s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '\\' || c == '?' || c == '#' {
			return false
		}
	}
	return true
}
