package proxy

import (
	"net/url"
	"path"
	"strings"
	"testing"
)

func TestParsePath(t *testing.T) {
	good := map[string][2]string{ // escaped input -> {Path, RawPath}
		"/c/home/api2/json/version":                       {"/api2/json/version", "/api2/json/version"},
		"/c/home/api2/json/":                              {"/api2/json/", "/api2/json/"},
		"/c/home/api2/json":                               {"/api2/json", "/api2/json"},
		"/c/a-1/api2/extjs/nodes/pve1/":                   {"/api2/extjs/nodes/pve1/", "/api2/extjs/nodes/pve1/"},
		"/c/h/api2/png/x":                                 {"/api2/png/x", "/api2/png/x"},
		"/c/h/api2/spiceconfig/nodes/n/qemu/1/spiceproxy": {"/api2/spiceconfig/nodes/n/qemu/1/spiceproxy", "/api2/spiceconfig/nodes/n/qemu/1/spiceproxy"},
		"/c/h/api2/json/nodes/n/storage/local/content/local%3Aiso%2Fdebian.iso": {
			"/api2/json/nodes/n/storage/local/content/local:iso/debian.iso",
			"/api2/json/nodes/n/storage/local/content/local%3Aiso%2Fdebian.iso"},
		"/c/h/api2/json/a/b%25c": {"/api2/json/a/b%c", "/api2/json/a/b%25c"},
		"/c/h/api2/json/..a/a..": {"/api2/json/..a/a..", "/api2/json/..a/a.."},
	}
	for in, want := range good {
		got, err := ParsePath(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got.Path != want[0] || got.RawPath != want[1] {
			t.Errorf("%s: got %q %q", in, got.Path, got.RawPath)
		}
	}
	bad := []string{
		"", "/", "/c/", "/c/home", "/c/home/api2", "/c/home/api2/html/x", "/c/home/api3/json/x",
		"/c/Home/api2/json/x", "/c/home!/api2/json/x", "/c/" + strings.Repeat("a", 33) + "/api2/json/x",
		"/x/home/api2/json/version",
		"/c/home/api2/json/../../novnc",
		"/c/home/api2/json/./version",
		"/c/home/api2/json/%2e%2e/%2e%2e/pve2/index.html",
		"/c/home/api2/json/%2E%2E/x",
		"/c/home/api2/json/.%2e/x",
		"/c/home/api2/json/a%2F..%2F..%2Fx",
		"/c/home/api2/json/a%2F.%2Fx",
		"/c/home/api2/json/%252e%252e/x",
		"/c/home/api2/json/a%252F..%252Fx",
		"/c/home/api2/json/a%5C..%5Cx",
		"/c/home/api2/json/a\\b",
		"/c/home/api2/json//evil.example/x",
		"/c/home/api2/json/a//b",
		"/c/home/api2/json/a%00b",
		"/c/home/api2/json/a%0d%0aHost:%20evil",
		"/c/home/api2/json/%zz",
		"/c/home/api2/json/a%3Fb",
		"/c/home/api2/json/a%23b",
	}
	for _, in := range bad {
		if got, err := ParsePath(in); err == nil {
			t.Errorf("%q accepted as %+v", in, got)
		}
	}
}

// FuzzParsePath checks that whatever ParsePath accepts stays on the fixed
// node and below /api2/{format}, however the result is decoded.
func FuzzParsePath(f *testing.F) {
	for _, s := range []string{
		"/c/home/api2/json/version", "/c/home/api2/json/../x", "/c/h/api2/json/%2e%2e/x",
		"/c/h/api2/json/a%2F..%2Fb", "/c/h/api2/json//evil.com/x", "/c/h/api2/json/@evil.com",
		"/c/h/api2/json/%252e%252e", "/c/h/api2/png/a%5Cb", "/c/h/api2/json/a:b@c",
	} {
		f.Add(s)
	}
	const host = "node.invalid:8006"
	f.Fuzz(func(t *testing.T, in string) {
		tgt, err := ParsePath(in)
		if err != nil {
			return
		}
		prefix := "/api2/" + tgt.Format
		if !Formats[tgt.Format] || !strings.HasPrefix(tgt.RawPath, prefix) || !strings.HasPrefix(tgt.Path, prefix) {
			t.Fatalf("%q: result %+v outside %s", in, tgt, prefix)
		}
		u := &url.URL{Scheme: "https", Host: host, Path: tgt.Path, RawPath: tgt.RawPath}
		back, err := url.Parse(u.String())
		if err != nil {
			t.Fatalf("%q: built URL %q does not parse: %v", in, u.String(), err)
		}
		if back.Host != host || back.User != nil || back.RawQuery != "" || back.Fragment != "" {
			t.Fatalf("%q: built URL %q leaves the node", in, u.String())
		}
		// Decode up to twice and check the cleaned path is still below the prefix.
		p := back.EscapedPath()
		for range 3 {
			if c := path.Clean(p); c != prefix && !strings.HasPrefix(c, prefix+"/") {
				t.Fatalf("%q: %q cleans to %q, outside %s", in, p, c, prefix)
			}
			if strings.Contains(p, "\\") {
				t.Fatalf("%q: backslash in %q", in, p)
			}
			dec, err := url.PathUnescape(p)
			if err != nil || dec == p {
				break
			}
			p = dec
		}
	})
}
