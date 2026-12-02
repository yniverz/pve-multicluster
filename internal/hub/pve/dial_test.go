package pve_test

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/pve/pvetest"
)

// socksServer is a minimal SOCKS5 proxy (no auth, or user/password; CONNECT only) that counts
// the connections it relays.
type socksServer struct {
	ln       net.Listener
	user, pw string
	conns    atomic.Int32
}

func newSOCKS(t *testing.T, user, pw string) *socksServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &socksServer{ln: ln, user: user, pw: pw}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *socksServer) url(cred string) string { return "socks5://" + cred + s.ln.Addr().String() }

func (s *socksServer) serve(c net.Conn) {
	defer c.Close()
	b := make([]byte, 262)
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, b[:b[1]]); err != nil {
		return
	}
	if s.user != "" {
		c.Write([]byte{5, 2})
		if _, err := io.ReadFull(c, b[:2]); err != nil {
			return
		}
		u := make([]byte, b[1])
		io.ReadFull(c, u)
		io.ReadFull(c, b[:1])
		p := make([]byte, b[0])
		io.ReadFull(c, p)
		if string(u) != s.user || string(p) != s.pw {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	} else {
		c.Write([]byte{5, 0})
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil || b[1] != 1 {
		return
	}
	var host string
	switch b[3] {
	case 1:
		io.ReadFull(c, b[:4])
		host = net.IP(b[:4]).String()
	case 3:
		io.ReadFull(c, b[:1])
		n := int(b[0])
		io.ReadFull(c, b[:n])
		host = string(b[:n])
	default:
		return
	}
	io.ReadFull(c, b[:2])
	port := binary.BigEndian.Uint16(b[:2])
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	s.conns.Add(1)
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go io.Copy(up, c)
	io.Copy(c, up)
}

func TestSOCKS5Dialer(t *testing.T) {
	f := pvetest.New(t)
	s := newSOCKS(t, "", "")
	dial, err := pve.SOCKS5Dialer(s.url(""))
	if err != nil {
		t.Fatal(err)
	}
	// probe and API requests go through the proxy; the pin still decides
	info, err := pve.Probe(ctx, f.URL(), nil, dial)
	if err != nil || info.Fingerprint != f.Node().Fingerprint {
		t.Fatalf("probe through proxy: %+v %v", info, err)
	}
	if err := pve.VerifySystemTrust(ctx, f.URL(), f.CertPool(), dial); err != nil {
		t.Fatalf("system trust through proxy: %v", err)
	}
	c, _ := pve.NewClient([]pve.Node{f.Node()}, pve.Options{Dial: dial})
	if _, err := c.Version(ctx, nil); err == nil || !isAPIStatus(err, 401) {
		t.Fatalf("request through proxy: %v", err)
	}
	if n := s.conns.Load(); n < 3 {
		t.Fatalf("%d connections through the proxy, want at least 3", n)
	}
	wrong := f.Node()
	wrong.Fingerprint = strings.TrimSuffix(strings.Repeat("00:", 32), ":")
	bad, _ := pve.NewClient([]pve.Node{wrong}, pve.Options{Dial: dial})
	var fpErr *pve.FingerprintError
	if _, err := bad.Version(ctx, nil); !errors.As(err, &fpErr) {
		t.Fatalf("wrong pin through proxy: %v", err)
	}
}

func TestSOCKS5DialerAuth(t *testing.T) {
	f := pvetest.New(t)
	s := newSOCKS(t, "hub", "s3cret")
	good, err := pve.SOCKS5Dialer(s.url("hub:s3cret@"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pve.Probe(ctx, f.URL(), nil, good); err != nil {
		t.Fatalf("with credentials: %v", err)
	}
	bad, _ := pve.SOCKS5Dialer(s.url("hub:wrong@"))
	if _, err := pve.Probe(ctx, f.URL(), nil, bad); err == nil {
		t.Fatal("wrong proxy credentials accepted")
	}
}

func TestSOCKS5DialerURL(t *testing.T) {
	for _, u := range []string{"", "http://proxy:1080", "socks5://proxy", "socks5://:1080/x", "socks5://proxy:1080/path", "socks5://proxy:1080?x=1", "proxy:1080"} {
		if _, err := pve.SOCKS5Dialer(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	_, err := pve.SOCKS5Dialer("ftp://user:topsecret@proxy:1080")
	if err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("password in error: %v", err)
	}
	for _, u := range []string{"socks5://proxy:1080", "socks5h://proxy:1080", "socks5://u:p@10.0.0.1:1080"} {
		if _, err := pve.SOCKS5Dialer(u); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	// unreachable proxy: an error, not a direct connection
	f := pvetest.New(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	dead, _ := pve.SOCKS5Dialer("socks5://" + addr)
	if _, err := pve.Probe(ctx, f.URL(), nil, dead); err == nil {
		t.Fatal("probe succeeded without the proxy")
	}
}
