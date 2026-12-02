package tlscert

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGeneratesOnceAndReuses(t *testing.T) {
	dir := t.TempDir()
	a, gen, err := Load(dir, "", "")
	if err != nil || !gen {
		t.Fatalf("Load: gen=%v err=%v", gen, err)
	}
	fi, err := os.Stat(filepath.Join(dir, GeneratedKey))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v, want 0600", fi.Mode().Perm())
	}
	b, _, err := Load(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("second start generated a new certificate")
	}
	if fp := a.Fingerprint(); len(strings.Split(fp, ":")) != 32 || strings.ToUpper(fp) != fp {
		t.Fatalf("fingerprint format: %s", fp)
	}
}

func TestSuppliedFilesAndReload(t *testing.T) {
	gen1, gen2 := t.TempDir(), t.TempDir()
	if _, _, err := Load(gen1, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(gen2, "", ""); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	cp := func(from string) {
		for src, dst := range map[string]string{GeneratedCert: certFile, GeneratedKey: keyFile} {
			data, err := os.ReadFile(filepath.Join(from, src))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dst, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cp(gen1)
	s, gen, err := Load(t.TempDir(), certFile, keyFile)
	if err != nil || gen {
		t.Fatalf("gen=%v err=%v", gen, err)
	}
	first := s.Fingerprint()

	// Replace the files with a different certificate; after the check interval it is served.
	cp(gen2)
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(certFile, future, future)
	_ = os.Chtimes(keyFile, future, future)
	s.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	c, err := s.TLSConfig().GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint(c.Certificate[0]) == first {
		t.Fatal("renewed certificate was not picked up")
	}
}

func TestRequiresBothFiles(t *testing.T) {
	if _, _, err := Load(t.TempDir(), "only.crt", ""); err == nil {
		t.Fatal("expected error for cert without key")
	}
}
