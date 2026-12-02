package secrets

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testBox(t *testing.T) *Box {
	t.Helper()
	b, err := NewBox(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpenRoundTrip(t *testing.T) {
	b := testBox(t)
	for _, pt := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("ticket"), 1000)} {
		sealed, err := b.Seal(pt, "credential:1:a")
		if err != nil {
			t.Fatal(err)
		}
		// Only long plaintexts: a single byte turns up in random ciphertext by chance.
		if len(pt) >= 16 && bytes.Contains(sealed, pt) {
			t.Fatal("ciphertext contains plaintext")
		}
		got, err := b.Open(sealed, "credential:1:a")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("round trip mismatch: %q != %q", got, pt)
		}
	}
}

func TestSealUsesFreshNonce(t *testing.T) {
	b := testBox(t)
	a, _ := b.Seal([]byte("same"), "c")
	c, _ := b.Seal([]byte("same"), "c")
	if bytes.Equal(a, c) {
		t.Fatal("two seals of the same value are identical")
	}
}

func TestOpenRejects(t *testing.T) {
	b := testBox(t)
	sealed, _ := b.Seal([]byte("secret"), "ctx")

	if _, err := b.Open(sealed, "other"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong context: got %v", err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	if _, err := b.Open(tampered, "ctx"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("tampered: got %v", err)
	}
	other, _ := NewBox(bytes.Repeat([]byte{8}, KeySize))
	if _, err := other.Open(sealed, "ctx"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong key: got %v", err)
	}
	if _, err := b.Open([]byte{1, 2}, "ctx"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("short: got %v", err)
	}
}

func TestNewBoxKeySize(t *testing.T) {
	if _, err := NewBox(make([]byte, 16)); err == nil {
		t.Fatal("expected error for 16-byte key")
	}
}

func TestLoadKeyFromEnv(t *testing.T) {
	want := bytes.Repeat([]byte{3}, KeySize)
	got, src, err := LoadKey(base64.StdEncoding.EncodeToString(want), t.TempDir())
	if err != nil || !bytes.Equal(got, want) || src != "environment" {
		t.Fatalf("got %v %q %v", got, src, err)
	}
	if _, _, err := LoadKey(base64.StdEncoding.EncodeToString([]byte("short")), t.TempDir()); err == nil {
		t.Fatal("expected error for short key")
	}
	if _, _, err := LoadKey("!!!", t.TempDir()); err == nil {
		t.Fatal("expected error for invalid base64")
	}
}

func TestLoadKeyGeneratesFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	k1, _, err := LoadKey("", dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", info.Mode().Perm())
	}
	k2, _, err := LoadKey("", dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("second load returned a different key")
	}
}

func TestLoadKeyRejectsOpenPermissions(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := LoadKey("", dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, KeyFileName), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadKey("", dir); err == nil {
		t.Fatal("expected error for world-readable key file")
	}
}
