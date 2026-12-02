// Package storetest opens throwaway stores for tests.
package storetest

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/yniverz/pve-multicluster/internal/hub/secrets"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// New returns a store backed by a fresh database in a temp directory.
func New(t testing.TB) *store.Store {
	t.Helper()
	box, err := secrets.NewBox(bytes.Repeat([]byte{42}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "hub.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
