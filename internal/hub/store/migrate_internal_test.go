package store

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/secrets"
)

// An upgrade that migrates an existing database first keeps a copy of it; a fresh database gets none.
func TestMigrateBacksUpFirst(t *testing.T) {
	ctx := context.Background()
	box, err := secrets.NewBox(bytes.Repeat([]byte{7}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pve-multicluster.db")
	s, err := Open(ctx, path, box)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, "keep", "h", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if m, _ := filepath.Glob(path + ".schema-v*.bak"); len(m) != 0 {
		t.Fatalf("backup of a fresh database: %v", m)
	}

	n := len(migrations)
	migrations = append(migrations, `CREATE TABLE later (x INTEGER)`) // the next release's migration
	t.Cleanup(func() { migrations = migrations[:n] })
	s, err = Open(ctx, path, box)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	bak := fmt.Sprintf("%s.schema-v%d.bak", path, n)
	if _, err := os.Stat(bak); err != nil {
		t.Fatalf("no backup: %v", err)
	}
	// the copy is the old schema with the data, and an older binary opens it
	migrations = migrations[:n]
	old, err := Open(ctx, bak, box)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, err := old.UserByUsername(ctx, "keep"); err != nil {
		t.Fatalf("user missing in the backup: %v", err)
	}
	// the migrated database refuses the older binary
	if _, err := Open(ctx, path, box); err == nil {
		t.Fatal("older binary opened a newer database")
	}
}
