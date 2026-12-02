// Package store persists hub state in SQLite: hub users, sessions, the
// cluster registry and per-user PVE credentials (encrypted).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	_ "modernc.org/sqlite" // database/sql driver "sqlite"

	"github.com/yniverz/pve-multicluster/internal/hub/secrets"
)

// Errors returned by store methods.
var (
	ErrNotFound  = errors.New("store: not found")
	ErrExists    = errors.New("store: already exists")
	ErrSetupDone = errors.New("store: a user already exists")
	// ErrLastAdmin: the change would leave the hub without an admin.
	ErrLastAdmin = errors.New("store: the last admin")
	// ErrInvalidOrder: a cluster order that does not name every cluster exactly once.
	ErrInvalidOrder = errors.New("store: invalid cluster order")
)

// Store wraps the SQLite database.
type Store struct {
	db  *sql.DB
	box *secrets.Box
}

// Open opens (or creates) the database at path and applies migrations.
// Secrets are encrypted with box.
func Open(ctx context.Context, path string, box *secrets.Box) (*Store, error) {
	if box == nil {
		return nil, errors.New("store: secrets box is required")
	}
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	dsn := "file:" + path + "?" + q.Encode()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	// The database holds password hashes and encrypted secrets: keep it private.
	_ = os.Chmod(path, 0o600)

	s := &Store{db: db, box: box}
	if err := s.migrate(ctx, path); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func toDB(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromDB(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}
