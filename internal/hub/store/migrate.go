package store

import (
	"context"
	"fmt"
	"os"
)

// migrations are applied in order; PRAGMA user_version records how many ran.
// Never edit an applied migration: append a new one.
var migrations = []string{
	// 1: initial schema
	`
CREATE TABLE users (
	id            INTEGER PRIMARY KEY,
	username      TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	admin         INTEGER NOT NULL DEFAULT 0,
	created_at    INTEGER NOT NULL
);

CREATE TABLE sessions (
	id_hash    TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	csrf       TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE clusters (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	version    TEXT,
	created_at INTEGER NOT NULL
);

CREATE TABLE cluster_nodes (
	cluster_id  TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	position    INTEGER NOT NULL,
	url         TEXT NOT NULL,
	fingerprint TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (cluster_id, position)
);

CREATE TABLE credentials (
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	mode       TEXT NOT NULL,
	pve_user   TEXT NOT NULL,
	secret     BLOB NOT NULL,
	issued_at  INTEGER NOT NULL,
	PRIMARY KEY (user_id, cluster_id)
);
CREATE INDEX credentials_mode_issued ON credentials(mode, issued_at);
`,
	// 2: hub users linked to an OpenID Connect identity (issuer + subject).
	// Users created by OIDC sign-in have an empty password hash.
	`
ALTER TABLE users ADD COLUMN oidc_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN oidc_subject TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX users_oidc ON users(oidc_issuer, oidc_subject) WHERE oidc_subject != '';
`,
	// 3: the audit log of actions through the hub, and hub-wide settings (key/value).
	`
CREATE TABLE audit_log (
	id         INTEGER PRIMARY KEY,
	at         INTEGER NOT NULL,
	user_id    INTEGER,
	username   TEXT NOT NULL DEFAULT '',
	action     TEXT NOT NULL,
	cluster_id TEXT NOT NULL DEFAULT '',
	pve_user   TEXT NOT NULL DEFAULT '',
	method     TEXT NOT NULL DEFAULT '',
	path       TEXT NOT NULL DEFAULT '',
	status     INTEGER NOT NULL DEFAULT 0,
	detail     TEXT NOT NULL DEFAULT '',
	client     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_at ON audit_log(at);

CREATE TABLE settings (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`,
	// 4: the order of the datacenters in the tree, and a consent text per cluster (shown by the
	// stock login window of that datacenter).
	`
ALTER TABLE clusters ADD COLUMN position INTEGER NOT NULL DEFAULT 0;
ALTER TABLE clusters ADD COLUMN consent_text TEXT NOT NULL DEFAULT '';
`,
}

// migrate brings the database to the newest schema. Before it changes an existing database it
// copies it to <path>.schema-v<N>.bak, so an upgrade can be undone by putting that file back and
// running the previous release (a newer schema refuses older binaries).
func (s *Store) migrate(ctx context.Context, path string) error {
	var version int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	if version > len(migrations) {
		return fmt.Errorf("store: database schema version %d is newer than this binary (%d)", version, len(migrations))
	}
	if version > 0 && version < len(migrations) {
		if err := s.backup(ctx, fmt.Sprintf("%s.schema-v%d.bak", path, version)); err != nil {
			return fmt.Errorf("store: backup before migrating: %w", err)
		}
	}
	for i := version; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: migration %d: %w", i+1, err)
		}
		// PRAGMA does not accept bound parameters.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: migration %d: %w", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: migration %d: %w", i+1, err)
		}
	}
	return nil
}

// backup writes a consistent copy of the database to dst, unless dst already exists (an earlier
// start that failed later keeps its copy of the untouched database).
func (s *Store) backup(ctx context.Context, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dst)
	return err
}
