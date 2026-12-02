package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// User is a hub account.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Admin        bool
	CreatedAt    time.Time
	// OIDCIssuer and OIDCSubject link the user to an OpenID Connect
	// identity; both are empty when unlinked.
	OIDCIssuer  string
	OIDCSubject string
}

// HasPassword reports whether the user can sign in with a password.
func (u User) HasPassword() bool { return u.PasswordHash != "" }

// Linked reports whether the user is linked to an OpenID Connect identity.
func (u User) Linked() bool { return u.OIDCSubject != "" }

// CountUsers returns the number of hub users.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CreateFirstUser creates an admin user, but only while no user exists.
// It returns ErrSetupDone otherwise.
func (s *Store) CreateFirstUser(ctx context.Context, username, passwordHash string, now time.Time) (User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return User{}, err
	}
	if n > 0 {
		return User{}, ErrSetupDone
	}
	u, err := insertUser(ctx, tx, username, passwordHash, true, now)
	if err != nil {
		return User{}, err
	}
	return u, tx.Commit()
}

// CreateUser creates a hub user. It returns ErrExists for a taken username.
func (s *Store) CreateUser(ctx context.Context, username, passwordHash string, admin bool, now time.Time) (User, error) {
	return insertUser(ctx, s.db, username, passwordHash, admin, now)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertUser(ctx context.Context, db execer, username, passwordHash string, admin bool, now time.Time) (User, error) {
	res, err := db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, admin, created_at) VALUES (?, ?, ?, ?)`,
		username, passwordHash, admin, toDB(now))
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrExists
		}
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	return User{ID: id, Username: username, PasswordHash: passwordHash, Admin: admin, CreatedAt: now}, nil
}

const userCols = `id, username, password_hash, admin, created_at, oidc_issuer, oidc_subject`

// UserByUsername looks a user up by name.
func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username = ?`, username))
}

// UserByID looks a user up by ID.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// UserByOIDC looks up the user linked to an OpenID Connect identity.
func (s *Store) UserByOIDC(ctx context.Context, issuer, subject string) (User, error) {
	if subject == "" {
		return User{}, ErrNotFound
	}
	return s.scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userCols+` FROM users WHERE oidc_issuer = ? AND oidc_subject = ?`, issuer, subject))
}

// FirstUser returns the oldest user (the admin created at setup).
func (s *Store) FirstUser(ctx context.Context) (User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users ORDER BY id LIMIT 1`))
}

// CreateOIDCUser creates a user without a password, linked to an identity.
// It returns ErrExists if the username is taken or the identity is linked.
func (s *Store) CreateOIDCUser(ctx context.Context, username, issuer, subject string, admin bool, now time.Time) (User, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, admin, created_at, oidc_issuer, oidc_subject) VALUES (?, '', ?, ?, ?, ?)`,
		username, admin, toDB(now), issuer, subject)
	if isUniqueViolation(err) {
		return User{}, ErrExists
	}
	if err != nil {
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

// LinkOIDC links a user to an identity (replacing an earlier link). It
// returns ErrExists if another user is linked to that identity.
func (s *Store) LinkOIDC(ctx context.Context, userID int64, issuer, subject string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET oidc_issuer = ?, oidc_subject = ? WHERE id = ?`, issuer, subject, userID)
	if isUniqueViolation(err) {
		return ErrExists
	}
	return affected(res, err)
}

// UnlinkOIDC removes a user's link.
func (s *Store) UnlinkOIDC(ctx context.Context, userID int64) error {
	return affected(s.db.ExecContext(ctx, `UPDATE users SET oidc_issuer = '', oidc_subject = '' WHERE id = ?`, userID))
}

// SetAdmin sets a user's admin flag.
func (s *Store) SetAdmin(ctx context.Context, userID int64, admin bool) error {
	return affected(s.db.ExecContext(ctx, `UPDATE users SET admin = ? WHERE id = ?`, admin, userID))
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) scanUser(row *sql.Row) (User, error) {
	var u User
	var created int64
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Admin, &created, &u.OIDCIssuer, &u.OIDCSubject)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	u.CreatedAt = fromDB(created)
	return u, err
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}
