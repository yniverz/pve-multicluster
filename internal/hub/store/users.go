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

// ListUsers returns all hub users ordered by name.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var created int64
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Admin, &created, &u.OIDCIssuer, &u.OIDCSubject); err != nil {
			return nil, err
		}
		u.CreatedAt = fromDB(created)
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetPassword replaces a user's password hash (” removes password sign-in) and ends the user's
// sessions except keep (the session that made the change, or ”).
func (s *Store) SetPassword(ctx context.Context, userID int64, passwordHash, keep string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := affected(tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id_hash != ?`, userID, keep); err != nil {
		return err
	}
	return tx.Commit()
}

// SetAdminChecked sets a user's admin flag, refusing (ErrLastAdmin) to take it from the last admin.
func (s *Store) SetAdminChecked(ctx context.Context, userID int64, admin bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !admin {
		if err := lastAdminCheck(ctx, tx, userID); err != nil {
			return err
		}
	}
	if err := affected(tx.ExecContext(ctx, `UPDATE users SET admin = ? WHERE id = ?`, admin, userID)); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser removes a user with their sessions and cluster logins, refusing (ErrLastAdmin) to
// remove the last admin.
func (s *Store) DeleteUser(ctx context.Context, userID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lastAdminCheck(ctx, tx, userID); err != nil {
		return err
	}
	if err := affected(tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)); err != nil {
		return err
	}
	return tx.Commit()
}

// lastAdminCheck returns ErrLastAdmin if userID is the only admin.
func lastAdminCheck(ctx context.Context, tx *sql.Tx, userID int64) error {
	var others, self int
	if err := tx.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN id != ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN id = ? THEN 1 ELSE 0 END), 0)
		FROM users WHERE admin = 1`, userID, userID).Scan(&others, &self); err != nil {
		return err
	}
	if self == 1 && others == 0 {
		return ErrLastAdmin
	}
	return nil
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
