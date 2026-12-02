package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Session is a hub login session. The session token itself is never stored,
// only its hash.
type Session struct {
	IDHash    string
	UserID    int64
	CSRF      string
	CreatedAt time.Time
	LastSeen  time.Time
}

// CreateSession stores a new session.
func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id_hash, user_id, csrf, created_at, last_seen) VALUES (?, ?, ?, ?, ?)`,
		sess.IDHash, sess.UserID, sess.CSRF, toDB(sess.CreatedAt), toDB(sess.LastSeen))
	return err
}

// SessionByHash returns the session with the given token hash.
func (s *Store) SessionByHash(ctx context.Context, idHash string) (Session, error) {
	var sess Session
	var created, seen int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id_hash, user_id, csrf, created_at, last_seen FROM sessions WHERE id_hash = ?`, idHash).
		Scan(&sess.IDHash, &sess.UserID, &sess.CSRF, &created, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	sess.CreatedAt, sess.LastSeen = fromDB(created), fromDB(seen)
	return sess, err
}

// TouchSession updates the last-seen time of a session.
func (s *Store) TouchSession(ctx context.Context, idHash string, seen time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE id_hash = ?`, toDB(seen), idHash)
	return err
}

// DeleteSession removes a session.
func (s *Store) DeleteSession(ctx context.Context, idHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// DeleteUserSessionsExcept ends every session of a user but one (keep, a session hash; "" ends
// all of them).
func (s *Store) DeleteUserSessionsExcept(ctx context.Context, userID int64, keep string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?`, userID, keep)
	return err
}

// DeleteExpiredSessions removes sessions idle since before idleBefore or
// created before createdBefore.
func (s *Store) DeleteExpiredSessions(ctx context.Context, idleBefore, createdBefore time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen < ? OR created_at < ?`,
		toDB(idleBefore), toDB(createdBefore))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
