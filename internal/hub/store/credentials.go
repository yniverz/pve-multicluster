package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Credential is one hub user's credential for one cluster. Secret holds the
// plaintext secret material; it is encrypted before it is written and
// decrypted when read.
type Credential struct {
	UserID    int64
	ClusterID string
	Mode      string // "ticket" or "token"
	PVEUser   string
	Secret    []byte
	IssuedAt  time.Time
}

func credentialContext(userID int64, clusterID string) string {
	return fmt.Sprintf("credential:%d:%s", userID, clusterID)
}

// PutCredential stores (or replaces) a credential.
func (s *Store) PutCredential(ctx context.Context, c Credential) error {
	sealed, err := s.box.Seal(c.Secret, credentialContext(c.UserID, c.ClusterID))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO credentials (user_id, cluster_id, mode, pve_user, secret, issued_at) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (user_id, cluster_id) DO UPDATE SET
	mode = excluded.mode, pve_user = excluded.pve_user, secret = excluded.secret, issued_at = excluded.issued_at`,
		c.UserID, c.ClusterID, c.Mode, c.PVEUser, sealed, toDB(c.IssuedAt))
	return err
}

// GetCredential returns a decrypted credential or ErrNotFound.
func (s *Store) GetCredential(ctx context.Context, userID int64, clusterID string) (Credential, error) {
	c, err := s.scanCredential(s.db.QueryRowContext(ctx,
		`SELECT user_id, cluster_id, mode, pve_user, secret, issued_at FROM credentials WHERE user_id = ? AND cluster_id = ?`,
		userID, clusterID))
	if errors.Is(err, sql.ErrNoRows) {
		return Credential{}, ErrNotFound
	}
	return c, err
}

// CredentialInfo is the non-secret part of a credential.
type CredentialInfo struct {
	ClusterID string
	Mode      string
	PVEUser   string
	IssuedAt  time.Time
}

// CredentialInfos lists the non-secret credential data of a user, by cluster.
func (s *Store) CredentialInfos(ctx context.Context, userID int64) (map[string]CredentialInfo, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT cluster_id, mode, pve_user, issued_at FROM credentials WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]CredentialInfo{}
	for rows.Next() {
		var ci CredentialInfo
		var issued int64
		if err := rows.Scan(&ci.ClusterID, &ci.Mode, &ci.PVEUser, &issued); err != nil {
			return nil, err
		}
		ci.IssuedAt = fromDB(issued)
		out[ci.ClusterID] = ci
	}
	return out, rows.Err()
}

// DeleteCredential removes a user's credential for a cluster.
func (s *Store) DeleteCredential(ctx context.Context, userID int64, clusterID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM credentials WHERE user_id = ? AND cluster_id = ?`, userID, clusterID)
	return err
}

// DeleteCredentialIssuedAt removes a credential only if it is still the one
// issued at issuedAt, so a credential that was renewed or replaced
// concurrently survives.
func (s *Store) DeleteCredentialIssuedAt(ctx context.Context, userID int64, clusterID string, issuedAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM credentials WHERE user_id = ? AND cluster_id = ? AND issued_at = ?`,
		userID, clusterID, toDB(issuedAt))
	return err
}

// CredentialsIssuedBefore returns decrypted credentials of a mode issued
// before t (used to find tickets due for renewal).
func (s *Store) CredentialsIssuedBefore(ctx context.Context, mode string, t time.Time) ([]Credential, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, cluster_id, mode, pve_user, secret, issued_at FROM credentials WHERE mode = ? AND issued_at < ?`,
		mode, toDB(t))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Credential
	for rows.Next() {
		c, err := s.scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) scanCredential(row scanner) (Credential, error) {
	var c Credential
	var sealed []byte
	var issued int64
	if err := row.Scan(&c.UserID, &c.ClusterID, &c.Mode, &c.PVEUser, &sealed, &issued); err != nil {
		return Credential{}, err
	}
	pt, err := s.box.Open(sealed, credentialContext(c.UserID, c.ClusterID))
	if err != nil {
		return Credential{}, fmt.Errorf("credential %d/%s: %w", c.UserID, c.ClusterID, err)
	}
	c.Secret = pt
	c.IssuedAt = fromDB(issued)
	return c, nil
}
