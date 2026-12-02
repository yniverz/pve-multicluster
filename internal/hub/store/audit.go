package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// AuditEntry is one action done through the hub: a write to a PVE cluster
// through the proxy, or a hub action (sign-in, cluster changes, settings).
// It never holds request bodies or query strings (passwords travel there).
type AuditEntry struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	UserID   int64     `json:"userId,omitempty"`
	Username string    `json:"username"`
	// Action is "pve" for proxied requests, else a hub action such as
	// "login", "login_failed", "cluster_create".
	Action  string `json:"action"`
	Cluster string `json:"cluster,omitempty"`
	PVEUser string `json:"pveUser,omitempty"`
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Status  int    `json:"status,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Client  string `json:"client,omitempty"`
}

// AddAudit appends an entry.
func (s *Store) AddAudit(ctx context.Context, e AuditEntry) error {
	var uid any
	if e.UserID != 0 {
		uid = e.UserID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_log (at, user_id, username, action, cluster_id, pve_user, method, path, status, detail, client)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.At.UnixMilli(), uid, e.Username, e.Action, e.Cluster, e.PVEUser, e.Method, e.Path, e.Status, e.Detail, e.Client)
	return err
}

// AuditFilter narrows ListAudit. Before pages backwards (entries with a
// smaller ID); Query matches user, action, path, cluster or detail.
type AuditFilter struct {
	Before  int64
	Limit   int
	Query   string
	Cluster string
	Failed  bool
}

// ListAudit returns entries newest first.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	var where []string
	var args []any
	if f.Before > 0 {
		where = append(where, "id < ?")
		args = append(args, f.Before)
	}
	if f.Cluster != "" {
		where = append(where, "cluster_id = ?")
		args = append(args, f.Cluster)
	}
	if f.Failed {
		where = append(where, "(status >= 400 OR action LIKE '%failed%')")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.ToLower(q)) + "%"
		where = append(where, `(lower(username) LIKE ? ESCAPE '\' OR lower(action) LIKE ? ESCAPE '\' OR lower(path) LIKE ? ESCAPE '\' OR lower(cluster_id) LIKE ? ESCAPE '\' OR lower(detail) LIKE ? ESCAPE '\' OR lower(pve_user) LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like, like, like)
	}
	q := `SELECT id, at, user_id, username, action, cluster_id, pve_user, method, path, status, detail, client FROM audit_log`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var at int64
		var uid sql.NullInt64
		if err := rows.Scan(&e.ID, &at, &uid, &e.Username, &e.Action, &e.Cluster, &e.PVEUser, &e.Method, &e.Path, &e.Status, &e.Detail, &e.Client); err != nil {
			return nil, err
		}
		e.At = time.UnixMilli(at).UTC()
		e.UserID = uid.Int64
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneAudit removes entries older than the cutoff.
func (s *Store) PruneAudit(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM audit_log WHERE at < ?`, before.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
