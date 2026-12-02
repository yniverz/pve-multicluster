package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Cluster is a registered PVE cluster or standalone node.
type Cluster struct {
	ID        string
	Name      string
	Nodes     []Node
	Version   json.RawMessage // last seen GET /version data, or nil
	CreatedAt time.Time
	// Position orders the datacenters in the tree (ascending, then name).
	Position int
	// ConsentText is shown by the login window of this datacenter ('' for none).
	ConsentText string
}

// Node is one API endpoint of a cluster. Fingerprint is empty when the node's
// certificate is verified against the system roots.
type Node struct {
	URL         string
	Fingerprint string
}

const clusterColumns = `id, name, version, created_at, position, consent_text`

// ListClusters returns all clusters in their order (position, then name).
func (s *Store) ListClusters(ctx context.Context) ([]Cluster, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+clusterColumns+` FROM clusters ORDER BY position, name, id`)
	if err != nil {
		return nil, err
	}
	var out []Cluster
	for rows.Next() {
		c, err := scanCluster(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	nodes, err := s.allNodes(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Nodes = nodes[out[i].ID]
	}
	return out, nil
}

// GetCluster returns one cluster.
func (s *Store) GetCluster(ctx context.Context, id string) (Cluster, error) {
	c, err := scanCluster(s.db.QueryRowContext(ctx, `SELECT `+clusterColumns+` FROM clusters WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Cluster{}, ErrNotFound
	}
	if err != nil {
		return Cluster{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT url, fingerprint FROM cluster_nodes WHERE cluster_id = ? ORDER BY position`, id)
	if err != nil {
		return Cluster{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var n Node
		if err := rows.Scan(&n.URL, &n.Fingerprint); err != nil {
			return Cluster{}, err
		}
		c.Nodes = append(c.Nodes, n)
	}
	return c, rows.Err()
}

type scanner interface{ Scan(dest ...any) error }

func scanCluster(row scanner) (Cluster, error) {
	var c Cluster
	var version sql.NullString
	var created int64
	if err := row.Scan(&c.ID, &c.Name, &version, &created, &c.Position, &c.ConsentText); err != nil {
		return Cluster{}, err
	}
	if version.Valid && version.String != "" {
		c.Version = json.RawMessage(version.String)
	}
	c.CreatedAt = fromDB(created)
	return c, nil
}

func (s *Store) allNodes(ctx context.Context) (map[string][]Node, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cluster_id, url, fingerprint FROM cluster_nodes ORDER BY cluster_id, position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Node{}
	for rows.Next() {
		var id string
		var n Node
		if err := rows.Scan(&id, &n.URL, &n.Fingerprint); err != nil {
			return nil, err
		}
		out[id] = append(out[id], n)
	}
	return out, rows.Err()
}

// CreateCluster adds a cluster after the existing ones. It returns ErrExists if the ID is taken.
func (s *Store) CreateCluster(ctx context.Context, c Cluster, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO clusters (id, name, created_at, consent_text, position)
		VALUES (?, ?, ?, ?, (SELECT COALESCE(MAX(position), -1) + 1 FROM clusters))`,
		c.ID, c.Name, toDB(now), c.ConsentText); err != nil {
		if isUniqueViolation(err) {
			return ErrExists
		}
		return err
	}
	if err := insertNodes(ctx, tx, c.ID, c.Nodes); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateCluster replaces name, consent text and nodes of an existing cluster. With dropCredentials every
// user's stored credential for it is removed in the same transaction (a new address must never
// receive the logins made for the old ones).
func (s *Store) UpdateCluster(ctx context.Context, c Cluster, dropCredentials bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE clusters SET name = ?, consent_text = ? WHERE id = ?`, c.Name, c.ConsentText, c.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_nodes WHERE cluster_id = ?`, c.ID); err != nil {
		return err
	}
	if err := insertNodes(ctx, tx, c.ID, c.Nodes); err != nil {
		return err
	}
	if dropCredentials {
		if _, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE cluster_id = ?`, c.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func insertNodes(ctx context.Context, tx *sql.Tx, clusterID string, nodes []Node) error {
	for i, n := range nodes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO cluster_nodes (cluster_id, position, url, fingerprint) VALUES (?, ?, ?, ?)`,
			clusterID, i, n.URL, n.Fingerprint); err != nil {
			return err
		}
	}
	return nil
}

// DeleteCluster removes a cluster, its nodes and all credentials for it.
func (s *Store) DeleteCluster(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM clusters WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetClusterVersion records the cluster's last seen version data.
func (s *Store) SetClusterVersion(ctx context.Context, id string, version json.RawMessage) error {
	_, err := s.db.ExecContext(ctx, `UPDATE clusters SET version = ? WHERE id = ?`, string(version), id)
	return err
}

// SetClusterOrder sets the order of the datacenters: ids must name every cluster exactly once.
func (s *Store) SetClusterOrder(ctx context.Context, ids []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM clusters`).Scan(&n); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			return ErrInvalidOrder
		}
		seen[id] = true
	}
	if len(ids) != n {
		return ErrInvalidOrder
	}
	for i, id := range ids {
		res, err := tx.ExecContext(ctx, `UPDATE clusters SET position = ? WHERE id = ?`, i, id)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return ErrInvalidOrder
		}
	}
	return tx.Commit()
}
