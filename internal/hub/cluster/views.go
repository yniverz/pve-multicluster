package cluster

import (
	"context"
	"encoding/json"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// View is the ClusterView of the hub contract, for one hub user.
type View struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Nodes        []string          `json:"nodes"`
	Fingerprints map[string]string `json:"fingerprints"`
	Version      *VersionView      `json:"version"`
	Credential   CredentialView    `json:"credential"`
	Reachable    bool              `json:"reachable"`
	ConsentText  string            `json:"consentText"`
}

// VersionView is the part of GET /version the UI needs.
type VersionView struct {
	Release string `json:"release"`
	Version string `json:"version"`
	RepoID  string `json:"repoid"`
}

// CredentialView describes a credential without its secret. All fields are
// null when the user has no credential for the cluster.
type CredentialView struct {
	Mode    *string    `json:"mode"`
	PVEUser *string    `json:"pveUser"`
	Expires *time.Time `json:"expires"`
}

// CredentialViewOf builds the view of a credential.
func CredentialViewOf(mode, pveUser string, issuedAt time.Time) CredentialView {
	v := CredentialView{Mode: &mode, PVEUser: &pveUser}
	if mode == ModeTicket {
		exp := issuedAt.Add(TicketLifetime).UTC()
		v.Expires = &exp
	}
	return v
}

// Views returns the ClusterViews for a hub user.
func (m *Manager) Views(ctx context.Context, userID int64) ([]View, error) {
	clusters, err := m.store.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	creds, err := m.store.CredentialInfos(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(clusters))
	for _, c := range clusters {
		out = append(out, m.view(c, creds))
	}
	return out, nil
}

// View returns one ClusterView for a hub user.
func (m *Manager) View(ctx context.Context, userID int64, c store.Cluster) (View, error) {
	creds, err := m.store.CredentialInfos(ctx, userID)
	if err != nil {
		return View{}, err
	}
	return m.view(c, creds), nil
}

func (m *Manager) view(c store.Cluster, creds map[string]store.CredentialInfo) View {
	v := View{ID: c.ID, Name: c.Name, Nodes: []string{}, Fingerprints: map[string]string{}, ConsentText: c.ConsentText}
	for _, n := range c.Nodes {
		v.Nodes = append(v.Nodes, n.URL)
		if n.Fingerprint != "" {
			v.Fingerprints[n.URL] = n.Fingerprint
		}
	}
	if len(c.Version) > 0 {
		var vv VersionView
		if json.Unmarshal(c.Version, &vv) == nil && vv.Release != "" {
			v.Version = &vv
		}
	}
	if ci, ok := creds[c.ID]; ok {
		v.Credential = CredentialViewOf(ci.Mode, ci.PVEUser, ci.IssuedAt)
	}
	if client, ok := m.Client(c.ID); ok {
		v.Reachable = client.Reachable()
	}
	return v
}
