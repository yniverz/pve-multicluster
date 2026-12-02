package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// Credential modes.
const (
	ModeTicket = "ticket"
	ModeToken  = "token"
)

// Ticket timing: PVE tickets are valid for 2 h; the hub renews at 60 min.
const (
	TicketLifetime = 2 * time.Hour
	RenewAfter     = 60 * time.Minute
)

// Credential is a usable, decrypted PVE credential.
type Credential struct {
	UserID    int64
	ClusterID string
	Mode      string
	PVEUser   string
	IssuedAt  time.Time
	Auth      pve.Auth
}

// Expires returns when a ticket stops being valid (zero for tokens).
func (c Credential) Expires() time.Time {
	if c.Mode != ModeTicket {
		return time.Time{}
	}
	return c.IssuedAt.Add(TicketLifetime)
}

func decode(sc store.Credential) (Credential, error) {
	c := Credential{UserID: sc.UserID, ClusterID: sc.ClusterID, Mode: sc.Mode, PVEUser: sc.PVEUser, IssuedAt: sc.IssuedAt}
	switch sc.Mode {
	case ModeTicket:
		var t pve.Ticket
		if err := json.Unmarshal(sc.Secret, &t); err != nil || t.Ticket == "" {
			return Credential{}, errors.New("cluster: corrupt ticket credential")
		}
		c.Auth = t
	case ModeToken:
		var t pve.Token
		if err := json.Unmarshal(sc.Secret, &t); err != nil || t.ID == "" {
			return Credential{}, errors.New("cluster: corrupt token credential")
		}
		c.Auth = t
	default:
		return Credential{}, fmt.Errorf("cluster: unknown credential mode %q", sc.Mode)
	}
	return c, nil
}

func (m *Manager) put(ctx context.Context, userID int64, clusterID, mode, pveUser string, secret any) (Credential, error) {
	raw, err := json.Marshal(secret)
	if err != nil {
		return Credential{}, err
	}
	sc := store.Credential{UserID: userID, ClusterID: clusterID, Mode: mode, PVEUser: pveUser, Secret: raw, IssuedAt: m.now()}
	if err := m.store.PutCredential(ctx, sc); err != nil {
		return Credential{}, err
	}
	return decode(sc)
}

// Credential returns the user's credential for a cluster, renewing a ticket
// that is due. It returns ErrNoCredential if there is none (or it expired or
// could not be renewed).
func (m *Manager) Credential(ctx context.Context, userID int64, clusterID string) (Credential, error) {
	if _, ok := m.Client(clusterID); !ok {
		return Credential{}, ErrUnknownCluster
	}
	sc, err := m.store.GetCredential(ctx, userID, clusterID)
	if errors.Is(err, store.ErrNotFound) {
		return Credential{}, ErrNoCredential
	}
	if err != nil {
		return Credential{}, err
	}
	c, err := decode(sc)
	if err != nil {
		m.log.Warn("dropping unreadable credential", "user", userID, "cluster", clusterID, "err", err)
		_ = m.store.DeleteCredential(ctx, userID, clusterID)
		return Credential{}, ErrNoCredential
	}
	if c.Mode == ModeTicket && m.now().Sub(c.IssuedAt) >= RenewAfter {
		return m.renew(ctx, c)
	}
	return c, nil
}

// Invalidate drops a ticket that PVE refused (401). Token credentials are
// kept: a refused token is an admin problem, not an expired session.
func (m *Manager) Invalidate(ctx context.Context, c Credential) {
	if c.Mode != ModeTicket {
		return
	}
	if err := m.store.DeleteCredentialIssuedAt(ctx, c.UserID, c.ClusterID, c.IssuedAt); err != nil {
		m.log.Error("dropping refused ticket", "err", err)
	}
	m.dropLoginInfo(c.UserID, c.ClusterID)
}

// Forget removes the user's credential for a cluster.
func (m *Manager) Forget(ctx context.Context, userID int64, clusterID string) error {
	m.tfaMu.Lock()
	delete(m.tfa, credKey{userID, clusterID})
	m.tfaMu.Unlock()
	m.dropLoginInfo(userID, clusterID)
	return m.store.DeleteCredential(ctx, userID, clusterID)
}

// StoreToken verifies an API token with GET /version and stores it.
func (m *Manager) StoreToken(ctx context.Context, userID int64, clusterID, tokenID, secret string) (Credential, error) {
	client, ok := m.Client(clusterID)
	if !ok {
		return Credential{}, ErrUnknownCluster
	}
	tok := pve.Token{ID: tokenID, Secret: secret}
	version, err := client.Version(ctx, tok)
	if err != nil {
		return Credential{}, err
	}
	m.recordVersion(ctx, clusterID, version)
	m.dropLoginInfo(userID, clusterID) // built anew for the token
	return m.put(ctx, userID, clusterID, ModeToken, tokenUser(tokenID), tok)
}

// tokenUser returns the "user@realm" part of "user@realm!name".
func tokenUser(id string) string {
	for i := len(id) - 1; i >= 0; i-- {
		if id[i] == '!' {
			return id[:i]
		}
	}
	return id
}

func (m *Manager) recordVersion(ctx context.Context, clusterID string, version json.RawMessage) {
	if err := m.store.SetClusterVersion(ctx, clusterID, version); err != nil {
		m.log.Warn("storing cluster version", "cluster", clusterID, "err", err)
	}
}

// refreshVersion fetches /version with a fresh credential, best effort.
func (m *Manager) refreshVersion(ctx context.Context, client *pve.Client, c Credential) {
	v, err := client.Version(ctx, c.Auth)
	if err != nil {
		m.log.Warn("reading cluster version", "cluster", c.ClusterID, "err", err)
		return
	}
	m.recordVersion(ctx, c.ClusterID, v)
}

// isRefusal reports whether PVE refused a credential (as opposed to the
// cluster being unreachable or failing).
func isRefusal(err error) bool {
	var apiErr *pve.APIError
	return errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 && apiErr.Status != http.StatusTooManyRequests
}

// RefreshVersion reads /version again with the user's credential and stores
// it, so the UI's feature checks follow an upgraded cluster. It returns the
// version now on record.
func (m *Manager) RefreshVersion(ctx context.Context, userID int64, clusterID string) (*VersionView, error) {
	client, ok := m.Client(clusterID)
	if !ok {
		return nil, ErrUnknownCluster
	}
	c, err := m.Credential(ctx, userID, clusterID)
	if err != nil {
		return nil, err
	}
	raw, err := client.Version(ctx, c.Auth)
	if err != nil {
		var apiErr *pve.APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized {
			m.Invalidate(ctx, c)
			return nil, ErrNoCredential
		}
		return nil, err
	}
	var v VersionView
	if err := json.Unmarshal(raw, &v); err != nil || v.Release == "" {
		return nil, &httpx.Error{Status: http.StatusBadGateway, Code: "pve_error", Message: "unexpected answer from GET /version"}
	}
	m.recordVersion(ctx, clusterID, raw)
	return &v, nil
}
