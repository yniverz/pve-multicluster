// SPDX-License-Identifier: AGPL-3.0-or-later

package cluster

import (
	"context"
	"encoding/json"
)

// LoginInfo is what the stock UI keeps from a PVE login answer besides the ticket: the user,
// the capability summary ("cap", kept as GuiCap) and the cluster name. The hub keeps the latest
// copy per hub user and cluster (from the login and every renewal) in memory.
type LoginInfo struct {
	Username    string          `json:"username"`
	Cap         json.RawMessage `json:"cap"`
	ClusterName string          `json:"clustername"`
}

func (m *Manager) setLoginInfo(userID int64, clusterID string, info LoginInfo) {
	if len(info.Cap) == 0 || string(info.Cap) == "null" {
		info.Cap = json.RawMessage("{}")
	}
	m.infoMu.Lock()
	m.info[credKey{userID, clusterID}] = info
	m.infoMu.Unlock()
}

func (m *Manager) dropLoginInfo(userID int64, clusterID string) {
	m.infoMu.Lock()
	delete(m.info, credKey{userID, clusterID})
	m.infoMu.Unlock()
}

func (m *Manager) cachedLoginInfo(userID int64, clusterID string) (LoginInfo, bool) {
	m.infoMu.Lock()
	defer m.infoMu.Unlock()
	i, ok := m.info[credKey{userID, clusterID}]
	return i, ok
}

// LoginInfo returns the user's login info for a cluster. Without a cached copy (after a hub
// restart) a ticket is renewed at once to get one; a token login has no capability summary
// (empty cap). It returns ErrNoCredential when the user is not logged in.
func (m *Manager) LoginInfo(ctx context.Context, userID int64, clusterID string) (LoginInfo, error) {
	c, err := m.Credential(ctx, userID, clusterID)
	if err != nil {
		return LoginInfo{}, err
	}
	if i, ok := m.cachedLoginInfo(userID, clusterID); ok && i.Username == c.PVEUser {
		return i, nil
	}
	if c.Mode == ModeTicket {
		if _, err := m.renew(ctx, c); err != nil {
			return LoginInfo{}, err
		}
		if i, ok := m.cachedLoginInfo(userID, clusterID); ok {
			return i, nil
		}
	}
	return LoginInfo{Username: c.PVEUser, Cap: json.RawMessage("{}")}, nil
}
