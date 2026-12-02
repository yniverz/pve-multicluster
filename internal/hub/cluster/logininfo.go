// SPDX-License-Identifier: AGPL-3.0-or-later

package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/pve"
)

// LoginInfo is what the stock UI keeps from a PVE login answer besides the ticket: the user,
// the capability summary ("cap", kept as GuiCap) and the cluster name. The hub keeps the latest
// copy per hub user and cluster (from the login and every renewal) in memory.
type LoginInfo struct {
	Username    string          `json:"username"`
	Cap         json.RawMessage `json:"cap"`
	ClusterName string          `json:"clustername"`
	// NodeName is the node the hub talks to (the stock UI's Proxmox.NodeName: the node that
	// serves the page); '' when it could not be read (GET /cluster/status needs Sys.Audit).
	NodeName string `json:"nodename"`
	// nodeTried: the node name was asked for (and may be unreadable for this user)
	nodeTried bool
}

// setLoginInfo stores the info; a missing node name keeps the one known before (renewals do not
// change it).
func (m *Manager) setLoginInfo(userID int64, clusterID string, info LoginInfo) {
	if len(info.Cap) == 0 || string(info.Cap) == "null" {
		info.Cap = json.RawMessage("{}")
	}
	m.infoMu.Lock()
	if old, ok := m.info[credKey{userID, clusterID}]; ok && info.NodeName == "" {
		info.NodeName, info.nodeTried = old.NodeName, old.nodeTried
	}
	m.info[credKey{userID, clusterID}] = info
	m.infoMu.Unlock()
}

// localNode reads the name of the node that answers the hub (GET /cluster/status, the entry
// with local set).
func (m *Manager) localNode(ctx context.Context, client *pve.Client, auth pve.Auth) string {
	node, _ := m.clusterStatus(ctx, client, auth)
	return node
}

// clusterStatus reads the local node's name and the cluster's name (empty for a standalone node)
// from GET /cluster/status.
func (m *Manager) clusterStatus(ctx context.Context, client *pve.Client, auth pve.Auth) (node, clusterName string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var status []struct {
		Type  string          `json:"type"`
		Name  string          `json:"name"`
		Local json.RawMessage `json:"local"`
	}
	if err := client.Call(ctx, http.MethodGet, "/cluster/status", nil, auth, &status); err != nil {
		m.log.Info("local node name not readable", "err", err)
		return "", ""
	}
	for _, e := range status {
		switch {
		case e.Type == "node" && (string(e.Local) == "1" || string(e.Local) == "true"):
			node = e.Name
		case e.Type == "cluster":
			clusterName = e.Name
		}
	}
	return node, clusterName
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
	if i, ok := m.cachedLoginInfo(userID, clusterID); ok && i.Username == c.PVEUser && (i.NodeName != "" || i.nodeTried) {
		return i, nil
	}
	client, ok := m.Client(clusterID)
	if !ok {
		return LoginInfo{}, ErrUnknownCluster
	}
	if _, ok := m.cachedLoginInfo(userID, clusterID); !ok && c.Mode == ModeTicket {
		if c, err = m.renew(ctx, c); err != nil {
			return LoginInfo{}, err
		}
	}
	info, ok := m.cachedLoginInfo(userID, clusterID)
	if !ok {
		info = LoginInfo{Username: c.PVEUser}
		if c.Mode == ModeToken {
			info.Cap = m.tokenCap(ctx, client, c.Auth)
		}
	}
	if info.NodeName == "" && !info.nodeTried {
		var name string
		info.NodeName, name = m.clusterStatus(ctx, client, c.Auth)
		info.nodeTried = true
		if info.ClusterName == "" && c.Mode == ModeToken {
			info.ClusterName = name
		}
	}
	m.setLoginInfo(userID, clusterID, info)
	info, _ = m.cachedLoginInfo(userID, clusterID)
	return info, nil
}
