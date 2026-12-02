package cluster

import (
	"context"
	"errors"
	"net/url"
	"time"
)

const (
	openIDPendingTTL = 10 * time.Minute
	openIDMaxPending = 5 // per hub user; the oldest is dropped
)

// ErrNoOpenIDPending is returned for a callback without a matching start.
var ErrNoOpenIDPending = errors.New("cluster: no OpenID login pending")

// OpenIDFlow is a started OpenID realm login, kept in memory until the
// provider sends the browser back.
type OpenIDFlow struct {
	UserID    int64
	Session   string // the hub session that started it
	ClusterID string
	Redirect  string // the redirect URL given to PVE
	Next      string // where the browser continues
	expires   time.Time
}

// StartOpenID asks the cluster for the provider URL of an OpenID realm and
// remembers the flow under PVE's state parameter.
func (m *Manager) StartOpenID(ctx context.Context, flow OpenIDFlow, realm string) (string, error) {
	client, ok := m.Client(flow.ClusterID)
	if !ok {
		return "", ErrUnknownCluster
	}
	authURL, err := client.OpenIDAuthURL(ctx, realm, flow.Redirect)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(authURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", errors.New("cluster: PVE returned an unusable OpenID URL")
	}
	state := u.Query().Get("state")
	if state == "" {
		return "", errors.New("cluster: the OpenID URL has no state")
	}
	flow.expires = m.now().Add(openIDPendingTTL)
	m.tfaMu.Lock()
	defer m.tfaMu.Unlock()
	now := m.now()
	var oldest string
	n := 0
	for k, f := range m.openid {
		if now.After(f.expires) {
			delete(m.openid, k)
			continue
		}
		if f.UserID == flow.UserID {
			n++
			if oldest == "" || f.expires.Before(m.openid[oldest].expires) {
				oldest = k
			}
		}
	}
	if n >= openIDMaxPending && oldest != "" {
		delete(m.openid, oldest)
	}
	m.openid[state] = &flow
	return authURL, nil
}

// TakeOpenID removes and returns the flow for state (expired flows count as missing).
func (m *Manager) TakeOpenID(state string) (OpenIDFlow, bool) {
	m.tfaMu.Lock()
	defer m.tfaMu.Unlock()
	f := m.openid[state]
	delete(m.openid, state)
	if f == nil || m.now().After(f.expires) {
		return OpenIDFlow{}, false
	}
	return *f, true
}

// FinishOpenID completes the PVE login of a flow taken with TakeOpenID.
func (m *Manager) FinishOpenID(ctx context.Context, flow OpenIDFlow, code, state string) (LoginOutcome, error) {
	client, ok := m.Client(flow.ClusterID)
	if !ok {
		return LoginOutcome{}, ErrUnknownCluster
	}
	res, err := client.OpenIDLogin(ctx, code, state, flow.Redirect)
	if err != nil {
		return LoginOutcome{}, err
	}
	return m.finishLogin(ctx, client, flow.UserID, flow.ClusterID, res)
}
