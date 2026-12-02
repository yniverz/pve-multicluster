// Package cluster ties the cluster registry (store) to live PVE clients and
// manages each hub user's PVE credentials: ticket login with TFA, API tokens,
// background ticket renewal.
package cluster

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// Errors returned by the manager.
var (
	ErrUnknownCluster = errors.New("cluster: unknown cluster")
	ErrNoCredential   = errors.New("cluster: no PVE credential for this cluster")
	ErrNoTFAPending   = errors.New("cluster: no second factor pending")
)

// Options configure a Manager.
type Options struct {
	// RootCAs verifies nodes without a pinned fingerprint. nil: system roots.
	RootCAs *x509.CertPool
	// Dial connects to the nodes (nil: directly); see pve.SOCKS5Dialer.
	Dial pve.DialFunc
	Now  func() time.Time
	Log  *slog.Logger
	// SkipDuration overrides pve.DefaultSkipDuration (tests).
	SkipDuration time.Duration
	// RemoteWatchInterval is how often a remote migration task is checked before its
	// temporary token is removed (default 10 s; tests).
	RemoteWatchInterval time.Duration
}

// Manager owns one pve.Client per registered cluster.
type Manager struct {
	store *store.Store
	opts  Options
	now   func() time.Time
	log   *slog.Logger

	mu      sync.RWMutex
	clients map[string]*pve.Client

	tfaMu sync.Mutex
	tfa   map[credKey]*pendingTFA
	// openid holds started OpenID realm logins by PVE's state (guarded by tfaMu).
	openid map[string]*OpenIDFlow

	flightMu sync.Mutex
	flights  map[credKey]*flight
}

type credKey struct {
	userID    int64
	clusterID string
}

// New builds a manager and a client for every stored cluster.
func New(ctx context.Context, st *store.Store, opts Options) (*Manager, error) {
	m := &Manager{
		store:   st,
		opts:    opts,
		now:     opts.Now,
		log:     opts.Log,
		clients: map[string]*pve.Client{},
		tfa:     map[credKey]*pendingTFA{},
		openid:  map[string]*OpenIDFlow{},
		flights: map[credKey]*flight{},
	}
	if m.now == nil {
		m.now = time.Now
	}
	if m.log == nil {
		m.log = slog.Default()
	}
	clusters, err := st.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range clusters {
		if err := m.setClient(c); err != nil {
			return nil, fmt.Errorf("cluster %s: %w", c.ID, err)
		}
	}
	return m, nil
}

// Store returns the underlying store.
func (m *Manager) Store() *store.Store { return m.store }

// RootCAs returns the pool used for nodes without a pin (nil: system roots).
func (m *Manager) RootCAs() *x509.CertPool { return m.opts.RootCAs }

// Dial returns how the nodes are reached (nil: directly).
func (m *Manager) Dial() pve.DialFunc { return m.opts.Dial }

// Client returns the PVE client of a cluster.
func (m *Manager) Client(id string) (*pve.Client, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.clients[id]
	return c, ok
}

func (m *Manager) setClient(c store.Cluster) error {
	nodes := make([]pve.Node, len(c.Nodes))
	for i, n := range c.Nodes {
		nodes[i] = pve.Node{URL: n.URL, Fingerprint: n.Fingerprint}
	}
	client, err := pve.NewClient(nodes, pve.Options{RootCAs: m.opts.RootCAs, Now: m.now, SkipDuration: m.opts.SkipDuration, Dial: m.opts.Dial})
	if err != nil {
		return err
	}
	m.mu.Lock()
	old := m.clients[c.ID]
	m.clients[c.ID] = client
	m.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

func (m *Manager) dropClient(id string) {
	m.mu.Lock()
	old := m.clients[id]
	delete(m.clients, id)
	m.mu.Unlock()
	if old != nil {
		old.Close()
	}
}
