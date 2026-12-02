package cluster

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// IDPattern is the cluster ID syntax used in URLs.
var IDPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

const (
	maxNodes   = 16
	maxNameLen = 64
)

// Input is the body of cluster create/update requests.
type Input struct {
	ID    string      `json:"id"`
	Name  string      `json:"name"`
	Nodes []NodeInput `json:"nodes"`
	// ConsentText is shown by the login window of this datacenter (as PVE's consent-text).
	ConsentText string `json:"consentText,omitempty"`
}

// maxConsentChars limits a cluster's consent text.
const maxConsentChars = 10000

// NodeInput is one node of Input.
type NodeInput struct {
	URL         string `json:"url"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// validate normalises in and returns the cluster to store, or a field error.
// Nodes without a fingerprint must present a certificate trusted by the
// system roots; that is checked with a TLS handshake.
func (m *Manager) validate(ctx context.Context, in Input) (store.Cluster, error) {
	if !IDPattern.MatchString(in.ID) {
		return store.Cluster{}, httpx.FieldError("id", "must be 1-32 characters of a-z, 0-9 and -")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > maxNameLen || strings.ContainsFunc(name, isControl) {
		return store.Cluster{}, httpx.FieldError("name", fmt.Sprintf("must be 1-%d printable characters", maxNameLen))
	}
	if len(in.Nodes) == 0 || len(in.Nodes) > maxNodes {
		return store.Cluster{}, httpx.FieldError("nodes", fmt.Sprintf("must list 1-%d nodes", maxNodes))
	}
	consent := strings.TrimSpace(strings.ReplaceAll(in.ConsentText, "\r\n", "\n"))
	if !utf8.ValidString(consent) || utf8.RuneCountInString(consent) > maxConsentChars {
		return store.Cluster{}, httpx.FieldError("consentText", fmt.Sprintf("at most %d characters", maxConsentChars))
	}
	c := store.Cluster{ID: in.ID, Name: name, ConsentText: consent}
	seen := map[string]bool{}
	for i, n := range in.Nodes {
		field := fmt.Sprintf("nodes.%d.", i)
		u, err := pve.NormalizeNodeURL(n.URL)
		if err != nil {
			return store.Cluster{}, httpx.FieldError(field+"url", err.Error())
		}
		if seen[u] {
			return store.Cluster{}, httpx.FieldError(field+"url", "duplicate node")
		}
		seen[u] = true
		fp, err := pve.NormalizeFingerprint(n.Fingerprint)
		if err != nil {
			return store.Cluster{}, httpx.FieldError(field+"fingerprint", err.Error())
		}
		if fp != "" {
			// Catch a wrong pin now rather than at the first login. An unreachable
			// node is accepted: the admin pinned it explicitly and it may be offline.
			vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			info, err := pve.Probe(vctx, u, m.opts.RootCAs, m.opts.Dial)
			cancel()
			if err == nil && info.Fingerprint != fp {
				return store.Cluster{}, httpx.FieldError(field+"fingerprint",
					"does not match the certificate this node presents ("+info.Fingerprint+")")
			}
		}
		if fp == "" {
			vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := pve.VerifySystemTrust(vctx, u, m.opts.RootCAs, m.opts.Dial)
			cancel()
			if err != nil {
				return store.Cluster{}, httpx.FieldError(field+"fingerprint",
					"certificate is not trusted by the system roots (or the node is unreachable); pin its fingerprint")
			}
		}
		c.Nodes = append(c.Nodes, store.Node{URL: u, Fingerprint: fp})
	}
	return c, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// Create adds a cluster.
func (m *Manager) Create(ctx context.Context, in Input) (store.Cluster, error) {
	c, err := m.validate(ctx, in)
	if err != nil {
		return store.Cluster{}, err
	}
	if err := m.store.CreateCluster(ctx, c, m.now()); err != nil {
		if errors.Is(err, store.ErrExists) {
			return store.Cluster{}, &httpx.Error{Status: http.StatusConflict, Code: "exists", Message: "a cluster with this ID exists", Fields: map[string]string{"id": "already in use"}}
		}
		return store.Cluster{}, err
	}
	if err := m.setClient(c); err != nil {
		return store.Cluster{}, err
	}
	return m.store.GetCluster(ctx, c.ID)
}

// Update replaces name and nodes of a cluster. The ID is immutable. When the update adds a node
// address the cluster did not have, every user's stored login for it is dropped (they sign in
// again): the hub would otherwise send PVE tickets and token secrets to a host none of them
// signed in to (docs/security.md P1). A new pin for an address it already had keeps the logins:
// the host is the same. Returns whether logins were dropped.
func (m *Manager) Update(ctx context.Context, id string, in Input) (store.Cluster, bool, error) {
	if in.ID != "" && in.ID != id {
		return store.Cluster{}, false, httpx.FieldError("id", "cannot be changed")
	}
	in.ID = id
	old, ok := m.Client(id)
	if !ok {
		return store.Cluster{}, false, ErrUnknownCluster
	}
	c, err := m.validate(ctx, in)
	if err != nil {
		return store.Cluster{}, false, err
	}
	known := map[string]bool{}
	for _, n := range old.Nodes() {
		known[n.URL] = true
	}
	drop := false
	for _, n := range c.Nodes {
		if !known[n.URL] {
			drop = true
		}
	}
	if err := m.store.UpdateCluster(ctx, c, drop); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.Cluster{}, false, ErrUnknownCluster
		}
		return store.Cluster{}, false, err
	}
	if drop {
		m.forgetPending(id)
	}
	if err := m.setClient(c); err != nil {
		return store.Cluster{}, drop, err
	}
	sc, err := m.store.GetCluster(ctx, id)
	return sc, drop, err
}

// forgetPending drops half-finished second-factor logins for a cluster.
func (m *Manager) forgetPending(clusterID string) {
	m.tfaMu.Lock()
	defer m.tfaMu.Unlock()
	for k := range m.tfa {
		if k.clusterID == clusterID {
			delete(m.tfa, k)
		}
	}
}

// Delete removes a cluster and every credential stored for it.
func (m *Manager) Delete(ctx context.Context, id string) error {
	if err := m.store.DeleteCluster(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrUnknownCluster
		}
		return err
	}
	m.dropClient(id)
	m.tfaMu.Lock()
	for k := range m.tfa {
		if k.clusterID == id {
			delete(m.tfa, k)
		}
	}
	m.tfaMu.Unlock()
	return nil
}
