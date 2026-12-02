package cluster

import (
	"context"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/pve"
)

// flight deduplicates concurrent renewals of one credential.
type flight struct {
	done chan struct{}
	cred Credential
	err  error
}

// renew renews a ticket. Concurrent callers for the same credential share
// one PVE request. If PVE refuses the ticket, or it is past its lifetime, it
// is dropped and ErrNoCredential returned. If the cluster is merely
// unreachable, the old (still valid) ticket is returned.
func (m *Manager) renew(ctx context.Context, c Credential) (Credential, error) {
	key := credKey{c.UserID, c.ClusterID}
	m.flightMu.Lock()
	if f, ok := m.flights[key]; ok {
		m.flightMu.Unlock()
		select {
		case <-f.done:
			return f.cred, f.err
		case <-ctx.Done():
			return Credential{}, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	m.flights[key] = f
	m.flightMu.Unlock()

	// Detach from the caller so one cancelled request does not fail the
	// renewal for everyone waiting on it.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	f.cred, f.err = m.doRenew(rctx, c)
	cancel()

	m.flightMu.Lock()
	delete(m.flights, key)
	m.flightMu.Unlock()
	close(f.done)
	return f.cred, f.err
}

func (m *Manager) doRenew(ctx context.Context, c Credential) (Credential, error) {
	expired := m.now().Sub(c.IssuedAt) >= TicketLifetime
	client, ok := m.Client(c.ClusterID)
	if !ok {
		return Credential{}, ErrUnknownCluster
	}
	if expired {
		m.Invalidate(ctx, c)
		return Credential{}, ErrNoCredential
	}
	t := c.Auth.(pve.Ticket)
	res, err := client.Renew(ctx, c.PVEUser, t.Ticket)
	if err != nil {
		if isRefusal(err) {
			m.log.Info("ticket renewal refused, dropping ticket", "user", c.UserID, "cluster", c.ClusterID, "err", err)
			m.Invalidate(ctx, c)
			return Credential{}, ErrNoCredential
		}
		m.log.Warn("ticket renewal failed, keeping ticket", "user", c.UserID, "cluster", c.ClusterID, "err", err)
		return c, nil
	}
	nc, err := m.put(ctx, c.UserID, c.ClusterID, ModeTicket, res.Username, res.Ticket)
	if err != nil {
		return Credential{}, err
	}
	m.setLoginInfo(c.UserID, c.ClusterID, LoginInfo{Username: res.Username, Cap: res.Cap, ClusterName: res.ClusterName})
	return nc, nil
}

// RenewDue renews every ticket that is at least RenewAfter old.
func (m *Manager) RenewDue(ctx context.Context) {
	due, err := m.store.CredentialsIssuedBefore(ctx, ModeTicket, m.now().Add(-RenewAfter).Add(time.Nanosecond))
	if err != nil {
		m.log.Error("listing tickets due for renewal", "err", err)
		return
	}
	for _, sc := range due {
		c, err := decode(sc)
		if err != nil {
			_ = m.store.DeleteCredential(ctx, sc.UserID, sc.ClusterID)
			continue
		}
		if _, err := m.renew(ctx, c); err != nil && err != ErrNoCredential {
			m.log.Warn("ticket renewal", "user", c.UserID, "cluster", c.ClusterID, "err", err)
		}
	}
}

// RunRenewer renews due tickets every interval until ctx ends.
func (m *Manager) RunRenewer(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.RenewDue(ctx)
		}
	}
}
