package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/pve"
)

const (
	tfaPendingTTL  = 5 * time.Minute
	tfaMaxAttempts = 5
)

// TFATypes are the second-factor types the hub forwards to PVE.
var TFATypes = []string{"totp", "recovery", "webauthn", "yubico"}

// pendingTFA is a half-finished login, kept in memory only.
type pendingTFA struct {
	username  string // canonical user from PVE
	challenge string // signed half ticket
	expires   time.Time
	attempts  int
}

// LoginOutcome is the result of a login step.
type LoginOutcome struct {
	Credential *Credential                // set on success
	NeedTFA    bool                       // a second factor is required
	Challenge  map[string]json.RawMessage // the offered factors
	Info       LoginInfo                  // set on success
}

// Login performs a PVE ticket login for the user. If PVE requires a second
// factor, the half ticket is kept server side and NeedTFA is returned.
func (m *Manager) Login(ctx context.Context, userID int64, clusterID, username, realm, password string) (LoginOutcome, error) {
	client, ok := m.Client(clusterID)
	if !ok {
		return LoginOutcome{}, ErrUnknownCluster
	}
	res, err := client.Login(ctx, username, realm, password)
	if err != nil {
		return LoginOutcome{}, err
	}
	key := credKey{userID, clusterID}
	if res.NeedTFA {
		m.tfaMu.Lock()
		m.tfa[key] = &pendingTFA{username: res.Username, challenge: res.Ticket.Ticket, expires: m.now().Add(tfaPendingTTL)}
		m.tfaMu.Unlock()
		return LoginOutcome{NeedTFA: true, Challenge: filterChallenge(res.Challenge)}, nil
	}
	m.tfaMu.Lock()
	delete(m.tfa, key)
	m.tfaMu.Unlock()
	return m.finishLogin(ctx, client, userID, clusterID, res)
}

// CompleteTFA answers the pending second factor. response is the raw value
// (TOTP code, recovery key, WebAuthn assertion JSON, Yubico OTP).
func (m *Manager) CompleteTFA(ctx context.Context, userID int64, clusterID, typ, response string) (LoginOutcome, error) {
	client, ok := m.Client(clusterID)
	if !ok {
		return LoginOutcome{}, ErrUnknownCluster
	}
	key := credKey{userID, clusterID}
	m.tfaMu.Lock()
	p := m.tfa[key]
	if p != nil && (m.now().After(p.expires) || p.attempts >= tfaMaxAttempts) {
		delete(m.tfa, key)
		p = nil
	}
	if p != nil {
		p.attempts++
	}
	var username, challenge string
	if p != nil {
		username, challenge = p.username, p.challenge
	}
	m.tfaMu.Unlock()
	if p == nil {
		return LoginOutcome{}, ErrNoTFAPending
	}

	res, err := client.CompleteTFA(ctx, username, challenge, typ+":"+response)
	if err != nil {
		return LoginOutcome{}, err
	}
	m.tfaMu.Lock()
	delete(m.tfa, key)
	m.tfaMu.Unlock()
	return m.finishLogin(ctx, client, userID, clusterID, res)
}

func (m *Manager) finishLogin(ctx context.Context, client *pve.Client, userID int64, clusterID string, res *pve.LoginResult) (LoginOutcome, error) {
	c, err := m.put(ctx, userID, clusterID, ModeTicket, res.Username, res.Ticket)
	if err != nil {
		return LoginOutcome{}, err
	}
	info := LoginInfo{Username: res.Username, Cap: res.Cap, ClusterName: res.ClusterName, NodeName: m.localNode(ctx, client, c.Auth), nodeTried: true}
	m.setLoginInfo(userID, clusterID, info)
	m.refreshVersion(ctx, client, c)
	info, _ = m.cachedLoginInfo(userID, clusterID)
	return LoginOutcome{Credential: &c, Info: info}, nil
}

// filterChallenge keeps the factor types the hub supports.
func filterChallenge(ch map[string]json.RawMessage) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for _, t := range TFATypes {
		if v, ok := ch[t]; ok && string(v) != "null" && string(v) != "false" {
			out[t] = v
		}
	}
	return out
}

// ValidTFAType reports whether typ is a supported factor type.
func ValidTFAType(typ string) bool {
	for _, t := range TFATypes {
		if t == typ {
			return true
		}
	}
	return false
}

// ErrBadTFAResponse is returned for a response that cannot be forwarded.
var ErrBadTFAResponse = errors.New("cluster: invalid second-factor response")

// TFAResponseString turns the JSON "response" value into the string PVE
// expects: strings are used as is, objects (WebAuthn assertions) as compact
// JSON.
func TFAResponseString(raw json.RawMessage) (string, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return "", ErrBadTFAResponse
	}
	if s[0] == '"' {
		var v string
		if err := json.Unmarshal(raw, &v); err != nil || v == "" {
			return "", ErrBadTFAResponse
		}
		return v, nil
	}
	if s[0] == '{' {
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			return "", ErrBadTFAResponse
		}
		return buf.String(), nil
	}
	return "", ErrBadTFAResponse
}
