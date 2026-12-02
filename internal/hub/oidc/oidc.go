// Package oidc signs hub users in through an OpenID Connect provider:
// authorization code flow with PKCE (S256), state bound to the browser by a
// cookie, nonce checked in the ID token. Provider metadata is discovered on
// first use, so the hub starts while the provider is down.
//
// The package only establishes who the person is (Identity). Mapping that to
// a hub user (linking, creating, admin flag) is the server's job.
package oidc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
)

// Config describes the provider and how its claims are read.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL is the hub's callback, <public URL>/hub/oidc/callback.
	RedirectURL string
	// Name labels the sign-in button ("Continue with <Name>").
	Name   string
	Scopes []string
	// UsernameClaim names a new hub user (default preferred_username, then
	// email, then the subject).
	UsernameClaim string
	// GroupsClaim holds the person's groups: a list of strings, a string,
	// or an object whose keys are the groups (default "groups").
	GroupsClaim string
	// AdminGroups make a user a hub admin; when set, the flag follows the
	// claim at every sign-in.
	AdminGroups []string
	// AllowedGroups, when set, limit sign-in to members.
	AllowedGroups []string
	// AutoCreate creates a hub user on the first sign-in of an unknown
	// subject. Otherwise only linked users can sign in.
	AutoCreate bool
	// CAFile adds PEM roots for the provider's TLS certificate.
	CAFile string
	// HTTPClient overrides the client used to reach the provider (tests).
	HTTPClient *http.Client
}

// Identity is what the provider says about the person.
type Identity struct {
	Issuer   string
	Subject  string
	Username string // from UsernameClaim, possibly not a valid hub username
	Email    string
	Groups   []string
}

// Flow is a sign-in in progress.
type Flow struct {
	// Next is the hub path to return to.
	Next string
	// LinkUser links the identity to this hub user instead of signing in;
	// LinkSession is the session that asked for it (it must still be the
	// browser's session at the callback).
	LinkUser    int64
	LinkSession string
}

// Errors from Finish. ErrFlow means the browser has no matching flow
// (expired, already used, another tab, or a forged callback).
var (
	ErrFlow     = errors.New("oidc: no matching sign-in in progress")
	ErrDenied   = errors.New("oidc: the provider refused or the user cancelled")
	ErrProvider = errors.New("oidc: the provider could not be reached or answered wrongly")
)

const (
	flowTTL  = 10 * time.Minute
	maxFlows = 1000
	// CookieName binds a flow to the browser that started it.
	CookieName = "pvemc_oidc"
	// CookiePath limits the flow cookie to the callback.
	CookiePath = "/hub/oidc/"
)

type pending struct {
	Flow
	state    string
	nonce    string
	verifier string
	expires  time.Time
}

// Provider runs sign-ins against one OpenID provider.
type Provider struct {
	cfg    Config
	client *http.Client
	Now    func() time.Time

	mu       sync.Mutex
	disc     *gooidc.Provider
	discErr  time.Time // last failed discovery, to back off
	flows    map[string]*pending
	verifier *gooidc.IDTokenVerifier
}

// New prepares a provider. It does not contact it.
func New(cfg Config) (*Provider, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("oidc: issuer, client ID and redirect URL are required")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{gooidc.ScopeOpenID, "profile", "email"}
	} else if !contains(cfg.Scopes, gooidc.ScopeOpenID) {
		cfg.Scopes = append([]string{gooidc.ScopeOpenID}, cfg.Scopes...)
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.Name == "" {
		cfg.Name = "single sign-on"
	}
	client := cfg.HTTPClient
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("oidc: CA file: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("oidc: CA file holds no PEM certificate")
			}
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		client = &http.Client{Transport: tr, Timeout: 15 * time.Second}
	}
	return &Provider{cfg: cfg, client: client, Now: time.Now, flows: map[string]*pending{}}, nil
}

// Name is the button label.
func (p *Provider) Name() string { return p.cfg.Name }

// Config returns the configuration (read-only use).
func (p *Provider) Config() Config { return p.cfg }

func (p *Provider) ctx(ctx context.Context) context.Context {
	return gooidc.ClientContext(ctx, p.client)
}

// discover fetches the provider metadata once; after a failure it waits 10 s
// before trying again.
func (p *Provider) discover(ctx context.Context) (*gooidc.Provider, error) {
	p.mu.Lock()
	if p.disc != nil {
		d := p.disc
		p.mu.Unlock()
		return d, nil
	}
	if !p.discErr.IsZero() && p.Now().Sub(p.discErr) < 10*time.Second {
		p.mu.Unlock()
		return nil, fmt.Errorf("%w: discovery failed recently", ErrProvider)
	}
	p.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	d, err := gooidc.NewProvider(p.ctx(cctx), p.cfg.Issuer)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.discErr = p.Now()
		return nil, fmt.Errorf("%w: %v", ErrProvider, err)
	}
	p.disc = d
	p.verifier = d.Verifier(&gooidc.Config{ClientID: p.cfg.ClientID, Now: p.Now})
	return d, nil
}

func (p *Provider) oauth(d *gooidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret,
		Endpoint: d.Endpoint(), RedirectURL: p.cfg.RedirectURL, Scopes: p.cfg.Scopes,
	}
}

// Start begins a sign-in. It returns the provider URL to send the browser to
// and the flow ID to put into the flow cookie.
func (p *Provider) Start(ctx context.Context, f Flow) (authURL, flowID string, err error) {
	d, err := p.discover(ctx)
	if err != nil {
		return "", "", err
	}
	pd := &pending{Flow: f, state: auth.RandomToken(24), nonce: auth.RandomToken(24),
		verifier: oauth2.GenerateVerifier(), expires: p.Now().Add(flowTTL)}
	flowID = auth.RandomToken(32)
	p.mu.Lock()
	p.prune()
	if len(p.flows) >= maxFlows {
		p.mu.Unlock()
		return "", "", fmt.Errorf("%w: too many sign-ins in progress", ErrProvider)
	}
	p.flows[flowID] = pd
	p.mu.Unlock()
	authURL = p.oauth(d).AuthCodeURL(pd.state, gooidc.Nonce(pd.nonce), oauth2.S256ChallengeOption(pd.verifier))
	return authURL, flowID, nil
}

// prune drops expired flows. Callers hold p.mu.
func (p *Provider) prune() {
	now := p.Now()
	for id, f := range p.flows {
		if now.After(f.expires) {
			delete(p.flows, id)
		}
	}
}

// Take removes and returns the flow for the cookie's ID if state matches.
// A flow is used at most once, whatever the outcome.
func (p *Provider) take(flowID, state string) (*pending, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f, ok := p.flows[flowID]
	if !ok || flowID == "" {
		return nil, false
	}
	if f.state != state {
		// A different state means a forged or stale callback; keep the flow
		// for the real one.
		return nil, false
	}
	delete(p.flows, flowID)
	if p.Now().After(f.expires) {
		return nil, false
	}
	return f, true
}

// Callback is the provider's answer on the redirect URL.
type Callback struct {
	FlowID           string // from the flow cookie
	State            string
	Code             string
	Error            string
	ErrorDescription string
}

// Finish completes a sign-in: checks the flow, exchanges the code (with the
// PKCE verifier), verifies the ID token and nonce, and reads the claims
// (merged with userinfo when the ID token lacks the groups claim). The Flow
// is returned with ErrDenied too, so the caller knows where to go back to.
func (p *Provider) Finish(ctx context.Context, cb Callback) (Flow, Identity, error) {
	f, ok := p.take(cb.FlowID, cb.State)
	if !ok {
		return Flow{}, Identity{}, ErrFlow
	}
	if cb.Error != "" {
		return f.Flow, Identity{}, fmt.Errorf("%w: %s %s", ErrDenied, cb.Error, cb.ErrorDescription)
	}
	if cb.Code == "" {
		return f.Flow, Identity{}, fmt.Errorf("%w: no code in the callback", ErrProvider)
	}
	d, err := p.discover(ctx)
	if err != nil {
		return f.Flow, Identity{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cctx = p.ctx(cctx)
	tok, err := p.oauth(d).Exchange(cctx, cb.Code, oauth2.VerifierOption(f.verifier))
	if err != nil {
		return f.Flow, Identity{}, fmt.Errorf("%w: code exchange: %v", ErrProvider, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return f.Flow, Identity{}, fmt.Errorf("%w: no ID token in the token response", ErrProvider)
	}
	p.mu.Lock()
	v := p.verifier
	p.mu.Unlock()
	idt, err := v.Verify(cctx, raw)
	if err != nil {
		return f.Flow, Identity{}, fmt.Errorf("%w: ID token: %v", ErrProvider, err)
	}
	if idt.Nonce != f.nonce {
		return f.Flow, Identity{}, fmt.Errorf("%w: ID token nonce does not match", ErrProvider)
	}
	if err := idt.VerifyAccessToken(tok.AccessToken); err != nil && idt.AccessTokenHash != "" {
		return f.Flow, Identity{}, fmt.Errorf("%w: access token hash: %v", ErrProvider, err)
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return f.Flow, Identity{}, fmt.Errorf("%w: ID token claims: %v", ErrProvider, err)
	}
	if _, has := claims[p.cfg.GroupsClaim]; !has && d.UserInfoEndpoint() != "" {
		ui, err := d.UserInfo(cctx, oauth2.StaticTokenSource(tok))
		if err == nil && ui.Subject == idt.Subject {
			extra := map[string]any{}
			if ui.Claims(&extra) == nil {
				for k, val := range extra {
					if _, set := claims[k]; !set {
						claims[k] = val
					}
				}
			}
		}
	}
	id := Identity{Issuer: idt.Issuer, Subject: idt.Subject, Groups: groupsOf(claims[p.cfg.GroupsClaim])}
	id.Email, _ = claims["email"].(string)
	for _, k := range []string{p.cfg.UsernameClaim, "preferred_username", "email"} {
		if s, ok := claims[k].(string); k != "" && ok && s != "" {
			id.Username = s
			break
		}
	}
	if id.Username == "" {
		id.Username = id.Subject
	}
	return f.Flow, id, nil
}

// groupsOf reads a groups claim: ["a","b"], "a", or {"a": {...}, "b": ...}
// (role maps). Anything else gives no groups.
func groupsOf(v any) []string {
	var out []string
	switch g := v.(type) {
	case string:
		out = []string{g}
	case []any:
		for _, x := range g {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case map[string]any:
		for k := range g {
			out = append(out, k)
		}
		sort.Strings(out)
	}
	return out
}

// Allowed reports whether the identity may sign in (AllowedGroups).
func (p *Provider) Allowed(id Identity) bool {
	return len(p.cfg.AllowedGroups) == 0 || intersects(id.Groups, p.cfg.AllowedGroups)
}

// Admin reports the admin flag from AdminGroups; ok is false when no admin
// groups are configured (the flag is then left alone).
func (p *Provider) Admin(id Identity) (admin, ok bool) {
	if len(p.cfg.AdminGroups) == 0 {
		return false, false
	}
	return intersects(id.Groups, p.cfg.AdminGroups), true
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if contains(b, x) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// SplitList splits a comma or space separated setting.
func SplitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
