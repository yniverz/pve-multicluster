package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// CookieName is the session cookie in development mode (plain http).
const CookieName = "pvemc_session"

// SecureCookieName is the session cookie over https. The __Host- prefix makes browsers refuse a
// cookie of that name set by a sibling subdomain or for a sub-path (cookie tossing, A4 in
// docs/security.md); it needs Secure and Path=/.
const SecureCookieName = "__Host-pvemc_session"

// Name is the session cookie's name for this configuration.
func (m *Sessions) Name() string {
	if m.SecureCookie {
		return SecureCookieName
	}
	return CookieName
}

// Session defaults from the hub contract.
const (
	DefaultIdleTimeout = 12 * time.Hour
	DefaultMaxAge      = 7 * 24 * time.Hour
	// touchInterval limits last-seen writes to one per session per minute.
	touchInterval = time.Minute
)

// ErrNoSession means the request has no valid session.
var ErrNoSession = errors.New("auth: no valid session")

// Sessions manages hub login sessions.
type Sessions struct {
	Store        *store.Store
	IdleTimeout  time.Duration
	MaxAge       time.Duration
	SecureCookie bool
	Now          func() time.Time
}

// NewSessions returns a session manager with contract defaults.
func NewSessions(s *store.Store, secureCookie bool) *Sessions {
	return &Sessions{Store: s, IdleTimeout: DefaultIdleTimeout, MaxAge: DefaultMaxAge, SecureCookie: secureCookie, Now: time.Now}
}

// Current is an authenticated request's session and user.
type Current struct {
	Session store.Session
	User    store.User
}

// SignIn starts a session for userID after a sign-in. A session the browser still presents (an
// earlier user on a shared browser) ends on the server first (A6 in docs/security.md).
func (m *Sessions) SignIn(ctx context.Context, w http.ResponseWriter, r *http.Request, userID int64) (Current, error) {
	if c, err := r.Cookie(m.Name()); err == nil && c.Value != "" {
		if err := m.Store.DeleteSession(ctx, HashToken(c.Value)); err != nil {
			return Current{}, err
		}
	}
	return m.Create(ctx, w, userID)
}

// Create starts a session for userID and sets the cookie.
func (m *Sessions) Create(ctx context.Context, w http.ResponseWriter, userID int64) (Current, error) {
	token := RandomToken(32)
	now := m.Now()
	sess := store.Session{IDHash: HashToken(token), UserID: userID, CSRF: RandomToken(32), CreatedAt: now, LastSeen: now}
	if err := m.Store.CreateSession(ctx, sess); err != nil {
		return Current{}, err
	}
	u, err := m.Store.UserByID(ctx, userID)
	if err != nil {
		return Current{}, err
	}
	http.SetCookie(w, m.cookie(token, int(m.MaxAge/time.Second)))
	return Current{Session: sess, User: u}, nil
}

// Lookup returns the session of the request's cookie, sliding its idle
// expiry. It returns ErrNoSession if there is none or it expired.
func (m *Sessions) Lookup(r *http.Request) (Current, error) {
	c, err := r.Cookie(m.Name())
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return Current{}, ErrNoSession
	}
	ctx := r.Context()
	hash := HashToken(c.Value)
	sess, err := m.Store.SessionByHash(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return Current{}, ErrNoSession
	}
	if err != nil {
		return Current{}, err
	}
	now := m.Now()
	if now.Sub(sess.LastSeen) > m.IdleTimeout || now.Sub(sess.CreatedAt) > m.MaxAge {
		_ = m.Store.DeleteSession(ctx, hash)
		return Current{}, ErrNoSession
	}
	u, err := m.Store.UserByID(ctx, sess.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return Current{}, ErrNoSession
	}
	if err != nil {
		return Current{}, err
	}
	if now.Sub(sess.LastSeen) >= touchInterval {
		if err := m.Store.TouchSession(ctx, hash, now); err != nil {
			return Current{}, err
		}
		sess.LastSeen = now
	}
	return Current{Session: sess, User: u}, nil
}

// Destroy deletes the request's session (if any) and clears the cookie.
func (m *Sessions) Destroy(w http.ResponseWriter, r *http.Request) error {
	http.SetCookie(w, m.cookie("", -1))
	c, err := r.Cookie(m.Name())
	if err != nil || c.Value == "" {
		return nil
	}
	return m.Store.DeleteSession(r.Context(), HashToken(c.Value))
}

// Cleanup removes expired sessions.
func (m *Sessions) Cleanup(ctx context.Context) error {
	now := m.Now()
	_, err := m.Store.DeleteExpiredSessions(ctx, now.Add(-m.IdleTimeout), now.Add(-m.MaxAge))
	return err
}

func (m *Sessions) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     m.Name(),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   m.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	}
}

type ctxKey struct{}

// WithCurrent stores the authenticated session in ctx.
func WithCurrent(ctx context.Context, c Current) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

// FromContext returns the authenticated session stored by WithCurrent.
func FromContext(ctx context.Context) (Current, bool) {
	c, ok := ctx.Value(ctxKey{}).(Current)
	return c, ok
}
