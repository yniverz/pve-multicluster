// Package proxyauth signs hub users in from the identity a trusted reverse
// proxy puts into request headers (the proxy runs the actual sign-in, for
// example through its own single sign-on).
//
// The identity headers are believed only together with a shared secret that
// the proxy adds to every request it forwards. The source address plays no
// part: behind NAT or a shared gateway it says little about who sent the
// request. A request without the right secret is treated as if it carried no
// identity at all, whatever headers it has.
//
// The proxy must remove client-sent copies of the identity headers; otherwise a
// signed-in person could claim to be someone else.
//
// Like the oidc package, this package only establishes who the person is.
// Mapping that to a hub user is the server's job.
package proxyauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/yniverz/pve-multicluster/internal/hub/oidc"
)

// Issuer is stored as the issuer of identities from the proxy (users.oidc_issuer).
const Issuer = "pvemc:proxy"

// DefaultSecretHeader carries the shared secret unless configured otherwise.
const DefaultSecretHeader = "X-PVEMC-Proxy-Secret"

// MinSecretLength is the shortest secret accepted.
const MinSecretLength = 32

const (
	maxValueLength = 256
	maxGroups      = 100
	warnInterval   = time.Minute
)

// Config describes the headers and how identities are mapped.
type Config struct {
	// UserHeader names the person (an email address or username). Required.
	UserHeader string
	// GroupsHeader lists the person's groups, comma-separated (optional).
	GroupsHeader string
	// SecretHeader carries Secret (default DefaultSecretHeader).
	SecretHeader string
	Secret       string
	// Name labels this sign-in method on the hub login window.
	Name string
	// AdminGroups make a user a hub admin; when set, the flag follows the
	// groups at every sign-in.
	AdminGroups []string
	// AllowedGroups, when set, limit sign-in to members.
	AllowedGroups []string
	// AutoCreate creates a hub user on the first sign-in of an unknown person.
	AutoCreate bool
}

// Auth reads identities from requests.
type Auth struct {
	cfg    Config
	secret [32]byte
	log    *slog.Logger
	Now    func() time.Time

	mu       sync.Mutex
	lastWarn map[string]time.Time // per message
}

// New checks the configuration.
func New(cfg Config, log *slog.Logger) (*Auth, error) {
	cfg.UserHeader = strings.TrimSpace(cfg.UserHeader)
	cfg.GroupsHeader = strings.TrimSpace(cfg.GroupsHeader)
	cfg.SecretHeader = strings.TrimSpace(cfg.SecretHeader)
	if cfg.SecretHeader == "" {
		cfg.SecretHeader = DefaultSecretHeader
	}
	if cfg.UserHeader == "" {
		return nil, errors.New("proxyauth: the user header is required")
	}
	if len(cfg.Secret) < MinSecretLength {
		return nil, errors.New("proxyauth: the shared secret must be at least 32 characters")
	}
	for _, h := range []string{cfg.UserHeader, cfg.GroupsHeader, cfg.SecretHeader} {
		if h != "" && !validHeaderName(h) {
			return nil, errors.New("proxyauth: invalid header name " + h)
		}
	}
	c := http.CanonicalHeaderKey
	if c(cfg.UserHeader) == c(cfg.SecretHeader) || (cfg.GroupsHeader != "" &&
		(c(cfg.GroupsHeader) == c(cfg.SecretHeader) || c(cfg.GroupsHeader) == c(cfg.UserHeader))) {
		return nil, errors.New("proxyauth: the user, groups and secret headers must differ")
	}
	if cfg.Name == "" {
		cfg.Name = "single sign-on"
	}
	if log == nil {
		log = slog.Default()
	}
	return &Auth{cfg: cfg, secret: sha256.Sum256([]byte(cfg.Secret)), log: log, Now: time.Now, lastWarn: map[string]time.Time{}}, nil
}

// Name labels the method on the hub login window.
func (a *Auth) Name() string { return a.cfg.Name }

// Config returns the configuration (read-only use; the secret is included).
func (a *Auth) Config() Config { return a.cfg }

// Identify returns the identity the proxy vouches for in this request. ok is false when the
// request carries no valid secret (any identity headers are then ignored, and logged), or the
// secret but no person (the proxy forwarded it without a sign-in), or values that are not
// usable.
func (a *Auth) Identify(r *http.Request) (id oidc.Identity, ok bool) {
	if !a.validSecret(r) {
		if len(r.Header.Values(a.cfg.UserHeader)) > 0 {
			a.warn("proxy sign-in: identity header without a valid secret ignored", "remote", r.RemoteAddr)
		}
		return oidc.Identity{}, false
	}
	users := r.Header.Values(a.cfg.UserHeader)
	if len(users) != 1 {
		if len(users) > 1 {
			a.warn("proxy sign-in: more than one identity header, ignored", "remote", r.RemoteAddr)
		}
		return oidc.Identity{}, false
	}
	user := strings.TrimSpace(users[0])
	if !validValue(user) {
		if user != "" {
			a.warn("proxy sign-in: unusable identity value, ignored", "remote", r.RemoteAddr)
		}
		return oidc.Identity{}, false
	}
	id = oidc.Identity{Issuer: Issuer, Subject: user, Username: user}
	if strings.Contains(user, "@") {
		id.Email = user
	}
	if a.cfg.GroupsHeader != "" {
		for _, v := range r.Header.Values(a.cfg.GroupsHeader) {
			for _, g := range strings.Split(v, ",") {
				if g = strings.TrimSpace(g); validValue(g) && len(id.Groups) < maxGroups {
					id.Groups = append(id.Groups, g)
				}
			}
		}
	}
	return id, true
}

// Allowed reports whether the identity may sign in (AllowedGroups).
func (a *Auth) Allowed(id oidc.Identity) bool {
	return len(a.cfg.AllowedGroups) == 0 || intersects(id.Groups, a.cfg.AllowedGroups)
}

// Admin reports the admin flag from AdminGroups; ok is false when no admin groups are
// configured (the flag is then left alone).
func (a *Auth) Admin(id oidc.Identity) (admin, ok bool) {
	if len(a.cfg.AdminGroups) == 0 {
		return false, false
	}
	return intersects(id.Groups, a.cfg.AdminGroups), true
}

// validSecret compares the secret header in constant time (hashes of equal length, so the
// comparison also leaks nothing about the secret's length).
func (a *Auth) validSecret(r *http.Request) bool {
	vals := r.Header.Values(a.cfg.SecretHeader)
	if len(vals) != 1 || vals[0] == "" {
		return false
	}
	got := sha256.Sum256([]byte(vals[0]))
	return subtle.ConstantTimeCompare(got[:], a.secret[:]) == 1
}

// warn logs each message at most once per warnInterval, so forged requests cannot flood the log.
func (a *Auth) warn(msg string, args ...any) {
	a.mu.Lock()
	now := a.Now()
	if last, ok := a.lastWarn[msg]; ok && now.Sub(last) < warnInterval {
		a.mu.Unlock()
		return
	}
	a.lastWarn[msg] = now
	a.mu.Unlock()
	a.log.Warn(msg, args...)
}

func validValue(v string) bool {
	if v == "" || len(v) > maxValueLength {
		return false
	}
	for _, c := range v {
		if unicode.IsControl(c) || c == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

func validHeaderName(h string) bool {
	for _, c := range h {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return h != ""
}

func intersects(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}
