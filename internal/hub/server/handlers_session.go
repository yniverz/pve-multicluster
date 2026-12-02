package server

import (
	"errors"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

type userJSON struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Admin    bool   `json:"admin"`
	// Password: the user can sign in with a password. OIDC: linked to the
	// single sign-on provider.
	Password bool `json:"password"`
	OIDC     bool `json:"oidc"`
}

func userView(u store.User) userJSON {
	return userJSON{ID: u.ID, Username: u.Username, Admin: u.Admin, Password: u.HasPassword(), OIDC: u.Linked()}
}

type credentialsBody struct {
	Token    string `json:"token"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func rateLimited(wait time.Duration) *httpx.Error {
	secs := int(math.Ceil(wait.Seconds()))
	return &httpx.Error{Status: http.StatusTooManyRequests, Code: "rate_limited",
		Message: "too many failed attempts; try again in " + strconv.Itoa(secs) + " s"}
}

func writeRateLimited(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	httpx.WriteError(w, rateLimited(wait))
}

// errBusy: all password-hashing slots are taken (auth.ErrBusy).
var errBusy = &httpx.Error{Status: http.StatusServiceUnavailable, Code: "busy", Message: "too many sign-ins at once, try again in a moment"}

func writeBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	httpx.WriteError(w, errBusy)
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.CountUsers(r.Context())
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, map[string]bool{"needed": n == 0})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	// counted at once (Take), forgiven only when the token was right
	if ok, wait := s.setupIP.Take(ip); !ok {
		writeRateLimited(w, wait)
		return
	}
	var body credentialsBody
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	setupDone := &httpx.Error{Status: http.StatusConflict, Code: "setup_done", Message: "the hub is already set up"}
	if n, err := s.store.CountUsers(r.Context()); err != nil {
		httpx.WriteError(w, err)
		return
	} else if n > 0 || s.opts.Setup == nil {
		httpx.WriteError(w, setupDone)
		return
	}
	if !s.opts.Setup.Check(body.Token) {
		httpx.WriteError(w, &httpx.Error{Status: http.StatusForbidden, Code: "invalid_setup_token",
			Message: "the setup token is wrong (see the hub log)", Fields: map[string]string{"token": "invalid"}})
		return
	}
	if err := validateNewAccount(body.Username, body.Password); err != nil {
		httpx.WriteError(w, err)
		return
	}
	hash, err := auth.HashPassword(body.Password, s.argon2)
	if errors.Is(err, auth.ErrBusy) {
		s.setupIP.Forgive(ip)
		writeBusy(w)
		return
	}
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	u, err := s.store.CreateFirstUser(r.Context(), body.Username, hash, time.Now())
	if errors.Is(err, store.ErrSetupDone) {
		httpx.WriteError(w, setupDone)
		return
	}
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.opts.Setup.Consume()
	s.setupIP.Reset(ip)
	s.log.Info("first hub admin created", "username", u.Username)
	if _, err := s.sessions.SignIn(r.Context(), w, r, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.record(r, store.AuditEntry{UserID: u.ID, Username: u.Username, Action: "setup", Detail: "first administrator created"})
	httpx.WriteData(w, map[string]any{"user": userView(u)})
}

func validateNewAccount(username, password string) error {
	if !usernamePattern.MatchString(username) {
		return httpx.FieldError("username", "1-64 characters: letters, digits, . _ @ -, starting with a letter or digit")
	}
	if n := len([]rune(password)); n < minPasswordLength || len(password) > maxPasswordLength {
		return httpx.FieldError("password", "must be at least "+strconv.Itoa(minPasswordLength)+" characters")
	}
	return nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body credentialsBody
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ip := s.clientIP(r)
	// Per user *and* client address: guesses from elsewhere cannot lock a user (the break-glass
	// admin) out. Attempts are counted before the password is checked (Take), so a burst of
	// parallel requests cannot pass the limits, and forgiven when they succeed.
	userKey := strings.ToLower(body.Username) + "\x00" + ip
	if ok, wait := s.loginIP.Take(ip); !ok {
		writeRateLimited(w, wait)
		return
	}
	if ok, wait := s.loginUser.Take(userKey); !ok {
		s.loginIP.Forgive(ip)
		writeRateLimited(w, wait)
		return
	}
	forgive := func() {
		s.loginIP.Forgive(ip)
		s.loginUser.Forgive(userKey)
	}
	invalid := &httpx.Error{Status: http.StatusUnauthorized, Code: "invalid_credentials", Message: "wrong username or password"}
	if body.Username == "" || body.Password == "" || len(body.Username) > maxUsernameLength || len(body.Password) > maxPasswordLength {
		s.loginUser.Forgive(userKey)
		httpx.WriteError(w, invalid)
		return
	}
	u, err := s.store.UserByUsername(r.Context(), body.Username)
	hash := u.PasswordHash
	if errors.Is(err, store.ErrNotFound) {
		hash = s.dummyHash
	} else if err != nil {
		forgive()
		httpx.WriteError(w, err)
		return
	}
	// Users created by single sign-on have no password. Verifying against the
	// dummy hash keeps the timing the same.
	noPassword := err == nil && !u.HasPassword()
	if noPassword {
		hash = s.dummyHash
	}
	ok, verr := auth.VerifyPassword(hash, body.Password)
	if errors.Is(verr, auth.ErrBusy) {
		forgive()
		writeBusy(w)
		return
	}
	if verr != nil {
		s.log.Error("stored password hash unreadable", "username", body.Username, "err", verr)
	}
	// With password sign-in switched off only the break-glass admin may use it.
	refused := s.opts.PasswordLoginOff && err == nil && !s.isBreakGlass(r, u)
	if err != nil || !ok || noPassword || refused {
		// the attempt stays counted; a name that is no hub user is not logged (it may be a
		// password typed into the wrong field)
		name := body.Username
		if err != nil {
			name = ""
		}
		s.record(r, store.AuditEntry{Action: "login_failed", Username: name, Detail: map[bool]string{true: "unknown user"}[err != nil], Status: http.StatusUnauthorized})
		httpx.WriteError(w, invalid)
		return
	}
	s.loginIP.Forgive(ip)
	s.loginUser.Reset(userKey)
	if _, err := s.sessions.SignIn(r.Context(), w, r, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.record(r, store.AuditEntry{UserID: u.ID, Username: u.Username, Action: "login", Detail: "password"})
	httpx.WriteData(w, map[string]any{"user": userView(u)})
}

// handleLogout ends the session. With a valid session the CSRF header is
// required; without one it just clears the cookie.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	cur, err := s.sessions.Lookup(r)
	if err == nil && !auth.CheckCSRF(cur, r) {
		httpx.WriteError(w, httpx.ErrCSRF)
		return
	}
	if err := s.sessions.Destroy(w, r); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err == nil {
		s.record(r, store.AuditEntry{UserID: cur.User.ID, Username: cur.User.Username, Action: "logout"})
	}
	httpx.WriteData(w, map[string]bool{"ok": true})
}

// handleSessionProbe answers GET /hub/api/session. Being signed out is a normal
// state here, so it is `{"data": null}` with 200 rather than a 401 (which
// browsers log as an error on every page load of a signed-out user).
func (s *Server) handleSessionProbe(w http.ResponseWriter, r *http.Request) {
	if !s.originAllowed(r) {
		httpx.WriteError(w, httpx.ErrOrigin)
		return
	}
	cur, err := s.sessions.Lookup(r)
	if errors.Is(err, auth.ErrNoSession) {
		httpx.WriteData(w, nil)
		return
	}
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if s.proxyMismatch(r, cur.User) {
		s.endMismatchedSession(w, r, cur)
		httpx.WriteData(w, nil)
		return
	}
	s.handleSession(w, r.WithContext(auth.WithCurrent(r.Context(), cur)))
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	views, err := s.clusters.Views(r.Context(), cur.User.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, map[string]any{
		"user":     userView(cur.User),
		"csrf":     cur.Session.CSRF,
		"clusters": views,
	})
}
