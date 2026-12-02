package server

import (
	"errors"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/oidc"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// Sign-in outcomes passed back to the browser as ?sso=<code>.
const (
	ssoLinked          = "linked"           // link done
	ssoExpired         = "expired"          // no matching sign-in in this browser
	ssoDenied          = "denied"           // cancelled or refused at the provider
	ssoFailed          = "failed"           // provider error, bad token
	ssoNotLinked       = "not_linked"       // unknown person and no auto-create
	ssoNotAllowed      = "not_allowed"      // not in the allowed groups
	ssoLinkedElsewhere = "linked_elsewhere" // the identity belongs to another hub user
)

var errOIDCOff = &httpx.Error{Status: http.StatusNotFound, Code: "oidc_disabled", Message: "single sign-on is not configured"}

// handleLoginOptions tells the login page which sign-in methods to offer.
// It also carries the hub's consent text, which must be accepted before signing in.
func (s *Server) handleLoginOptions(w http.ResponseWriter, r *http.Request) {
	var sso any
	if s.oidc != nil {
		sso = map[string]string{"name": s.oidc.Name()}
	}
	consent, err := s.store.Setting(r.Context(), settingConsent)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, map[string]any{"password": !s.opts.PasswordLoginOff, "oidc": sso, "proxy": s.proxyOptions(r), "consent": consent})
}

type oidcStartBody struct {
	Next string `json:"next"`
	Link bool   `json:"link"`
}

// handleOIDCStart begins a sign-in (or, with link and a session, links the
// current user) and returns the provider URL to navigate to. The flow
// cookie binds the callback to this browser.
func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		httpx.WriteError(w, errOIDCOff)
		return
	}
	var body oidcStartBody
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	flow := oidc.Flow{Next: safeNext(body.Next, "/")}
	if body.Link {
		cur, err := s.sessions.Lookup(r)
		if errors.Is(err, auth.ErrNoSession) {
			httpx.WriteError(w, httpx.ErrUnauthorized)
			return
		}
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !auth.CheckCSRF(cur, r) {
			httpx.WriteError(w, httpx.ErrCSRF)
			return
		}
		flow.LinkUser, flow.LinkSession = cur.User.ID, cur.Session.IDHash
	}
	ip := s.clientIP(r)
	if ok, wait := s.oidcIP.Allow(ip); !ok {
		writeRateLimited(w, wait)
		return
	}
	s.oidcIP.Fail(ip) // every start counts: pending flows take memory
	authURL, flowID, err := s.oidc.Start(r.Context(), flow)
	if err != nil {
		s.log.Warn("oidc: cannot start sign-in", "err", err)
		httpx.WriteError(w, &httpx.Error{Status: http.StatusBadGateway, Code: "oidc_unavailable",
			Message: "the sign-in provider cannot be reached"})
		return
	}
	http.SetCookie(w, s.flowCookie(flowID, int(10*time.Minute/time.Second)))
	httpx.WriteData(w, map[string]string{"url": authURL})
}

// flowCookieName: over https the __Secure- prefix (only a secure page may set it); __Host- would
// need Path=/, and the flow cookie is kept to the callback path.
func (s *Server) flowCookieName() string {
	if s.sessions.SecureCookie {
		return "__Secure-" + oidc.CookieName
	}
	return oidc.CookieName
}

func (s *Server) flowCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: s.flowCookieName(), Value: value, Path: oidc.CookiePath, MaxAge: maxAge,
		HttpOnly: true, Secure: s.sessions.SecureCookie, SameSite: http.SameSiteLaxMode}
}

// handleOIDCCallback is where the provider sends the browser back. It always
// answers with a redirect back into the UI.
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.oidc == nil {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	var flowID string
	if c, err := r.Cookie(s.flowCookieName()); err == nil {
		flowID = c.Value
	}
	http.SetCookie(w, s.flowCookie("", -1))
	q := r.URL.Query()
	flow, id, err := s.oidc.Finish(r.Context(), oidc.Callback{FlowID: flowID, State: q.Get("state"), Code: q.Get("code"),
		Error: q.Get("error"), ErrorDescription: q.Get("error_description")})
	back := "/"
	if flow.LinkUser != 0 {
		back = flow.Next
	}
	fail := func(to, code string) { http.Redirect(w, r, withSSO(to, code), http.StatusFound) }
	switch {
	case errors.Is(err, oidc.ErrFlow):
		fail("/", ssoExpired)
		return
	case errors.Is(err, oidc.ErrDenied):
		s.log.Info("oidc: sign-in cancelled or refused at the provider", "err", err)
		fail(back, ssoDenied)
		return
	case err != nil:
		s.log.Warn("oidc: sign-in failed", "err", err)
		fail(back, ssoFailed)
		return
	}
	if flow.LinkUser != 0 {
		s.finishLink(w, r, flow, id)
		return
	}
	if !s.oidc.Allowed(id) {
		s.log.Info("oidc: sign-in refused, not in an allowed group", "subject", id.Subject, "username", id.Username)
		fail(back, ssoNotAllowed)
		return
	}
	u, err := s.store.UserByOIDC(r.Context(), id.Issuer, id.Subject)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if !s.oidc.Config().AutoCreate {
			s.log.Info("oidc: sign-in refused, no linked hub user", "subject", id.Subject, "username", id.Username)
			fail(back, ssoNotLinked)
			return
		}
		admin, _ := s.oidc.Admin(id)
		u, err = s.createOIDCUser(r, id, admin)
		if err != nil {
			s.log.Error("oidc: cannot create hub user", "subject", id.Subject, "err", err)
			fail(back, ssoFailed)
			return
		}
		s.log.Info("oidc: hub user created at first sign-in", "username", u.Username, "subject", id.Subject, "admin", u.Admin)
	case err != nil:
		s.log.Error("oidc: user lookup", "err", err)
		fail(back, ssoFailed)
		return
	default:
		if admin, ok := s.oidc.Admin(id); ok && admin != u.Admin {
			if !admin && s.isBreakGlass(r, u) {
				s.log.Warn("oidc: admin group claim would demote the break-glass admin; kept as admin", "username", u.Username)
			} else if err := s.store.SetAdmin(r.Context(), u.ID, admin); err != nil {
				s.log.Error("oidc: cannot update admin flag", "err", err)
				fail(back, ssoFailed)
				return
			} else {
				s.log.Info("oidc: admin flag follows the group claim", "username", u.Username, "admin", admin)
			}
		}
	}
	if _, err := s.sessions.SignIn(r.Context(), w, r, u.ID); err != nil {
		s.log.Error("oidc: cannot create session", "err", err)
		fail(back, ssoFailed)
		return
	}
	s.log.Info("oidc: signed in", "username", u.Username, "subject", id.Subject)
	s.record(r, store.AuditEntry{UserID: u.ID, Username: u.Username, Action: "login", Detail: "single sign-on"})
	http.Redirect(w, r, flow.Next, http.StatusFound)
}

// finishLink links the identity to the user that started the flow, if that
// user's session is still the browser's.
func (s *Server) finishLink(w http.ResponseWriter, r *http.Request, flow oidc.Flow, id oidc.Identity) {
	cur, err := s.sessions.Lookup(r)
	if err != nil || cur.User.ID != flow.LinkUser || cur.Session.IDHash != flow.LinkSession {
		http.Redirect(w, r, withSSO("/", ssoExpired), http.StatusFound)
		return
	}
	if !s.oidc.Allowed(id) {
		http.Redirect(w, r, withSSO(flow.Next, ssoNotAllowed), http.StatusFound)
		return
	}
	err = s.store.LinkOIDC(r.Context(), cur.User.ID, id.Issuer, id.Subject)
	if errors.Is(err, store.ErrExists) {
		if other, e := s.store.UserByOIDC(r.Context(), id.Issuer, id.Subject); e == nil && other.ID == cur.User.ID {
			err = nil
		} else {
			http.Redirect(w, r, withSSO(flow.Next, ssoLinkedElsewhere), http.StatusFound)
			return
		}
	}
	if err != nil {
		s.log.Error("oidc: cannot link", "err", err)
		http.Redirect(w, r, withSSO(flow.Next, ssoFailed), http.StatusFound)
		return
	}
	s.log.Info("oidc: hub user linked", "username", cur.User.Username, "subject", id.Subject)
	http.Redirect(w, r, withSSO(flow.Next, ssoLinked), http.StatusFound)
}

// handleOIDCUnlink removes the current user's link. A user without a password
// would be locked out, so they cannot unlink.
func (s *Server) handleOIDCUnlink(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	if !cur.User.HasPassword() {
		httpx.WriteError(w, &httpx.Error{Status: http.StatusConflict, Code: "last_sign_in",
			Message: "this account has no password; single sign-on is its only way in"})
		return
	}
	if err := s.store.UnlinkOIDC(r.Context(), cur.User.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	// sessions signed in through the provider end; this one stays (A6)
	if err := s.store.DeleteUserSessionsExcept(r.Context(), cur.User.ID, cur.Session.IDHash); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.log.Info("oidc: hub user unlinked", "username", cur.User.Username)
	httpx.WriteData(w, map[string]bool{"ok": true})
}

// createOIDCUser creates a hub user named after the identity, adding -2,
// -3, … when the name is taken.
func (s *Server) createOIDCUser(r *http.Request, id oidc.Identity, admin bool) (store.User, error) {
	base := hubUsername(id.Username)
	for i := 1; i <= 50; i++ {
		name := base
		if i > 1 {
			name = base + "-" + strconv.Itoa(i)
		}
		u, err := s.store.CreateOIDCUser(r.Context(), name, id.Issuer, id.Subject, admin, time.Now())
		if !errors.Is(err, store.ErrExists) {
			return u, err
		}
		// Taken name, or the same person signing in twice at once.
		if u, err := s.store.UserByOIDC(r.Context(), id.Issuer, id.Subject); err == nil {
			return u, nil
		}
	}
	return store.User{}, errors.New("no free username for " + base)
}

// hubUsername turns a claim into a valid hub username.
func hubUsername(claim string) string {
	var b strings.Builder
	for _, c := range claim {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			b.WriteRune(c)
		case c == '.', c == '_', c == '@', c == '-':
			if b.Len() > 0 {
				b.WriteRune(c)
			}
		default:
			if b.Len() > 0 {
				b.WriteRune('-')
			}
		}
	}
	name := b.String()
	if len(name) > 60 { // room for a -NN suffix within 64
		name = name[:60]
	}
	if name == "" {
		name = "user"
	}
	return name
}

// isBreakGlass reports whether u is the local admin that keeps password
// sign-in.
func (s *Server) isBreakGlass(r *http.Request, u store.User) bool {
	if s.opts.BreakGlassUser != "" {
		return strings.EqualFold(u.Username, s.opts.BreakGlassUser) && u.HasPassword()
	}
	first, err := s.store.FirstUser(r.Context())
	return err == nil && first.ID == u.ID && u.HasPassword()
}

// safeNext keeps a return path inside the hub: an absolute path without a
// host ("//evil" and "/\evil" are refused).
func safeNext(next, def string) string {
	if next == "" || len(next) > 2048 || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") ||
		strings.HasPrefix(next, "/\\") || strings.ContainsAny(next, "\r\n\t") {
		return def
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return def
	}
	// checked as the browser will see it: http.Redirect cleans the path (/x/../hub/... is /hub/...)
	if c := path.Clean(u.Path); c == "/hub" || strings.HasPrefix(c, "/hub/") {
		return def
	}
	return next
}

func withSSO(to, code string) string {
	u, err := url.Parse(to)
	if err != nil {
		u = &url.URL{Path: "/"}
	}
	q := u.Query()
	q.Set("sso", code)
	u.RawQuery = q.Encode()
	return u.String()
}
