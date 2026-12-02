package server

import (
	"errors"
	"net/http"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/proxyauth"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

var (
	errProxyAuthOff = &httpx.Error{Status: http.StatusNotFound, Code: "proxy_auth_disabled",
		Message: "proxy sign-in is not configured"}
	errNoProxyIdentity = &httpx.Error{Status: http.StatusUnauthorized, Code: "no_proxy_identity",
		Message: "this request carries no identity from the sign-in proxy"}
)

// proxyOptions describes proxy sign-in for the login page: its name, the person the proxy names
// in this request (nil when none) and whether signing in as them would work ("ok",
// "not_linked", "not_allowed"; nil without a person). The answer goes only to that person, so it
// tells nobody else anything.
func (s *Server) proxyOptions(r *http.Request) any {
	if s.proxyAuth == nil {
		return nil
	}
	id, ok := s.proxyAuth.Identify(r)
	if !ok {
		return map[string]any{"name": s.proxyAuth.Name(), "user": nil, "status": nil}
	}
	status := "ok"
	if !s.proxyAuth.Allowed(id) {
		status = ssoNotAllowed
	} else if _, err := s.store.UserByOIDC(r.Context(), id.Issuer, id.Subject); errors.Is(err, store.ErrNotFound) && !s.proxyAuth.Config().AutoCreate {
		status = ssoNotLinked
	}
	return map[string]any{"name": s.proxyAuth.Name(), "user": id.Subject, "status": status}
}

// handleProxyLogin signs in the person the proxy names in this request. The
// rules match single sign-on through OIDC: a linked hub user, or a new one with
// auto-create; the admin flag follows the admin groups when they are set.
func (s *Server) handleProxyLogin(w http.ResponseWriter, r *http.Request) {
	if s.proxyAuth == nil {
		httpx.WriteError(w, errProxyAuthOff)
		return
	}
	ip := s.clientIP(r)
	if ok, wait := s.oidcIP.Allow(ip); !ok {
		writeRateLimited(w, wait)
		return
	}
	id, ok := s.proxyAuth.Identify(r)
	if !ok {
		s.oidcIP.Fail(ip)
		httpx.WriteError(w, errNoProxyIdentity)
		return
	}
	refuse := func(code, msg string) {
		s.record(r, store.AuditEntry{Action: "login_failed", Detail: "proxy sign-in: " + code, Status: http.StatusForbidden})
		httpx.WriteError(w, &httpx.Error{Status: http.StatusForbidden, Code: code, Message: msg})
	}
	if !s.proxyAuth.Allowed(id) {
		s.log.Info("proxy sign-in refused, not in an allowed group", "subject", id.Subject)
		refuse(ssoNotAllowed, "not in a group that may use this hub")
		return
	}
	u, err := s.store.UserByOIDC(r.Context(), id.Issuer, id.Subject)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if !s.proxyAuth.Config().AutoCreate {
			s.log.Info("proxy sign-in refused, no linked hub user", "subject", id.Subject)
			refuse(ssoNotLinked, "no hub user is linked to this account")
			return
		}
		admin, _ := s.proxyAuth.Admin(id)
		u, err = s.createOIDCUser(r, id, admin)
		if err != nil {
			s.log.Error("proxy sign-in: cannot create hub user", "subject", id.Subject, "err", err)
			httpx.WriteError(w, err)
			return
		}
		s.log.Info("proxy sign-in: hub user created at first sign-in", "username", u.Username, "subject", id.Subject, "admin", u.Admin)
	case err != nil:
		httpx.WriteError(w, err)
		return
	default:
		if admin, ok := s.proxyAuth.Admin(id); ok && admin != u.Admin {
			if !admin && s.isBreakGlass(r, u) {
				s.log.Warn("proxy sign-in: admin groups would demote the break-glass admin; kept as admin", "username", u.Username)
			} else if err := s.store.SetAdmin(r.Context(), u.ID, admin); err != nil {
				httpx.WriteError(w, err)
				return
			} else {
				u.Admin = admin
				s.log.Info("proxy sign-in: admin flag follows the groups", "username", u.Username, "admin", admin)
			}
		}
	}
	if _, err := s.sessions.SignIn(r.Context(), w, r, u.ID); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.log.Info("proxy sign-in: signed in", "username", u.Username, "subject", id.Subject)
	s.record(r, store.AuditEntry{UserID: u.ID, Username: u.Username, Action: "login", Detail: "proxy sign-in"})
	httpx.WriteData(w, map[string]any{"user": userView(u)})
}

// handleProxyLink links the signed-in user to the person the proxy names in
// this request.
func (s *Server) handleProxyLink(w http.ResponseWriter, r *http.Request) {
	if s.proxyAuth == nil {
		httpx.WriteError(w, errProxyAuthOff)
		return
	}
	cur, _ := auth.FromContext(r.Context())
	id, ok := s.proxyAuth.Identify(r)
	if !ok {
		httpx.WriteError(w, errNoProxyIdentity)
		return
	}
	if !s.proxyAuth.Allowed(id) {
		httpx.WriteError(w, &httpx.Error{Status: http.StatusForbidden, Code: ssoNotAllowed, Message: "not in a group that may use this hub"})
		return
	}
	err := s.store.LinkOIDC(r.Context(), cur.User.ID, id.Issuer, id.Subject)
	if errors.Is(err, store.ErrExists) {
		if other, e := s.store.UserByOIDC(r.Context(), id.Issuer, id.Subject); e != nil || other.ID != cur.User.ID {
			httpx.WriteError(w, &httpx.Error{Status: http.StatusConflict, Code: ssoLinkedElsewhere,
				Message: "this account is already linked to another hub user"})
			return
		}
		err = nil
	}
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.log.Info("proxy sign-in: hub user linked", "username", cur.User.Username, "subject", id.Subject)
	u, err := s.store.UserByID(r.Context(), cur.User.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, map[string]any{"user": userView(u)})
}

// proxyMismatch reports whether the proxy names someone other than the session's user in this
// request: a user linked to the proxy whose browser now arrives as another person (a shared
// browser, a switch of accounts at the proxy). Such a session ends.
func (s *Server) proxyMismatch(r *http.Request, u store.User) bool {
	if s.proxyAuth == nil || u.OIDCIssuer != proxyauth.Issuer {
		return false
	}
	id, ok := s.proxyAuth.Identify(r)
	return ok && id.Subject != u.OIDCSubject
}

// endMismatchedSession destroys the session after proxyMismatch.
func (s *Server) endMismatchedSession(w http.ResponseWriter, r *http.Request, cur auth.Current) {
	s.log.Info("proxy sign-in: the proxy names another person; session ended", "username", cur.User.Username)
	s.record(r, store.AuditEntry{UserID: cur.User.ID, Username: cur.User.Username, Action: "logout",
		Detail: "proxy names another person"})
	_ = s.sessions.Destroy(w, r)
}
