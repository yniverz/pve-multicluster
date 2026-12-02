// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// Hub administration (Phase 4): hub users, the order of the datacenters, the user's own
// password, and the hub's startup configuration (read-only).

var errLastAdmin = &httpx.Error{Status: http.StatusConflict, Code: "last_admin",
	Message: "the hub needs at least one admin"}

// adminUserJSON is a hub user as the administration lists it.
type adminUserJSON struct {
	userJSON
	CreatedAt  time.Time `json:"createdAt"`
	BreakGlass bool      `json:"breakGlass"`
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	breakGlass, _ := s.breakGlassUser(r)
	out := make([]adminUserJSON, 0, len(users))
	for _, u := range users {
		out = append(out, adminUserJSON{userJSON: userView(u), CreatedAt: u.CreatedAt, BreakGlass: u.ID == breakGlass})
	}
	httpx.WriteData(w, out)
}

// breakGlassUser is the admin who may always sign in with a password.
func (s *Server) breakGlassUser(r *http.Request) (int64, error) {
	var u store.User
	var err error
	if s.opts.BreakGlassUser != "" {
		u, err = s.store.UserByUsername(r.Context(), s.opts.BreakGlassUser)
	} else {
		u, err = s.store.FirstUser(r.Context())
	}
	return u.ID, err
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Admin    bool   `json:"admin"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := validateNewAccount(body.Username, body.Password); err != nil {
		httpx.WriteError(w, err)
		return
	}
	hash, err := s.hashPassword(w, body.Password)
	if err != nil {
		return
	}
	u, err := s.store.CreateUser(r.Context(), body.Username, hash, body.Admin, time.Now())
	if errors.Is(err, store.ErrExists) {
		httpx.WriteError(w, &httpx.Error{Status: http.StatusConflict, Code: "exists", Message: "this username is taken",
			Fields: map[string]string{"username": "taken"}})
		return
	}
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	detail := "user " + u.Username
	if u.Admin {
		detail += " (admin)"
	}
	s.record(r, store.AuditEntry{Action: "user_create", Detail: detail})
	httpx.WriteData(w, adminUserJSON{userJSON: userView(u), CreatedAt: u.CreatedAt})
}

// hashPassword hashes a new password; on failure it has written the answer.
func (s *Server) hashPassword(w http.ResponseWriter, password string) (string, error) {
	hash, err := auth.HashPassword(password, s.argon2)
	if errors.Is(err, auth.ErrBusy) {
		writeBusy(w)
		return "", err
	}
	if err != nil {
		httpx.WriteError(w, err)
	}
	return hash, err
}

func (s *Server) userOfPath(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteError(w, httpx.ErrNotFound)
		return store.User{}, false
	}
	u, err := s.store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteError(w, httpx.ErrNotFound)
		return store.User{}, false
	}
	if err != nil {
		httpx.WriteError(w, err)
		return store.User{}, false
	}
	return u, true
}

// handleUpdateUser changes a user's admin flag and/or sets a new password (admin). A new
// password ends the user's other sessions.
func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	u, ok := s.userOfPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Admin    *bool   `json:"admin"`
		Password *string `json:"password"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.Password != nil {
		if err := validateNewAccount(u.Username, *body.Password); err != nil {
			httpx.WriteError(w, err)
			return
		}
	}
	if body.Admin != nil && *body.Admin != u.Admin {
		if err := s.store.SetAdminChecked(r.Context(), u.ID, *body.Admin); errors.Is(err, store.ErrLastAdmin) {
			httpx.WriteError(w, errLastAdmin)
			return
		} else if err != nil {
			httpx.WriteError(w, err)
			return
		}
		detail := "user " + u.Username + ": admin removed"
		if *body.Admin {
			detail = "user " + u.Username + ": made admin"
		}
		s.record(r, store.AuditEntry{Action: "user_update", Detail: detail})
	}
	if body.Password != nil {
		hash, err := s.hashPassword(w, *body.Password)
		if err != nil {
			return
		}
		keep := ""
		if u.ID == cur.User.ID {
			keep = cur.Session.IDHash
		}
		if err := s.store.SetPassword(r.Context(), u.ID, hash, keep); err != nil {
			httpx.WriteError(w, err)
			return
		}
		s.record(r, store.AuditEntry{Action: "user_update", Detail: "user " + u.Username + ": password set"})
	}
	u, err := s.store.UserByID(r.Context(), u.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, adminUserJSON{userJSON: userView(u), CreatedAt: u.CreatedAt})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.userOfPath(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteUser(r.Context(), u.ID); errors.Is(err, store.ErrLastAdmin) {
		httpx.WriteError(w, errLastAdmin)
		return
	} else if err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.clusters.ForgetUser(u.ID)
	s.record(r, store.AuditEntry{Action: "user_delete", Detail: "user " + u.Username})
	httpx.WriteData(w, map[string]bool{"ok": true})
}

// handleOwnPassword changes the signed-in user's password; the current one must be given when
// the user has one. The user's other sessions end.
func (s *Server) handleOwnPassword(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	var body struct {
		Current  string `json:"current"`
		Password string `json:"password"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	// a user who signs in only through single sign-on or the proxy gets a password from an
	// admin, never by themselves: else a stolen session (or a person the provider has dropped)
	// would keep a way in that bypasses the provider
	if !cur.User.HasPassword() {
		httpx.WriteError(w, &httpx.Error{Status: http.StatusConflict, Code: "no_password",
			Message: "this account signs in through single sign-on; an admin can set a password"})
		return
	}
	if err := validateNewAccount(cur.User.Username, body.Password); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ip := s.clientIP(r)
	if ok, wait := s.loginIP.Take(ip); !ok {
		writeRateLimited(w, wait)
		return
	}
	ok, verr := auth.VerifyPassword(cur.User.PasswordHash, body.Current)
	if errors.Is(verr, auth.ErrBusy) {
		writeBusy(w)
		return
	}
	if verr != nil || !ok {
		httpx.WriteError(w, httpx.FieldError("current", "wrong password"))
		return
	}
	s.loginIP.Forgive(ip)
	hash, err := s.hashPassword(w, body.Password)
	if err != nil {
		return
	}
	if err := s.store.SetPassword(r.Context(), cur.User.ID, hash, cur.Session.IDHash); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.record(r, store.AuditEntry{Action: "password_change"})
	httpx.WriteData(w, map[string]bool{"ok": true})
}

// handleClusterOrder sets the order of the datacenters in the tree (admin).
func (s *Server) handleClusterOrder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if err := s.store.SetClusterOrder(r.Context(), body.IDs); errors.Is(err, store.ErrInvalidOrder) {
		httpx.WriteError(w, httpx.FieldError("ids", "must name every cluster exactly once"))
		return
	} else if err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.record(r, store.AuditEntry{Action: "cluster_order", Detail: joinIDs(body.IDs)})
	cur, _ := auth.FromContext(r.Context())
	views, err := s.clusters.Views(r.Context(), cur.User.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, views)
}

func joinIDs(ids []string) string {
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += ", "
		}
		out += id
	}
	return out
}

// startupConfig is the configuration the hub was started with (environment or flags), shown
// read-only in the administration: sign-in providers and trusted proxies are deployment
// settings, not changed from a browser session.
func (s *Server) startupConfig() map[string]any {
	out := map[string]any{
		"publicURL":        s.opts.PublicURL,
		"passwordLoginOff": s.opts.PasswordLoginOff,
		"breakGlassUser":   s.opts.BreakGlassUser,
		"oidc":             nil,
		"proxyAuth":        nil,
	}
	proxies := make([]string, 0, len(s.opts.TrustedProxies))
	for _, p := range s.opts.TrustedProxies {
		proxies = append(proxies, p.String())
	}
	out["trustedProxies"] = proxies
	if s.opts.OIDC != nil {
		c := s.opts.OIDC.Config()
		out["oidc"] = map[string]any{
			"issuer": c.Issuer, "clientID": c.ClientID, "name": c.Name, "scopes": c.Scopes,
			"usernameClaim": c.UsernameClaim, "groupsClaim": c.GroupsClaim,
			"adminGroups": c.AdminGroups, "allowedGroups": c.AllowedGroups, "autoCreate": c.AutoCreate,
		}
	}
	if s.opts.ProxyAuth != nil {
		c := s.opts.ProxyAuth.Config()
		out["proxyAuth"] = map[string]any{
			"userHeader": c.UserHeader, "groupsHeader": c.GroupsHeader, "secretHeader": c.SecretHeader,
			"name": c.Name, "adminGroups": c.AdminGroups, "allowedGroups": c.AllowedGroups, "autoCreate": c.AutoCreate,
		}
	}
	return out
}

// handleAbout tells every visitor (signed in or not) the hub's version, licence and where its
// source code is (AGPL-3.0 section 13), and lists the bundled third-party packages.
func (s *Server) handleAbout(w http.ResponseWriter, r *http.Request) {
	httpx.WriteData(w, map[string]any{
		"name":      "PVE Multicluster",
		"version":   s.opts.Version,
		"license":   "AGPL-3.0-or-later",
		"sourceURL": s.opts.SourceURL,
		"notices":   s.opts.UI.Licenses(),
	})
}
