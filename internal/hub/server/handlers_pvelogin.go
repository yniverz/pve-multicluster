// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/proxy"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// The stock login window and TFA window talk to PVE's login paths. Under /c/<cluster>/api2/…
// the hub answers those paths itself (they are hub endpoints, not the proxy): it performs the
// login, keeps the ticket and CSRF token (encrypted, hard rule 6) and answers in PVE's format
// without them. docs/upstream-notes.md, design consequence 2.

// placeholderTicket stands in for the ticket in a successful answer: the stock code reads
// data.ticket (startsWith), and the override layer never stores it.
const placeholderTicket = "PVE:hub-held"

// handleClusterAPI routes /c/<cluster>/api2/…: PVE's login paths to the hub's own handlers,
// everything else to the proxy.
func (s *Server) handleClusterAPI(w http.ResponseWriter, r *http.Request) {
	t, err := proxy.ParsePath(r.URL.EscapedPath())
	if err == nil && r.Method == http.MethodPost {
		switch strings.TrimPrefix(t.Path, "/api2/"+t.Format) {
		case "/access/ticket":
			s.handlePVETicket(w, r, t)
			return
		case "/access/openid/auth-url":
			s.handlePVEOpenIDAuthURL(w, r, t)
			return
		case "/access/openid/login", "/access/tfa":
			writePVEError(w, t.Format, &httpx.Error{Status: http.StatusForbidden, Code: "not_through_proxy",
				Message: "this login step is done by the hub"})
			return
		}
	}
	s.proxy.ServeHTTP(w, r)
}

// handlePVETicket answers POST /access/ticket: a first login (username, password, realm) or the
// answer to a second factor (tfa-challenge, password "<type>:<value>").
func (s *Server) handlePVETicket(w http.ResponseWriter, r *http.Request, t proxy.Target) {
	cur, _ := auth.FromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writePVEError(w, t.Format, &httpx.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "invalid form"})
		return
	}
	f := r.PostForm
	username, realm, password := f.Get("username"), f.Get("realm"), f.Get("password")
	_, isTFA := f["tfa-challenge"]

	switch {
	case username == "" || len(username) > 128 || hasControl(username):
		writePVEError(w, t.Format, httpx.FieldError("username", "property is missing and it is not optional"))
		return
	case len(realm) > 32 || hasControl(realm):
		writePVEError(w, t.Format, httpx.FieldError("realm", "invalid format"))
		return
	case password == "" || len(password) > 16384:
		writePVEError(w, t.Format, httpx.FieldError("password", "property is missing and it is not optional"))
		return
	}
	var typ, response string
	if isTFA {
		var ok bool
		typ, response, ok = strings.Cut(password, ":")
		if !ok || !cluster.ValidTFAType(typ) || response == "" {
			writePVEError(w, t.Format, httpx.FieldError("password", "unsupported second factor"))
			return
		}
	}

	// rate limit per hub user and cluster (P2)
	key := strconv.FormatInt(cur.User.ID, 10) + "\x00" + t.Cluster
	if ok, wait := s.pveLogin.Take(key); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writePVEError(w, t.Format, &httpx.Error{Status: http.StatusTooManyRequests, Code: "rate_limited",
			Message: "too many login attempts, try again later"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	var out cluster.LoginOutcome
	var err error
	detail := ""
	if isTFA {
		detail = "second factor " + typ
		out, err = s.clusters.CompleteTFA(ctx, cur.User.ID, t.Cluster, typ, response)
	} else {
		out, err = s.clusters.Login(ctx, cur.User.ID, t.Cluster, username, realm, password)
	}
	if statusOf(cluster.HTTPError(err)) != http.StatusUnauthorized {
		s.pveLogin.Forgive(key)
	}
	pveUser := username
	if realm != "" && !strings.Contains(username, "@") {
		pveUser += "@" + realm
	}
	if err != nil {
		s.record(r, store.AuditEntry{Action: "cluster_login_failed", Cluster: t.Cluster, PVEUser: clip(pveUser, 128),
			Detail: detail, Status: statusOf(cluster.HTTPError(err))})
		writePVEError(w, t.Format, loginError(err))
		return
	}
	if out.NeedTFA {
		chal, _ := json.Marshal(out.Challenge)
		// the stock window reads the challenge from the ticket: PVE:!tfa!<URI-encoded JSON>:…
		writePVEData(w, t.Format, map[string]any{
			"username": pveUser,
			"ticket":   "PVE:!tfa!" + encodeURIComponent(string(chal)) + ":0::hub-held",
		})
		return
	}
	s.record(r, store.AuditEntry{Action: "cluster_login", Cluster: t.Cluster, PVEUser: out.Credential.PVEUser, Detail: detail})
	writePVEData(w, t.Format, map[string]any{
		"username":    out.Info.Username,
		"cap":         out.Info.Cap,
		"clustername": out.Info.ClusterName,
		"ticket":      placeholderTicket,
	})
}

// handlePVEOpenIDAuthURL answers POST /access/openid/auth-url (realm, redirect-url): the hub asks
// PVE for the provider URL with its own callback as redirect URL and binds the flow to this hub
// session; the provider returns to the hub, which finishes the login and continues at
// /?openid=<code>&cluster=<id>.
func (s *Server) handlePVEOpenIDAuthURL(w http.ResponseWriter, r *http.Request, t proxy.Target) {
	cur, _ := auth.FromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writePVEError(w, t.Format, &httpx.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "invalid form"})
		return
	}
	realm := r.PostForm.Get("realm")
	if realm == "" || len(realm) > 32 || hasControl(realm) {
		writePVEError(w, t.Format, httpx.FieldError("realm", "property is missing and it is not optional"))
		return
	}
	if ok, wait := s.openidUser.Take(strconv.FormatInt(cur.User.ID, 10)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writePVEError(w, t.Format, &httpx.Error{Status: http.StatusTooManyRequests, Code: "rate_limited",
			Message: "too many login attempts, try again later"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	authURL, err := s.clusters.StartOpenID(ctx, cluster.OpenIDFlow{
		UserID: cur.User.ID, Session: cur.Session.IDHash, ClusterID: t.Cluster,
		Redirect: s.openIDRedirect(r), Next: "/",
	}, realm)
	if err != nil {
		writePVEError(w, t.Format, loginError(err))
		return
	}
	writePVEData(w, t.Format, authURL)
}

// loginError maps a login failure to the error the stock window shows. PVE's own refusals keep
// PVE's message and status.
func loginError(err error) *httpx.Error {
	var apiErr *pve.APIError
	if errors.As(err, &apiErr) {
		return &httpx.Error{Status: apiErr.Status, Code: "pve_error", Message: apiErr.Message, Fields: apiErr.Errors}
	}
	var he *httpx.Error
	if errors.As(cluster.HTTPError(err), &he) {
		return he
	}
	return &httpx.Error{Status: http.StatusInternalServerError, Code: "internal", Message: "internal error"}
}

// writePVEData answers in PVE's format: /api2/extjs → {"success":1,"data":…}, otherwise
// {"data":…}.
func writePVEData(w http.ResponseWriter, format string, data any) {
	body := map[string]any{"data": data}
	if format == "extjs" {
		body["success"] = 1
	}
	writePVEJSON(w, http.StatusOK, body)
}

// writePVEError answers an error in PVE's format: /api2/extjs always with HTTP 200 and
// success 0, message, status (a string, as PVE sends it) and per-field errors; /api2/json with
// the HTTP status and {"message", "data": null, "errors"}.
func writePVEError(w http.ResponseWriter, format string, e *httpx.Error) {
	msg := e.Message
	if !strings.HasSuffix(msg, "\n") {
		msg += "\n"
	}
	body := map[string]any{"message": msg, "data": nil}
	if len(e.Fields) > 0 {
		body["errors"] = e.Fields
	}
	status := e.Status
	if format == "extjs" {
		body["success"] = 0
		body["status"] = strconv.Itoa(e.Status)
		status = http.StatusOK
	}
	writePVEJSON(w, status, body)
}

func writePVEJSON(w http.ResponseWriter, status int, body any) {
	b, _ := json.Marshal(body)
	h := w.Header()
	h.Set("Content-Type", "application/json;charset=UTF-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// encodeURIComponent escapes like JavaScript's function of that name (decodeURIComponent in the
// stock TFA code reverses it).
func encodeURIComponent(s string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(c)|0x100, 16)[1:]))
		}
	}
	return b.String()
}

// handleLoginInfo returns the user's login info for a cluster (user, caps, cluster name): the
// stock UI takes these from the login answer and refreshes them with every ticket renewal; with
// the hub renewing, the override layer reads them here.
func (s *Server) handleLoginInfo(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	info, err := s.clusters.LoginInfo(ctx, cur.User.ID, r.PathValue("id"))
	if err != nil {
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	httpx.WriteData(w, info)
}
