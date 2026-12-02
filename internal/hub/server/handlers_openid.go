package server

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
)

// OpenID realm logins (a PVE realm of type openid, not the hub's own sign-in).
// PVE builds the provider URL and finishes the login; the provider sends the
// browser back to the hub's single callback, which finds the flow by PVE's
// state parameter. Result codes on the return URL (?openid=…): ok, expired
// (no matching flow for this browser session), denied (cancelled at the
// provider), failed.

const openIDCallbackPath = "/hub/openid/callback"

// openIDRedirect is the redirect URL given to PVE: the public URL if set,
// otherwise the origin the browser uses (already checked by the middleware).
func (s *Server) openIDRedirect(r *http.Request) string {
	base := s.opts.PublicURL
	if base == "" {
		base = r.Header.Get("Origin")
	}
	if base == "" {
		scheme := "https"
		if r.TLS == nil {
			scheme = "http"
		}
		base = scheme + "://" + r.Host
	}
	return base + openIDCallbackPath
}

func (s *Server) handleOpenIDStart(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	var body struct {
		Realm string `json:"realm"`
		Next  string `json:"next"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.Realm == "" || len(body.Realm) > 32 || hasControl(body.Realm) {
		httpx.WriteError(w, httpx.FieldError("realm", "required"))
		return
	}
	// every start counts (pending flows take memory), per hub user: the IP may be a proxy's
	if ok, wait := s.openidUser.Take(strconv.FormatInt(cur.User.ID, 10)); !ok {
		writeRateLimited(w, wait)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	authURL, err := s.clusters.StartOpenID(ctx, cluster.OpenIDFlow{
		UserID: cur.User.ID, Session: cur.Session.IDHash, ClusterID: r.PathValue("id"),
		Redirect: s.openIDRedirect(r), Next: safeNext(body.Next, "/"),
	}, body.Realm)
	if err != nil {
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	httpx.WriteData(w, map[string]string{"url": authURL})
}

func (s *Server) handleOpenIDCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	flow, ok := s.clusters.TakeOpenID(q.Get("state"))
	if !ok {
		http.Redirect(w, r, withQuery("/", "openid", "expired"), http.StatusFound)
		return
	}
	back := func(code string) {
		http.Redirect(w, r, withQuery(flow.Next, "openid", code, "cluster", flow.ClusterID), http.StatusFound)
	}
	cur, err := s.sessions.Lookup(r)
	if err != nil || cur.User.ID != flow.UserID || cur.Session.IDHash != flow.Session {
		back("expired")
		return
	}
	if q.Get("error") != "" {
		s.log.Info("openid realm: login cancelled or refused at the provider", "cluster", flow.ClusterID, "error", q.Get("error"))
		back("denied")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	out, err := s.clusters.FinishOpenID(ctx, flow, q.Get("code"), q.Get("state"))
	if err != nil {
		s.log.Warn("openid realm: login failed", "cluster", flow.ClusterID, "err", err)
		back("failed")
		return
	}
	s.log.Info("openid realm: signed in", "cluster", flow.ClusterID, "pve_user", out.Credential.PVEUser)
	back("ok")
}

// withQuery adds query parameters to a hub-internal path.
func withQuery(to string, kv ...string) string {
	u, err := url.Parse(to)
	if err != nil {
		u = &url.URL{Path: "/"}
	}
	q := u.Query()
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	u.RawQuery = q.Encode()
	return u.String()
}
