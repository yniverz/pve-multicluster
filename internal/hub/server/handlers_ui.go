// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/ui"
)

// handleIndex serves the stock UI's index page (our rendering of it). It needs no session: the
// page itself shows the hub login when there is none.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	s.opts.UI.ServeIndex(w, r, ui.IndexOptions{})
}

var nodeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)

// handleConsolePage serves the stock noVNC / xterm.js console page for cluster {id}.
func (s *Server) handleConsolePage(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	// A console page opens a shell or a guest console and can run a command given in its URL:
	// only the hub's own pages (popup, embedded frame) or the address bar may open it, not a link
	// from another site (the session cookie is sent with top-level navigations).
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		httpx.WriteError(w, &httpx.Error{Status: http.StatusForbidden, Code: "cross_site",
			Message: "open consoles from the hub, not from a link on another site"})
		return
	}
	id := r.PathValue("id")
	if _, ok := s.clusters.Client(id); !ok {
		httpx.WriteError(w, cluster.HTTPError(cluster.ErrUnknownCluster))
		return
	}
	opts := ui.ConsoleOptions{Cluster: id, CSRF: cur.Session.CSRF}
	if n := r.URL.Query().Get("node"); nodeNameRe.MatchString(n) {
		opts.Node = n
	}
	cred, err := s.clusters.Credential(r.Context(), cur.User.ID, id)
	switch {
	case err == nil:
		opts.PVEUser = cred.PVEUser
		// a terminal ticket of a token login belongs to the token: xterm.js must name it
		if t, ok := cred.Auth.(pve.Token); ok {
			opts.PVEUser = t.ID
		}
	case errors.Is(err, cluster.ErrNoCredential):
		// the page's API calls answer "login required" and it shows that
	default:
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	s.opts.UI.ServeConsole(w, r, opts)
}
