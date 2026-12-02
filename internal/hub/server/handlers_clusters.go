package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// pveCallTimeout bounds hub-initiated PVE calls (login, realms, token check).
const pveCallTimeout = 30 * time.Second

// printable ASCII only: a control character makes the HTTP client refuse the header (P3)
var tokenIDPattern = regexp.MustCompile(`^[\x22-\x39\x3b\x3c\x3e\x3f\x41-\x7e]+@[\x22-\x39\x3b\x3c\x3e\x3f\x41-\x7e]+![A-Za-z][A-Za-z0-9._-]*$`)

func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	views, err := s.clusters.Views(r.Context(), cur.User.ID)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, views)
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL string `json:"url"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if _, err := pve.NormalizeNodeURL(body.URL); err != nil {
		httpx.WriteError(w, httpx.FieldError("url", err.Error()))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	info, err := pve.Probe(ctx, body.URL, s.clusters.RootCAs(), s.clusters.Dial())
	if err != nil {
		httpx.WriteError(w, &httpx.Error{Status: http.StatusBadGateway, Code: "probe_failed", Message: "could not connect: " + err.Error()})
		return
	}
	httpx.WriteData(w, info)
}

func (s *Server) handleCreateCluster(w http.ResponseWriter, r *http.Request) {
	var in cluster.Input
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.WriteError(w, err)
		return
	}
	c, err := s.clusters.Create(r.Context(), in)
	if err != nil {
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	s.record(r, store.AuditEntry{Action: "cluster_create", Cluster: c.ID, Detail: nodeList(in)})
	s.writeView(w, r, c.ID)
}

func (s *Server) handleUpdateCluster(w http.ResponseWriter, r *http.Request) {
	var in cluster.Input
	if err := httpx.DecodeJSON(w, r, &in); err != nil {
		httpx.WriteError(w, err)
		return
	}
	c, dropped, err := s.clusters.Update(r.Context(), r.PathValue("id"), in)
	if err != nil {
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	detail := nodeList(in)
	if dropped {
		detail += "; new address: every user's login to this cluster was dropped"
	}
	s.record(r, store.AuditEntry{Action: "cluster_update", Cluster: c.ID, Detail: detail})
	s.writeView(w, r, c.ID)
}

func (s *Server) writeView(w http.ResponseWriter, r *http.Request, id string) {
	cur, _ := auth.FromContext(r.Context())
	c, err := s.store.GetCluster(r.Context(), id)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	v, err := s.clusters.View(r.Context(), cur.User.ID, c)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, v)
}

func (s *Server) handleDeleteCluster(w http.ResponseWriter, r *http.Request) {
	if err := s.clusters.Delete(r.Context(), r.PathValue("id")); err != nil {
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	s.record(r, store.AuditEntry{Action: "cluster_delete", Cluster: r.PathValue("id")})
	httpx.WriteData(w, map[string]bool{"ok": true})
}

func (s *Server) handleRealms(w http.ResponseWriter, r *http.Request) {
	client, ok := s.clusters.Client(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, cluster.HTTPError(cluster.ErrUnknownCluster))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	var realms json.RawMessage
	if err := client.Call(ctx, http.MethodGet, "/access/domains", nil, nil, &realms); err != nil {
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	httpx.WriteData(w, realms)
}

// handleReachable reports whether a node of the cluster answers (the realm list, which needs no
// login). Always 200, so the browser can probe an unreachable cluster without failed requests.
func (s *Server) handleReachable(w http.ResponseWriter, r *http.Request) {
	client, ok := s.clusters.Client(r.PathValue("id"))
	if !ok {
		httpx.WriteError(w, cluster.HTTPError(cluster.ErrUnknownCluster))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	var realms json.RawMessage
	err := client.Call(ctx, http.MethodGet, "/access/domains", nil, nil, &realms)
	out := map[string]any{"reachable": err == nil}
	if err != nil {
		var he *httpx.Error
		if errors.As(cluster.HTTPError(err), &he) {
			out["code"] = he.Code
		}
	}
	httpx.WriteData(w, out)
}

type loginSuccess struct {
	Mode    string     `json:"mode"`
	PVEUser string     `json:"pveUser"`
	Expires *time.Time `json:"expires"`
}

type loginNeedTFA struct {
	NeedTFA   bool                       `json:"needTfa"`
	Challenge map[string]json.RawMessage `json:"challenge"`
}

func writeLoginOutcome(w http.ResponseWriter, out cluster.LoginOutcome) {
	if out.NeedTFA {
		httpx.WriteData(w, loginNeedTFA{NeedTFA: true, Challenge: out.Challenge})
		return
	}
	writeCredential(w, *out.Credential)
}

func writeCredential(w http.ResponseWriter, c cluster.Credential) {
	res := loginSuccess{Mode: c.Mode, PVEUser: c.PVEUser}
	if exp := c.Expires(); !exp.IsZero() {
		exp = exp.UTC()
		res.Expires = &exp
	}
	httpx.WriteData(w, res)
}

// takePVELogin counts a sign-in attempt to a cluster by this hub user (P2 in docs/security.md):
// guesses through the hub are limited, and PVE-side bans would hit the hub's address for everyone.
// The returned function settles the attempt: refusals by PVE stay counted, anything else is
// forgiven.
func (s *Server) takePVELogin(w http.ResponseWriter, r *http.Request) (func(error), bool) {
	cur, _ := auth.FromContext(r.Context())
	key := fmt.Sprintf("%d\x00%s", cur.User.ID, r.PathValue("id"))
	if ok, wait := s.pveLogin.Take(key); !ok {
		writeRateLimited(w, wait)
		return nil, false
	}
	return func(err error) {
		if statusOf(cluster.HTTPError(err)) != http.StatusUnauthorized {
			s.pveLogin.Forgive(key)
		}
	}, true
}

func (s *Server) handleClusterLogin(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	var body struct {
		Username string `json:"username"`
		Realm    string `json:"realm"`
		Password string `json:"password"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	switch {
	case body.Username == "" || len(body.Username) > 64 || hasControl(body.Username):
		httpx.WriteError(w, httpx.FieldError("username", "required"))
		return
	case len(body.Realm) > 32 || hasControl(body.Realm):
		httpx.WriteError(w, httpx.FieldError("realm", "invalid"))
		return
	case body.Password == "" || len(body.Password) > 4096:
		httpx.WriteError(w, httpx.FieldError("password", "required"))
		return
	}
	settle, ok := s.takePVELogin(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	out, err := s.clusters.Login(ctx, cur.User.ID, r.PathValue("id"), body.Username, body.Realm, body.Password)
	settle(err)
	pveUser := body.Username + "@" + body.Realm
	if err != nil {
		s.record(r, store.AuditEntry{Action: "cluster_login_failed", Cluster: r.PathValue("id"), PVEUser: pveUser, Status: statusOf(cluster.HTTPError(err))})
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	if out.Credential != nil {
		s.record(r, store.AuditEntry{Action: "cluster_login", Cluster: r.PathValue("id"), PVEUser: out.Credential.PVEUser})
	}
	writeLoginOutcome(w, out)
}

func (s *Server) handleClusterTFA(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	var body struct {
		Type     string          `json:"type"`
		Response json.RawMessage `json:"response"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !cluster.ValidTFAType(body.Type) {
		httpx.WriteError(w, httpx.FieldError("type", "must be one of "+strings.Join(cluster.TFATypes, ", ")))
		return
	}
	resp, err := cluster.TFAResponseString(body.Response)
	if err != nil || len(resp) > 16384 {
		httpx.WriteError(w, httpx.FieldError("response", "required"))
		return
	}
	settle, ok := s.takePVELogin(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	out, err := s.clusters.CompleteTFA(ctx, cur.User.ID, r.PathValue("id"), body.Type, resp)
	settle(err)
	if err != nil {
		s.record(r, store.AuditEntry{Action: "cluster_login_failed", Cluster: r.PathValue("id"), Detail: "second factor " + body.Type, Status: statusOf(cluster.HTTPError(err))})
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	if out.Credential != nil {
		s.record(r, store.AuditEntry{Action: "cluster_login", Cluster: r.PathValue("id"), PVEUser: out.Credential.PVEUser, Detail: "second factor " + body.Type})
	}
	writeLoginOutcome(w, out)
}

func (s *Server) handleClusterToken(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	var body struct {
		TokenID string `json:"tokenId"`
		Secret  string `json:"secret"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !tokenIDPattern.MatchString(body.TokenID) || len(body.TokenID) > 128 {
		httpx.WriteError(w, httpx.FieldError("tokenId", "must look like user@realm!name"))
		return
	}
	if body.Secret == "" || len(body.Secret) > 256 || !printableASCII(body.Secret) {
		httpx.WriteError(w, httpx.FieldError("secret", "required"))
		return
	}
	settle, ok := s.takePVELogin(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	c, err := s.clusters.StoreToken(ctx, cur.User.ID, r.PathValue("id"), body.TokenID, body.Secret)
	settle(err)
	if err != nil {
		s.record(r, store.AuditEntry{Action: "cluster_token_failed", Cluster: r.PathValue("id"), PVEUser: body.TokenID, Status: statusOf(cluster.HTTPError(err))})
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	s.record(r, store.AuditEntry{Action: "cluster_token", Cluster: r.PathValue("id"), PVEUser: body.TokenID})
	writeCredential(w, c)
}

// handleClusterVersion reads the cluster's PVE version again (after an
// upgrade) and returns it.
func (s *Server) handleClusterVersion(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), pveCallTimeout)
	defer cancel()
	v, err := s.clusters.RefreshVersion(ctx, cur.User.ID, r.PathValue("id"))
	if err != nil {
		httpx.WriteError(w, cluster.HTTPError(err))
		return
	}
	httpx.WriteData(w, map[string]any{"version": v})
}

func (s *Server) handleForgetCredential(w http.ResponseWriter, r *http.Request) {
	cur, _ := auth.FromContext(r.Context())
	id := r.PathValue("id")
	if _, ok := s.clusters.Client(id); !ok {
		httpx.WriteError(w, cluster.HTTPError(cluster.ErrUnknownCluster))
		return
	}
	if err := s.clusters.Forget(r.Context(), cur.User.ID, id); err != nil {
		httpx.WriteError(w, err)
		return
	}
	s.record(r, store.AuditEntry{Action: "cluster_logout", Cluster: id})
	httpx.WriteData(w, map[string]bool{"ok": true})
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// nodeList is a cluster's node URLs with their pins, for the audit log.
func nodeList(in cluster.Input) string {
	parts := make([]string, 0, len(in.Nodes))
	for _, n := range in.Nodes {
		p := n.URL
		if n.Fingerprint != "" {
			p += " (" + n.Fingerprint + ")"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}

// statusOf is the HTTP status of an API error (500 for others).
func statusOf(err error) int {
	var he *httpx.Error
	if errors.As(err, &he) {
		return he.Status
	}
	return http.StatusInternalServerError
}

var auditNameRe = regexp.MustCompile(`^[A-Za-z0-9.-]{1,63}$`)

// clip cuts s to n bytes and replaces control characters, for log and audit text.
func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
