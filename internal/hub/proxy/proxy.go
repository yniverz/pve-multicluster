package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
)

// forwardHeaders is the allowlist of browser request headers sent to PVE.
// Everything else (Cookie, Authorization, X-PVEMC-CSRF, Origin, Referer,
// forwarding headers, hop-by-hop headers) is dropped. Connection and Upgrade
// are only present here when httputil.ReverseProxy re-added them for a
// protocol upgrade.
var forwardHeaders = []string{
	"Accept", "Accept-Encoding", "Accept-Language", "Cache-Control", "Content-Type",
	"If-Match", "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since",
	"Pragma", "Range", "User-Agent", "Te",
	"Connection", "Upgrade",
	"Sec-Websocket-Key", "Sec-Websocket-Version", "Sec-Websocket-Protocol", "Sec-Websocket-Extensions",
}

// Handler is the PVE API proxy. It must run behind the session middleware
// (auth.FromContext must return the hub user).
type Handler struct {
	clusters *cluster.Manager
	log      *slog.Logger
	rp       *httputil.ReverseProxy
	// Audit, if set, is told about every write (non-GET/HEAD request) once
	// PVE answered or the request failed. It gets no body and no query.
	Audit func(r *http.Request, info AuditInfo)
}

// AuditInfo describes a proxied write for the audit log.
type AuditInfo struct {
	Cluster string
	PVEUser string
	// Path is the PVE API path (`/api2/json/...`), without the query.
	Path   string
	Status int
	// RemoteAddr of the browser's request (the outbound request has none).
	RemoteAddr string
}

func (h *Handler) audit(r *http.Request, status int) {
	st := stateOf(r.Context())
	if h.Audit == nil || st == nil || !pve.IsWrite(r.Method) {
		return
	}
	h.Audit(r, AuditInfo{Cluster: st.target.Cluster, PVEUser: st.cred.PVEUser, Path: st.target.Path, Status: status, RemoteAddr: st.remote})
}

// New returns a proxy handler.
func New(clusters *cluster.Manager, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	h := &Handler{clusters: clusters, log: log}
	h.rp = &httputil.ReverseProxy{
		Rewrite:        h.rewrite,
		Transport:      roundTripper{},
		FlushInterval:  -1, // stream responses as they arrive
		ModifyResponse: h.modifyResponse,
		ErrorHandler:   h.errorHandler,
		ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	return h
}

type requestState struct {
	client *pve.Client
	cred   cluster.Credential
	target Target
	remote string
}

type stateKey struct{}

func stateOf(ctx context.Context) *requestState {
	s, _ := ctx.Value(stateKey{}).(*requestState)
	return s
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cur, ok := auth.FromContext(r.Context())
	if !ok {
		httpx.WriteError(w, httpx.ErrUnauthorized)
		return
	}
	t, err := ParsePath(r.URL.EscapedPath())
	if err != nil {
		writeErr(w, r, &httpx.Error{Status: http.StatusNotFound, Code: "invalid_path", Message: "not a proxied PVE API path"})
		return
	}
	// Sign-in calls answer with a PVE ticket and CSRF token, which must never reach the browser
	// (hard rule 6, docs/security.md S8): the hub's own login endpoints handle them.
	if api := strings.TrimPrefix(t.Path, "/api2/"+t.Format); r.Method == http.MethodPost && (api == "/access/ticket" || api == "/access/openid/login") {
		writeErr(w, r, &httpx.Error{Status: http.StatusForbidden, Code: "not_through_proxy",
			Message: "sign in to a cluster through the hub (Settings → Clusters), not the proxy"})
		return
	}
	client, ok := h.clusters.Client(t.Cluster)
	if !ok {
		writeErr(w, r, cluster.HTTPError(cluster.ErrUnknownCluster))
		return
	}
	cred, err := h.clusters.Credential(r.Context(), cur.User.ID, t.Cluster)
	if errors.Is(err, cluster.ErrNoCredential) && anonymous(r.Method, t) {
		err = nil // sent without credentials, as the stock login window does
	}
	if err != nil {
		writeErr(w, r, cluster.HTTPError(err))
		return
	}
	st := &requestState{client: client, cred: cred, target: t, remote: r.RemoteAddr}
	h.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
}

// anonymous reports whether a request may go to PVE without credentials: the realm list the
// login window loads before anyone is logged in (PVE answers it without authentication).
func anonymous(method string, t Target) bool {
	return method == http.MethodGet && strings.TrimSuffix(strings.TrimPrefix(t.Path, "/api2/"+t.Format), "/") == "/access/domains"
}

func (h *Handler) rewrite(pr *httputil.ProxyRequest) {
	st := stateOf(pr.In.Context())
	out := pr.Out
	// Scheme and host are chosen per attempt by the cluster client; the
	// path is the validated target only, the query passes unchanged.
	out.URL = &url.URL{Path: st.target.Path, RawPath: st.target.RawPath, RawQuery: pr.In.URL.RawQuery}
	out.Host = ""

	hdr := make(http.Header, len(forwardHeaders)+2)
	for _, k := range forwardHeaders {
		if v, ok := out.Header[textproto.CanonicalMIMEHeaderKey(k)]; ok {
			hdr[textproto.CanonicalMIMEHeaderKey(k)] = v
		}
	}
	if _, ok := hdr["User-Agent"]; !ok {
		hdr["User-Agent"] = []string{""} // do not add Go's default
	}
	if st.cred.Auth != nil {
		st.cred.Auth.Apply(hdr, pve.IsWrite(out.Method))
	}
	out.Header = hdr
}

func (h *Handler) modifyResponse(resp *http.Response) error {
	resp.Header.Del("Set-Cookie")
	// Headers only (the body passes unchanged): API answers are per user and must not be kept
	// by a shared cache (S3); whatever PVE serves runs sandboxed on the hub's origin (P7).
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("Content-Security-Policy", "sandbox")
	st := stateOf(resp.Request.Context())
	h.audit(resp.Request, resp.StatusCode)
	// A 401 from PVE is about this cluster's login, never the hub session: the answer carries a
	// hub error code so the browser logs out of this datacenter only.
	if resp.StatusCode == http.StatusUnauthorized && st != nil {
		if st.cred.Mode == cluster.ModeTicket {
			h.clusters.Invalidate(resp.Request.Context(), st.cred)
			replaceWithError(resp, formatOf(resp.Request.URL.EscapedPath()), cluster.ErrLoginRequired)
		} else {
			replaceWithError(resp, formatOf(resp.Request.URL.EscapedPath()), &httpx.Error{Status: http.StatusUnauthorized, Code: "pve_auth_failed", Message: "Proxmox VE refused the credentials"})
		}
	}
	return nil
}

// replaceWithError swaps a PVE response for a hub error (in PVE's format, see WriteError).
func replaceWithError(resp *http.Response, format string, e *httpx.Error) {
	hdr := http.Header{"Cache-Control": {"no-store"}, "Content-Type": {"application/json;charset=UTF-8"}}
	b, _ := json.Marshal(errorBody(format, e, hdr))
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.StatusCode = errorStatus(format, e)
	resp.Status = strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
	hdr.Set("Content-Length", strconv.Itoa(len(b)))
	resp.Header = hdr
}

func (h *Handler) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	h.audit(r, http.StatusBadGateway)
	if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
		return // client went away
	}
	if errors.Is(err, pve.ErrUnreachable) {
		writeErr(w, r, cluster.HTTPError(err))
		return
	}
	h.log.Warn("proxy error", "path", r.URL.Path, "err", err)
	writeErr(w, r, &httpx.Error{Status: http.StatusBadGateway, Code: "proxy_error", Message: "error talking to Proxmox VE"})
}

// roundTripper sends the request through the cluster client chosen in
// ServeHTTP (node failover, TLS pinning).
type roundTripper struct{}

func (roundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	st := stateOf(r.Context())
	if st == nil {
		return nil, errors.New("proxy: missing request state")
	}
	return st.client.RoundTrip(r)
}
