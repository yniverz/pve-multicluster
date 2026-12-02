// Package pvetest provides a minimal fake PVE node (an httptest TLS server)
// for hub tests: ticket login with optional TOTP, renewal, API tokens,
// CSRF checks, and a few read endpoints. It models only what the hub relies
// on; the full mock PVE lives in internal/mock.
package pvetest

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/pve"
)

// Request is a request the fake received.
type Request struct {
	Method string
	Path   string // raw (escaped) path
	Query  string
	Header http.Header
}

// Fake is a fake PVE node.
type Fake struct {
	Server *httptest.Server

	mu       sync.Mutex
	users    map[string]string // user@realm -> password
	totp     map[string]string // user@realm -> required TOTP code
	yubico   map[string]string // user@realm -> accepted Yubico OTP (optional second factor)
	tokens   map[string]string // token ID -> secret
	tickets  map[string]string // valid ticket -> user
	csrf     map[string]string // ticket -> CSRF token
	requests []Request
	mux      *http.ServeMux
	seq      atomic.Int64

	// Resources and Tasks are served at /cluster/resources and /cluster/tasks.
	Resources atomic.Value // json.RawMessage
	Tasks     atomic.Value // json.RawMessage
	// Version is served at /version.
	Version atomic.Value // json.RawMessage
}

// New starts a fake node. It is closed when the test ends.
func New(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{
		users:   map[string]string{"root@pam": "secret"},
		totp:    map[string]string{},
		yubico:  map[string]string{},
		tokens:  map[string]string{},
		tickets: map[string]string{},
		csrf:    map[string]string{},
		mux:     http.NewServeMux(),
	}
	f.Resources.Store(json.RawMessage(`[{"id":"node/pve1","type":"node","node":"pve1","status":"online"}]`))
	f.Tasks.Store(json.RawMessage(`[]`))
	f.Version.Store(json.RawMessage(`{"release":"9.1","version":"9.1.1","repoid":"0123abcd"}`))
	f.HandlePublic("POST /api2/json/access/ticket", f.handleTicket)
	f.HandlePublic("GET /api2/json/access/domains", func(w http.ResponseWriter, r *http.Request) {
		writeData(w, json.RawMessage(`[{"realm":"pam","type":"pam","comment":"Linux PAM"},{"realm":"pve","type":"pve"}]`))
	})
	f.Handle("GET /api2/json/version", func(w http.ResponseWriter, r *http.Request) {
		writeData(w, f.Version.Load())
	})
	f.Handle("GET /api2/json/cluster/resources", func(w http.ResponseWriter, r *http.Request) {
		writeData(w, f.Resources.Load())
	})
	f.Handle("GET /api2/json/access/permissions", func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Query().Get("path"); p != "" {
			writeData(w, map[string]any{p: map[string]int{}})
			return
		}
		writeData(w, json.RawMessage(`{"/":{"Sys.Audit":1},"/vms":{"VM.Allocate":1,"VM.Console":1},"/storage":{"Datastore.Audit":1}}`))
	})
	f.Handle("GET /api2/json/cluster/status", func(w http.ResponseWriter, r *http.Request) {
		writeData(w, json.RawMessage(`[{"type":"cluster","name":"lab","nodes":1,"quorate":1},{"type":"node","name":"pve1","local":1,"online":1}]`))
	})
	f.Handle("GET /api2/json/cluster/tasks", func(w http.ResponseWriter, r *http.Request) {
		writeData(w, f.Tasks.Load())
	})
	f.Server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Server.Close)
	return f
}

// Node returns the fake as a pinned hub node.
func (f *Fake) Node() pve.Node {
	return pve.Node{URL: f.URL(), Fingerprint: f.Fingerprint()}
}

// URL returns the canonical node URL.
func (f *Fake) URL() string {
	u, _ := url.Parse(f.Server.URL)
	return "https://" + u.Host
}

// Fingerprint returns the canonical SHA-256 fingerprint of the certificate.
func (f *Fake) Fingerprint() string {
	sum := sha256.Sum256(f.Server.Certificate().Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// CertPool returns a pool trusting the fake's certificate (for "system
// roots" mode in tests).
func (f *Fake) CertPool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(f.Server.Certificate())
	return p
}

// SetTOTP requires a second factor with the given code for user.
func (f *Fake) SetTOTP(user, code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.totp[user] = code
}

// SetYubico additionally accepts the Yubico OTP for user's second factor.
func (f *Fake) SetYubico(user, otp string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.yubico[user] = otp
}

// AddToken registers an API token.
func (f *Fake) AddToken(id, secret string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[id] = secret
}

// RemoveToken revokes an API token.
func (f *Fake) RemoveToken(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.tokens, id)
}

// InvalidateTickets makes every issued ticket invalid (as after expiry).
func (f *Fake) InvalidateTickets() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.tickets)
}

// Requests returns the requests received so far.
func (f *Fake) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.requests...)
}

// LastRequest returns the last request whose path has the given prefix.
func (f *Fake) LastRequest(pathPrefix string) (Request, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.requests) - 1; i >= 0; i-- {
		if strings.HasPrefix(f.requests[i].Path, pathPrefix) {
			return f.requests[i], true
		}
	}
	return Request{}, false
}

// Handle registers an authenticated handler.
func (f *Fake) Handle(pattern string, h http.HandlerFunc) {
	f.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if !f.authorized(r) {
			http.Error(w, `{"data":null}`, http.StatusUnauthorized)
			return
		}
		h(w, r)
	})
}

// HandlePublic registers a handler that needs no credential.
func (f *Fake) HandlePublic(pattern string, h http.HandlerFunc) {
	f.mux.HandleFunc(pattern, h)
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, Request{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Header: r.Header.Clone()})
	f.mu.Unlock()
	f.mux.ServeHTTP(w, r)
}

func (f *Fake) authorized(r *http.Request) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "PVEAPIToken=") {
		v := strings.TrimPrefix(a, "PVEAPIToken=")
		i := strings.LastIndex(v, "=")
		return i > 0 && f.tokens[v[:i]] != "" && f.tokens[v[:i]] == v[i+1:]
	}
	c, err := r.Cookie("PVEAuthCookie")
	if err != nil {
		return false
	}
	if _, ok := f.tickets[c.Value]; !ok {
		return false
	}
	if pve.IsWrite(r.Method) && r.Header.Get("CSRFPreventionToken") != f.csrf[c.Value] {
		return false
	}
	return true
}

func (f *Fake) newTicket(user string) (ticket, csrf string) {
	n := f.seq.Add(1)
	ticket = fmt.Sprintf("PVE:%s:%X::sig%d+/=", user, time.Now().Unix(), n)
	csrf = fmt.Sprintf("%X:csrf%d", time.Now().Unix(), n)
	f.tickets[ticket] = user
	f.csrf[ticket] = csrf
	return ticket, csrf
}

func (f *Fake) handleTicket(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	user, pass := r.PostForm.Get("username"), r.PostForm.Get("password")
	if realm := r.PostForm.Get("realm"); realm != "" && !strings.Contains(user, "@") {
		user += "@" + realm
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if ch := r.PostForm.Get("tfa-challenge"); ch != "" {
		want := f.totp[user]
		ok := pass == "totp:"+want || (f.yubico[user] != "" && pass == "yubico:"+f.yubico[user])
		if !strings.HasPrefix(ch, "PVE:!tfa!") || !strings.Contains(ch, url.PathEscape(user)) || !ok {
			authFailure(w)
			return
		}
		t, c := f.newTicket(user)
		writeData(w, loginAnswer(user, t, c))
		return
	}
	// Renewal: the password is a valid ticket of the same user.
	if owner, ok := f.tickets[pass]; ok && owner == user {
		t, c := f.newTicket(user)
		writeData(w, loginAnswer(user, t, c))
		return
	}
	if want, ok := f.users[user]; !ok || want != pass {
		authFailure(w)
		return
	}
	if _, ok := f.totp[user]; ok {
		challenge := fmt.Sprintf(`{"totp":true,"recovery":"available","user":%q}`, user)
		half := fmt.Sprintf("PVE:!tfa!%s:%X::halfsig", url.PathEscape(challenge), time.Now().Unix())
		writeData(w, map[string]any{"username": user, "ticket": half, "CSRFPreventionToken": "x", "NeedTFA": 1})
		return
	}
	t, c := f.newTicket(user)
	writeData(w, loginAnswer(user, t, c))
}

// loginAnswer is PVE's answer to a successful ticket login, with the capability summary and
// cluster name the stock UI keeps.
func loginAnswer(user, ticket, csrf string) map[string]any {
	return map[string]any{"username": user, "ticket": ticket, "CSRFPreventionToken": csrf, "clustername": "lab",
		"cap": map[string]any{"vms": map[string]int{"VM.Allocate": 1}, "dc": map[string]int{"Sys.Audit": 1}}}
}

func writeData(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": v})
}

// EnableOpenID serves OpenID realm logins for realm: auth-url answers with a
// provider URL carrying a fresh state, and login signs in user for the code
// "good-code" with that state and the same redirect URL.
func (f *Fake) EnableOpenID(realm, user string) {
	states := map[string]string{} // state -> redirect URL
	f.HandlePublic("POST /api2/json/access/openid/auth-url", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("realm") != realm {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "message": "wrong realm type (pam != openid)\n"})
			return
		}
		f.mu.Lock()
		state := fmt.Sprintf("st%d", f.seq.Add(1))
		states[state] = r.PostForm.Get("redirect-url")
		f.mu.Unlock()
		q := url.Values{"state": {state}, "redirect_uri": {r.PostForm.Get("redirect-url")}}
		writeData(w, "https://idp.example/authorize?"+q.Encode())
	})
	f.HandlePublic("POST /api2/json/access/openid/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		st := r.PostForm.Get("state")
		redirect, ok := states[st]
		delete(states, st)
		if !ok || redirect != r.PostForm.Get("redirect-url") || r.PostForm.Get("code") != "good-code" {
			authFailure(w)
			return
		}
		t, c := f.newTicket(user)
		writeData(w, loginAnswer(user, t, c))
	})
}

// authFailure answers as PVE refuses a login: 401 with the message in a JSON body.
func authFailure(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "message": "authentication failure\n"})
}
