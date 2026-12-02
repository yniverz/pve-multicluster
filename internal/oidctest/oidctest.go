// Package oidctest is a small OpenID Connect provider for development and
// tests: discovery, an authorization page that lists its users, the token
// endpoint (authorization code with PKCE S256), JWKS and userinfo. ID tokens
// are signed with RS256. Standard library only, so the mock binary can serve
// it too.
//
// It is a test double, not an identity provider: anyone who can reach it can
// sign in as any of its users.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// User is a person the provider can sign in.
type User struct {
	Subject           string
	PreferredUsername string
	Name              string
	Email             string
	Groups            []string
	// GroupsInUserinfo puts the groups only into the userinfo answer, not
	// the ID token (as some providers do).
	GroupsInUserinfo bool
}

// DefaultUsers are the users of the development provider.
var DefaultUsers = []User{
	{Subject: "u-ada", PreferredUsername: "ada", Name: "Ada Admin", Email: "ada@example.test", Groups: []string{"pvemc-admins", "pvemc-users"}},
	{Subject: "u-bob", PreferredUsername: "bob", Name: "Bob User", Email: "bob@example.test", Groups: []string{"pvemc-users"}},
	{Subject: "u-eve", PreferredUsername: "eve", Name: "Eve Outsider", Email: "eve@example.test"},
}

// Provider is the fake OpenID provider. Set Issuer to the URL it is served
// at before the first request.
type Provider struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Users        []User

	key *rsa.PrivateKey
	kid string

	mu     sync.Mutex
	codes  map[string]grant
	tokens map[string]string // access token → subject
	// Now is the clock for token lifetimes (tests).
	Now func() time.Time
}

type grant struct {
	user        User
	clientID    string
	redirectURI string
	nonce       string
	challenge   string
	expires     time.Time
}

// New returns a provider with a fresh signing key.
func New(clientID, clientSecret string, users []User) *Provider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &Provider{
		ClientID: clientID, ClientSecret: clientSecret, Users: users,
		key: key, kid: randomString(8), codes: map[string]grant{}, tokens: map[string]string{}, Now: time.Now,
	}
}

// ServeHTTP implements the provider's endpoints.
func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		p.discovery(w)
	case "/authorize":
		p.authorize(w, r)
	case "/approve":
		p.approve(w, r)
	case "/token":
		p.token(w, r)
	case "/jwks":
		p.jwks(w)
	case "/userinfo":
		p.userinfo(w, r)
	case "/favicon.ico":
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (p *Provider) discovery(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.Issuer,
		"authorization_endpoint":                p.Issuer + "/authorize",
		"token_endpoint":                        p.Issuer + "/token",
		"jwks_uri":                              p.Issuer + "/jwks",
		"userinfo_endpoint":                     p.Issuer + "/userinfo",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "groups"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
	})
}

// authorize checks the request and shows a page with one button per user
// and a Cancel button.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != p.ClientID {
		http.Error(w, "unknown client_id", http.StatusBadRequest)
		return
	}
	if q.Get("response_type") != "code" || !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		http.Error(w, "need response_type=code and scope openid", http.StatusBadRequest)
		return
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "PKCE S256 required", http.StatusBadRequest)
		return
	}
	if _, err := url.ParseRequestURI(q.Get("redirect_uri")); err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	hidden := ""
	for _, k := range []string{"redirect_uri", "state", "nonce", "code_challenge"} {
		hidden += fmt.Sprintf(`<input type="hidden" name="%s" value="%s">`, k, html.EscapeString(q.Get(k)))
	}
	var b strings.Builder
	b.WriteString(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
		`<title>Test identity provider</title></head><body><h1>Test identity provider</h1><p>Sign in as:</p>`)
	for _, u := range p.Users {
		fmt.Fprintf(&b, `<form method="post" action="/approve">%s<input type="hidden" name="sub" value="%s"><button type="submit">%s</button></form>`,
			hidden, html.EscapeString(u.Subject), html.EscapeString(u.Name))
	}
	fmt.Fprintf(&b, `<form method="post" action="/approve">%s<button type="submit" name="cancel" value="1">Cancel</button></form></body></html>`, hidden)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (p *Provider) approve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	back, err := url.Parse(r.PostForm.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	q := back.Query()
	q.Set("state", r.PostForm.Get("state"))
	if r.PostForm.Get("cancel") != "" {
		q.Set("error", "access_denied")
		q.Set("error_description", "The user cancelled the sign-in.")
	} else {
		u, ok := p.user(r.PostForm.Get("sub"))
		if !ok {
			http.Error(w, "unknown user", http.StatusBadRequest)
			return
		}
		code := randomString(24)
		p.mu.Lock()
		p.codes[code] = grant{user: u, clientID: p.ClientID, redirectURI: r.PostForm.Get("redirect_uri"),
			nonce: r.PostForm.Get("nonce"), challenge: r.PostForm.Get("code_challenge"), expires: p.Now().Add(time.Minute)}
		p.mu.Unlock()
		q.Set("code", code)
	}
	back.RawQuery = q.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	fail := func(code, desc string) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "error_description": desc})
	}
	if r.Method != http.MethodPost {
		fail("invalid_request", "POST only")
		return
	}
	_ = r.ParseForm()
	id, secret, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(p.ClientSecret)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		fail("unsupported_grant_type", "")
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	g, found := p.codes[code]
	delete(p.codes, code) // single use
	p.mu.Unlock()
	if !found || p.Now().After(g.expires) || g.redirectURI != r.PostForm.Get("redirect_uri") {
		fail("invalid_grant", "unknown, used or expired code")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		fail("invalid_grant", "PKCE verifier does not match")
		return
	}
	now := p.Now()
	claims := map[string]any{
		"iss": p.Issuer, "sub": g.user.Subject, "aud": p.ClientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"preferred_username": g.user.PreferredUsername, "name": g.user.Name, "email": g.user.Email,
	}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	if len(g.user.Groups) > 0 && !g.user.GroupsInUserinfo {
		claims["groups"] = g.user.Groups
	}
	idToken, err := p.sign(claims)
	if err != nil {
		fail("server_error", err.Error())
		return
	}
	access := randomString(24)
	p.mu.Lock()
	p.tokens[access] = g.user.Subject
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": idToken,
	})
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	sub, found := p.tokens[tok]
	p.mu.Unlock()
	u, known := p.user(sub)
	if tok == "" || !found || !known {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	out := map[string]any{"sub": u.Subject, "preferred_username": u.PreferredUsername, "name": u.Name, "email": u.Email}
	if len(u.Groups) > 0 {
		out["groups"] = u.Groups
	}
	writeJSON(w, http.StatusOK, out)
}

func (p *Provider) jwks(w http.ResponseWriter) {
	pub := p.key.PublicKey
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": p.kid,
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

func (p *Provider) sign(claims map[string]any) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": p.kid})
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(body)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + enc.EncodeToString(sig), nil
}

func (p *Provider) user(sub string) (User, bool) {
	for _, u := range p.Users {
		if u.Subject == sub {
			return u, true
		}
	}
	return User{}, false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
