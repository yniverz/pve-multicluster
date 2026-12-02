package pve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxResponseBytes bounds responses the hub itself decodes (not proxied
// ones). /cluster/resources of a very large cluster is a few MB.
const maxResponseBytes = 64 << 20

// Auth adds a credential to an outgoing PVE request.
type Auth interface {
	// Apply sets the credential headers. write is true for methods other
	// than GET/HEAD, which need the CSRF token in ticket mode.
	Apply(h http.Header, write bool)
}

// Ticket is a PVE ticket credential.
type Ticket struct {
	Ticket string `json:"ticket"`
	CSRF   string `json:"csrf"`
}

// Apply implements Auth.
func (t Ticket) Apply(h http.Header, write bool) {
	h.Set("Cookie", "PVEAuthCookie="+t.Ticket)
	if write {
		h.Set("CSRFPreventionToken", t.CSRF)
	}
}

// Token is a PVE API token credential ("user@realm!name" and its secret).
type Token struct {
	ID     string `json:"tokenId"`
	Secret string `json:"secret"`
}

// Apply implements Auth.
func (t Token) Apply(h http.Header, _ bool) {
	h.Set("Authorization", "PVEAPIToken="+t.ID+"="+t.Secret)
}

// IsWrite reports whether a method changes state (needs CSRFPreventionToken).
func IsWrite(method string) bool {
	return method != http.MethodGet && method != http.MethodHead
}

// APIError is a non-2xx answer from PVE.
type APIError struct {
	Status  int
	Message string            // PVE puts the message in the status line
	Errors  map[string]string // per-field errors, if any
}

func (e *APIError) Error() string {
	return fmt.Sprintf("pve: %d %s", e.Status, e.Message)
}

// Call performs an API request against /api2/json{path} and decodes the
// "data" member of the answer into out (if out is non-nil). form is sent
// URL-encoded for writes and as the query for reads. auth may be nil.
func (c *Client) Call(ctx context.Context, method, path string, form url.Values, auth Auth, out any) error {
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("pve: path %q must start with /", path)
	}
	u := &url.URL{Path: "/api2/json" + path}
	var body io.Reader
	if IsWrite(method) {
		body = strings.NewReader(form.Encode())
	} else if len(form) > 0 {
		u.RawQuery = form.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Accept", "application/json")
	if auth != nil {
		auth.Apply(req.Header, IsWrite(method))
	}
	resp, err := c.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponseBytes {
		return errors.New("pve: response too large")
	}
	var env struct {
		Data    json.RawMessage   `json:"data"`
		Errors  map[string]string `json:"errors"`
		Message string            `json:"message"`
	}
	_ = json.Unmarshal(raw, &env)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// PVE puts the message in the status line and the body; the body's is not cut short.
		msg := strings.TrimSpace(env.Message)
		if msg == "" {
			msg = strings.TrimSpace(strings.TrimPrefix(resp.Status, fmt.Sprint(resp.StatusCode)))
		}
		return &APIError{Status: resp.StatusCode, Message: msg, Errors: env.Errors}
	}
	if out == nil {
		return nil
	}
	if len(env.Data) == 0 {
		return errors.New("pve: response has no data member")
	}
	return json.Unmarshal(env.Data, out)
}

// Version returns the raw data of GET /version.
func (c *Client) Version(ctx context.Context, auth Auth) (json.RawMessage, error) {
	var v json.RawMessage
	if err := c.Call(ctx, http.MethodGet, "/version", nil, auth, &v); err != nil {
		return nil, err
	}
	return v, nil
}
