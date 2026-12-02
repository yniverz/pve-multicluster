package pve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// LoginResult is the outcome of POST /access/ticket.
type LoginResult struct {
	Username string // canonical user ID as PVE returns it (user@realm)
	Ticket   Ticket
	// NeedTFA is set when PVE wants a second factor. Ticket.Ticket is then
	// the signed challenge (a half ticket), and Challenge the decoded
	// challenge object (keys such as totp, recovery, webauthn, yubico).
	NeedTFA   bool
	Challenge map[string]json.RawMessage
	// Cap is PVE's capability summary for the user (the "cap" object the stock UI keeps as
	// GuiCap), ClusterName the cluster's name ('' for a standalone node). Both are missing on a
	// half (second-factor) ticket.
	Cap         json.RawMessage
	ClusterName string
}

// flexBool decodes PVE booleans, which arrive as 0/1 or true/false.
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	switch strings.Trim(string(data), `"`) {
	case "1", "true":
		*b = true
	default:
		*b = false
	}
	return nil
}

type ticketResponse struct {
	Username    string          `json:"username"`
	Ticket      string          `json:"ticket"`
	CSRF        string          `json:"CSRFPreventionToken"`
	NeedTFA     flexBool        `json:"NeedTFA"`
	Cap         json.RawMessage `json:"cap"`
	ClusterName string          `json:"clustername"`
}

// Login performs the first step of a ticket login. realm may be empty if
// username already carries "@realm".
func (c *Client) Login(ctx context.Context, username, realm, password string) (*LoginResult, error) {
	form := url.Values{"username": {username}, "password": {password}}
	if realm != "" {
		form.Set("realm", realm)
	}
	return c.ticket(ctx, form)
}

// CompleteTFA answers a TFA challenge. response is "<type>:<value>", for
// example "totp:123456" or "recovery:abcd-...".
func (c *Client) CompleteTFA(ctx context.Context, username, challenge, response string) (*LoginResult, error) {
	res, err := c.ticket(ctx, url.Values{
		"username":      {username},
		"tfa-challenge": {challenge},
		"password":      {response},
	})
	if err != nil {
		return nil, err
	}
	if res.NeedTFA {
		return nil, errors.New("pve: second factor was not accepted")
	}
	return res, nil
}

// Renew exchanges a valid ticket for a fresh one.
func (c *Client) Renew(ctx context.Context, username, ticket string) (*LoginResult, error) {
	res, err := c.ticket(ctx, url.Values{"username": {username}, "password": {ticket}})
	if err != nil {
		return nil, err
	}
	if res.NeedTFA {
		return nil, errors.New("pve: renewal unexpectedly asked for a second factor")
	}
	return res, nil
}

func (c *Client) ticket(ctx context.Context, form url.Values) (*LoginResult, error) {
	var tr ticketResponse
	if err := c.Call(ctx, http.MethodPost, "/access/ticket", form, nil, &tr); err != nil {
		return nil, err
	}
	if tr.Ticket == "" {
		return nil, errors.New("pve: login response has no ticket")
	}
	res := &LoginResult{Username: tr.Username, Ticket: Ticket{Ticket: tr.Ticket, CSRF: tr.CSRF}, NeedTFA: bool(tr.NeedTFA),
		Cap: tr.Cap, ClusterName: tr.ClusterName}
	if res.NeedTFA || strings.Contains(tr.Ticket, "!tfa!") {
		ch, err := ParseTFAChallenge(tr.Ticket)
		if err != nil {
			return nil, err
		}
		res.NeedTFA = true
		res.Challenge = ch
	}
	if res.Username == "" {
		return nil, errors.New("pve: login response has no username")
	}
	return res, nil
}

// ParseTFAChallenge extracts the challenge object from a half ticket. The
// challenge is the (usually percent-encoded) JSON after "!tfa!", followed by
// the ticket's ":<time>::<signature>" trailer.
func ParseTFAChallenge(ticket string) (map[string]json.RawMessage, error) {
	i := strings.Index(ticket, "!tfa!")
	if i < 0 {
		return nil, errors.New("pve: TFA ticket has no challenge")
	}
	rest := ticket[i+len("!tfa!"):]
	if j := strings.LastIndex(rest, "::"); j >= 0 {
		rest = rest[:j]
	}
	candidates := []string{rest}
	if k := strings.LastIndex(rest, ":"); k >= 0 {
		candidates = append([]string{rest[:k]}, rest)
	}
	for _, cand := range candidates {
		if strings.Contains(cand, "%") {
			dec, err := url.PathUnescape(cand)
			if err != nil {
				continue
			}
			cand = dec
		}
		var m map[string]json.RawMessage
		dec := json.NewDecoder(bytes.NewReader([]byte(cand)))
		if err := dec.Decode(&m); err == nil && m != nil && !dec.More() {
			return m, nil
		}
	}
	return nil, errors.New("pve: cannot decode TFA challenge")
}

// OpenIDAuthURL asks PVE for the provider URL of an OpenID realm. redirect is
// where the provider sends the browser back (the hub's callback).
func (c *Client) OpenIDAuthURL(ctx context.Context, realm, redirect string) (string, error) {
	var u string
	if err := c.Call(ctx, http.MethodPost, "/access/openid/auth-url", url.Values{"realm": {realm}, "redirect-url": {redirect}}, nil, &u); err != nil {
		return "", err
	}
	if u == "" {
		return "", errors.New("pve: empty OpenID authorization URL")
	}
	return u, nil
}

// OpenIDLogin finishes an OpenID realm login with the provider's code and state.
func (c *Client) OpenIDLogin(ctx context.Context, code, state, redirect string) (*LoginResult, error) {
	var tr ticketResponse
	if err := c.Call(ctx, http.MethodPost, "/access/openid/login", url.Values{"code": {code}, "state": {state}, "redirect-url": {redirect}}, nil, &tr); err != nil {
		return nil, err
	}
	if tr.Ticket == "" || tr.Username == "" || strings.Contains(tr.Ticket, "!tfa!") {
		return nil, errors.New("pve: OpenID login response has no usable ticket")
	}
	return &LoginResult{Username: tr.Username, Ticket: Ticket{Ticket: tr.Ticket, CSRF: tr.CSRF}, Cap: tr.Cap, ClusterName: tr.ClusterName}, nil
}
