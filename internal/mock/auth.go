package mock

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	ticketLifetime    = 2 * time.Hour
	tfaTicketLifetime = 2 * time.Minute
	ticketClockSkew   = 5 * time.Minute
	tfaTicketMarker   = "!tfa!"
	mockTOTPCode      = "123456"
)

// principal is the authenticated caller of a request.
type principal struct {
	UserID    string // user@realm
	TokenName string // "" for a ticket login, otherwise the token id without user part
	Privsep   bool
	ViaCookie bool
}

// authID is the identity as PVE prints it in UPIDs and logs.
func (p *principal) authID() string {
	if p.TokenName != "" {
		return p.UserID + "!" + p.TokenName
	}
	return p.UserID
}

func (s *Server) sign(data string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func hexTime(t time.Time) string { return fmt.Sprintf("%08X", t.Unix()) }

func parseHexTime(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 16, 64)
	if err != nil || len(s) != 8 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

// makeTicket returns a ticket in PVE's layout: PVE:<userid>:<hex time>::<signature>.
func (s *Server) makeTicket(userid string, now time.Time) string {
	data := "PVE:" + userid + ":" + hexTime(now)
	return data + "::" + s.sign(data)
}

// makeTFATicket returns the half-authenticated ticket of the TFA challenge
// step. The visible user part is "!tfa!" plus the URL-encoded challenge; the
// signature additionally covers the user name so the challenge cannot be
// replayed for another account.
func (s *Server) makeTFATicket(userid, challenge string, now time.Time) string {
	data := "PVE:" + tfaTicketMarker + url.QueryEscape(challenge) + ":" + hexTime(now)
	return data + "::" + s.sign(data+"\x00"+userid)
}

// verifyTicket checks a full (non-TFA) ticket and returns its user.
func (s *Server) verifyTicket(ticket string, now time.Time) (string, bool) {
	i := strings.LastIndex(ticket, "::")
	if i < 0 {
		return "", false
	}
	data, sig := ticket[:i], ticket[i+2:]
	parts := strings.Split(data, ":")
	if len(parts) != 3 || parts[0] != "PVE" || strings.HasPrefix(parts[1], tfaTicketMarker) {
		return "", false
	}
	if !hmac.Equal([]byte(sig), []byte(s.sign(data))) {
		return "", false
	}
	issued, ok := parseHexTime(parts[2])
	if !ok || !ticketTimeValid(issued, now, ticketLifetime) {
		return "", false
	}
	return parts[1], true
}

func (s *Server) verifyTFATicket(ticket, userid string, now time.Time) bool {
	i := strings.LastIndex(ticket, "::")
	if i < 0 {
		return false
	}
	data, sig := ticket[:i], ticket[i+2:]
	parts := strings.Split(data, ":")
	if len(parts) != 3 || parts[0] != "PVE" || !strings.HasPrefix(parts[1], tfaTicketMarker) {
		return false
	}
	if !hmac.Equal([]byte(sig), []byte(s.sign(data+"\x00"+userid))) {
		return false
	}
	issued, ok := parseHexTime(parts[2])
	return ok && ticketTimeValid(issued, now, tfaTicketLifetime)
}

func ticketTimeValid(issued, now time.Time, life time.Duration) bool {
	age := now.Sub(issued)
	return age < life && age > -ticketClockSkew
}

func (s *Server) makeCSRF(userid string, now time.Time) string {
	ts := hexTime(now)
	return ts + ":" + strings.TrimRight(s.sign("CSRF:"+ts+":"+userid), "=")
}

func (s *Server) verifyCSRF(tok, userid string, now time.Time) bool {
	ts, sig, ok := strings.Cut(tok, ":")
	if !ok {
		return false
	}
	issued, ok := parseHexTime(ts)
	if !ok || !ticketTimeValid(issued, now, ticketLifetime) {
		return false
	}
	want := strings.TrimRight(s.sign("CSRF:"+ts+":"+userid), "=")
	return hmac.Equal([]byte(sig), []byte(want))
}

var errAuthFailed = &apiError{Status: http.StatusUnauthorized, Message: "authentication failure"}

// authenticate resolves the caller from an API token header or a ticket cookie.
func (s *Server) authenticate(r *http.Request, now time.Time) (*principal, *apiError) {
	if h := r.Header.Get("Authorization"); h != "" {
		rest, ok := strings.CutPrefix(h, "PVEAPIToken=")
		if !ok {
			rest, ok = strings.CutPrefix(h, "PVEAPIToken ")
		}
		if !ok {
			return nil, errAuthFailed
		}
		full, secret, ok := strings.Cut(strings.TrimSpace(rest), "=")
		if !ok {
			return nil, errAuthFailed
		}
		userid, tokname, ok := strings.Cut(full, "!")
		if !ok {
			return nil, errAuthFailed
		}
		u := s.st.users[userid]
		if u == nil || !s.userUsable(u, now) {
			return nil, errAuthFailed
		}
		tk := u.Tokens[tokname]
		if tk == nil || subtle.ConstantTimeCompare([]byte(tk.Secret), []byte(secret)) != 1 {
			return nil, errAuthFailed
		}
		if tk.Expire > 0 && now.Unix() > tk.Expire {
			return nil, errAuthFailed
		}
		return &principal{UserID: userid, TokenName: tokname, Privsep: tk.Privsep}, nil
	}
	ck, err := r.Cookie("PVEAuthCookie")
	if err != nil || ck.Value == "" {
		return nil, &apiError{Status: http.StatusUnauthorized, Message: "No ticket"}
	}
	// The cookie is usually URL-encoded; PathUnescape keeps a literal '+'
	// of an unencoded base64 signature intact.
	val, uerr := url.PathUnescape(ck.Value)
	if uerr != nil {
		val = ck.Value
	}
	userid, ok := s.verifyTicket(val, now)
	if !ok {
		return nil, &apiError{Status: http.StatusUnauthorized, Message: "invalid PVE ticket"}
	}
	u := s.st.users[userid]
	if u == nil || !s.userUsable(u, now) {
		return nil, errAuthFailed
	}
	return &principal{UserID: userid, ViaCookie: true}, nil
}

func (s *Server) userUsable(u *user, now time.Time) bool {
	return u.Enable && (u.Expire == 0 || now.Unix() < u.Expire)
}

// handleTicket implements POST /access/ticket: password login, the TFA
// challenge step, ticket renewal and privilege verification.
func handleTicket(c *ctx) (any, *apiError) {
	s := c.s
	now := s.clock.Now()
	username := c.str("username")
	if username == "" {
		return nil, paramErr1("username", "property is missing and it is not optional")
	}
	if !c.has("password") {
		return nil, paramErr1("password", "property is missing and it is not optional")
	}
	if realm := c.str("realm"); realm != "" && !strings.Contains(username, "@") {
		username += "@" + realm
	}
	password := c.str("password")
	u := s.st.users[username]

	// Second TFA step.
	if ch := c.str("tfa-challenge"); ch != "" {
		if u == nil || !s.userUsable(u, now) || !s.verifyTFATicket(ch, username, now) {
			return nil, errAuthFailed
		}
		if !s.checkTFAResponse(u, password, tfaTicketChallenge(ch)) {
			s.logf("tfa failure for %s", username)
			return nil, errAuthFailed
		}
		return s.loginResult(username, now), nil
	}

	// Ticket renewal or privilege verification.
	if strings.HasPrefix(password, "PVE:") {
		tu, ok := s.verifyTicket(password, now)
		if !ok || tu != username || u == nil || !s.userUsable(u, now) {
			return nil, errAuthFailed
		}
		if path := c.str("path"); path != "" || c.has("privs") {
			if path == "" || !c.has("privs") {
				return nil, paramErr1("path", "path and privs must be given together")
			}
			p := &principal{UserID: username}
			privs := splitList(c.str("privs"))
			if !s.canAll(p, path, privs...) {
				return nil, errAuthFailed
			}
			return map[string]any{"username": username}, nil
		}
		return s.loginResult(username, now), nil
	}

	if u == nil || !s.userUsable(u, now) || subtle.ConstantTimeCompare([]byte(u.Password), []byte(password)) != 1 {
		s.logf("authentication failure; rhost=%s user=%s msg=wrong credentials", c.r.RemoteAddr, username)
		return nil, errAuthFailed
	}
	if challenge := s.tfaChallenge(u); challenge != "" {
		if otp := c.str("otp"); otp != "" {
			if !s.checkTOTP(u, otp) {
				return nil, errAuthFailed
			}
			return s.loginResult(username, now), nil
		}
		return map[string]any{
			"username":            username,
			"ticket":              s.makeTFATicket(username, challenge, now),
			"CSRFPreventionToken": s.makeCSRF(username, now),
			"NeedTFA":             1,
		}, nil
	}
	return s.loginResult(username, now), nil
}

func (s *Server) loginResult(userid string, now time.Time) map[string]any {
	res := map[string]any{
		"username":            userid,
		"ticket":              s.makeTicket(userid, now),
		"CSRFPreventionToken": s.makeCSRF(userid, now),
		"cap":                 s.capabilities(&principal{UserID: userid}),
	}
	if s.st.clusterName != "" {
		res["clustername"] = s.st.clusterName
	}
	s.addLog(s.st.nodes[0].Name, userid, 6, "pvedaemon", fmt.Sprintf("successful auth for user '%s'", userid))
	return res
}

func splitList(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' })
	return f
}
