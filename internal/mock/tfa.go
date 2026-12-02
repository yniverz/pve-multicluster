package mock

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Two-factor entries, the login challenge and WebAuthn. Formats and error texts follow PVE 9.3.1
// (probed 2026-11-29); where none was observed the wording is the mock's own. TOTP accepts the
// fixed code 123456 or the current code of the entry's secret. WebAuthn signatures are not
// verified: the mock checks the challenge, the origin and the credential ID.

const (
	tfaTOTPLimit       = 5 // failed TOTP logins before the user is TOTP-locked
	webauthnRegTimeout = 5 * time.Minute
)

type tfaEntry struct {
	ID          string
	Type        string // totp | webauthn | recovery | yubico | u2f
	Description string
	Created     int64
	Enable      bool
	Secret      string   // totp: base32 secret
	CredID      string   // webauthn: base64url credential ID
	Keys        []string // recovery: the keys; "" once used
}

type webauthnPending struct {
	user        string
	description string
	expires     time.Time
}

func (e *tfaEntry) json() map[string]any {
	out := map[string]any{"id": e.ID, "type": e.Type, "created": e.Created}
	if e.Description != "" {
		out["description"] = e.Description
	}
	if !e.Enable {
		out["enable"] = 0
	}
	return out
}

func (u *user) tfaEntry(id string) *tfaEntry {
	for _, e := range u.TFA {
		if e.ID == id {
			return e
		}
	}
	return nil
}

func (u *user) enabledTFA(typ string) []*tfaEntry {
	var out []*tfaEntry
	for _, e := range u.TFA {
		if e.Enable && e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

// unusedRecovery lists the indices of the recovery keys not used yet.
func (u *user) unusedRecovery() []int {
	out := []int{}
	for _, e := range u.enabledTFA("recovery") {
		for i, k := range e.Keys {
			if k != "" {
				out = append(out, i)
			}
		}
	}
	return out
}

// webauthnConfig reads the cluster option webauthn (rp, origin, id); nil when not set.
func (s *Server) webauthnConfig() map[string]string {
	v, _ := s.st.options["webauthn"].(string)
	if v == "" {
		return nil
	}
	p := parseProp(v)
	out := map[string]string{}
	for _, k := range p.keys {
		out[k] = p.vals[k]
	}
	if out["origin"] == "" || out["id"] == "" {
		return nil
	}
	return out
}

// realmTFA returns the TFA type a realm enforces (oath, yubico) and its settings.
func (s *Server) realmTFA(userid string) (string, map[string]string) {
	r := s.st.realms[realmType(userid)]
	if r == nil || r.Props["tfa"] == "" {
		return "", nil
	}
	p := parseProp(r.Props["tfa"])
	out := map[string]string{}
	for _, k := range p.keys {
		out[k] = p.vals[k]
	}
	return out["type"], out
}

func randomB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// tfaChallenge is the JSON challenge of a login that needs a second factor, or "".
func (s *Server) tfaChallenge(u *user) string {
	ch := map[string]any{}
	if len(u.enabledTFA("totp")) > 0 {
		ch["totp"] = true
	}
	if rec := u.unusedRecovery(); len(rec) > 0 {
		ch["recovery"] = rec
	}
	if cfg := s.webauthnConfig(); cfg != nil {
		var allow []map[string]any
		for _, e := range u.enabledTFA("webauthn") {
			allow = append(allow, map[string]any{"type": "public-key", "id": e.CredID})
		}
		if len(allow) > 0 {
			ch["webauthn"] = map[string]any{"publicKey": map[string]any{
				"challenge": randomB64(32), "timeout": 300000, "rpId": cfg["id"],
				"allowCredentials": allow, "userVerification": "discouraged", "hints": []string{"securitykey"},
			}}
		}
	}
	if typ, _ := s.realmTFA(u.ID); typ == "yubico" && u.Keys != "" {
		ch["yubico"] = true
	}
	if len(ch) == 0 {
		return ""
	}
	b, _ := json.Marshal(ch)
	return string(b)
}

// tfaTicketChallenge decodes the challenge JSON from a half ticket.
func tfaTicketChallenge(ticket string) map[string]json.RawMessage {
	i := strings.Index(ticket, tfaTicketMarker)
	if i < 0 {
		return nil
	}
	rest := ticket[i+len(tfaTicketMarker):]
	if j := strings.Index(rest, ":"); j >= 0 {
		rest = rest[:j]
	}
	dec, err := url.QueryUnescape(rest)
	if err != nil {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(dec), &m) != nil {
		return nil
	}
	return m
}

// totpCode is the RFC 6238 code (SHA-1, 6 digits, 30 s) of a base32 secret at t.
func totpCode(secret string, t time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/30))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:o+4])&0x7fffffff)%1000000)
}

func totpMatches(secret, code string, now time.Time) bool {
	if code == mockTOTPCode {
		return true
	}
	for _, d := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		if c := totpCode(secret, now.Add(d)); c != "" && c == code {
			return true
		}
	}
	return false
}

// checkTOTP checks a login TOTP code and counts failures towards the TOTP lock.
func (s *Server) checkTOTP(u *user, code string) bool {
	if u.TOTPLocked {
		return false
	}
	for _, e := range u.enabledTFA("totp") {
		if totpMatches(e.Secret, code, s.clock.Now()) {
			u.TOTPFails = 0
			return true
		}
	}
	u.TOTPFails++
	if u.TOTPFails >= tfaTOTPLimit {
		u.TOTPLocked = true
	}
	return false
}

// checkTFAResponse checks "<type>:<value>" against the user's entries and the login challenge.
func (s *Server) checkTFAResponse(u *user, resp string, ch map[string]json.RawMessage) bool {
	if u.TFALockedUntil > s.clock.Now().Unix() {
		return false
	}
	kind, val, ok := strings.Cut(resp, ":")
	if !ok {
		return false
	}
	switch kind {
	case "totp":
		return s.checkTOTP(u, val)
	case "recovery":
		val = strings.TrimSpace(strings.ToLower(val))
		for _, e := range u.enabledTFA("recovery") {
			for i, k := range e.Keys {
				if k != "" && k == val {
					e.Keys[i] = ""
					return true
				}
			}
		}
	case "yubico":
		typ, _ := s.realmTFA(u.ID)
		if typ != "yubico" || len(val) < 32 {
			return false
		}
		for _, k := range splitList(u.Keys) {
			if strings.HasPrefix(val, k) {
				return true
			}
		}
	case "webauthn":
		return s.checkWebAuthnLogin(u, val, ch)
	}
	return false
}

type webauthnResponse struct {
	ID        string `json:"id"`
	RawID     string `json:"rawId"`
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Response  struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
	} `json:"response"`
}

func unB64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	return base64.RawURLEncoding.DecodeString(s)
}

// clientData decodes and checks clientDataJSON: type, challenge and origin.
func (s *Server) clientData(raw, typ, challenge string) (originOK, ok bool) {
	b, err := unB64(raw)
	if err != nil {
		return false, false
	}
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if json.Unmarshal(b, &cd) != nil || cd.Type != typ {
		return false, false
	}
	got, err1 := unB64(cd.Challenge)
	want, err2 := unB64(challenge)
	if err1 != nil || err2 != nil || string(got) != string(want) {
		return false, false
	}
	cfg := s.webauthnConfig()
	return cfg != nil && cd.Origin == cfg["origin"], true
}

func (s *Server) checkWebAuthnLogin(u *user, val string, ch map[string]json.RawMessage) bool {
	var want struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if ch == nil || json.Unmarshal(ch["webauthn"], &want) != nil || want.PublicKey.Challenge == "" {
		return false
	}
	var r webauthnResponse
	if json.Unmarshal([]byte(val), &r) != nil {
		return false
	}
	if r.Challenge == "" {
		s.logf("error in 2nd factor authentication for user '%s': missing challenge data in response", u.ID)
		return false
	}
	if r.Challenge != want.PublicKey.Challenge || r.Response.Signature == "" || r.Response.AuthenticatorData == "" {
		return false
	}
	originOK, ok := s.clientData(r.Response.ClientDataJSON, "webauthn.get", want.PublicKey.Challenge)
	if !ok || !originOK {
		return false
	}
	for _, e := range u.enabledTFA("webauthn") {
		if e.CredID == strings.TrimRight(r.ID, "=") {
			return true
		}
	}
	return false
}

// --- endpoints ---

func (c *ctx) seesTFAOf(userid string) bool {
	return userid == c.who.UserID || c.s.canAny(c.who, "/access/users", "User.Modify", "Sys.Audit")
}

// tfaTarget resolves {userid} for TFA changes: tickets only, self or User.Modify, and the
// acting user's password (root@pam may leave it out; the mock's assumption, not observed).
func (c *ctx) tfaTarget(write bool) (*user, *apiError) {
	id := c.vars["userid"]
	if write {
		if err := c.requireTicket(c.path); err != nil {
			return nil, err
		}
	}
	u := c.s.st.users[id]
	if u == nil {
		return nil, internalErr("no such user ('%s')\n", id)
	}
	if write {
		if id != c.who.UserID && !c.userGroupsAllowed(u.Groups...) {
			return nil, permErr("/access/groups", "User.Modify")
		}
		if c.who.UserID != "root@pam" || c.has("password") {
			if err := c.confirmPassword("password"); err != nil {
				return nil, err
			}
		}
	} else if !c.seesTFAOf(id) {
		return nil, permErr("/access/users", "User.Modify", "Sys.Audit")
	}
	return u, nil
}

func tfaEntriesJSON(u *user) []map[string]any {
	out := []map[string]any{}
	for _, e := range u.TFA {
		out = append(out, e.json())
	}
	return out
}

func handleTFAList(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	for _, id := range sortedKeys(c.s.st.users) {
		u := c.s.st.users[id]
		if !c.seesTFAOf(id) || len(u.TFA) == 0 && !u.TOTPLocked && u.TFALockedUntil == 0 {
			continue
		}
		e := map[string]any{"userid": id, "entries": tfaEntriesJSON(u)}
		if u.TOTPLocked {
			e["totp-locked"] = true
		}
		if u.TFALockedUntil > c.s.clock.Now().Unix() {
			e["tfa-locked-until"] = u.TFALockedUntil
		}
		out = append(out, e)
	}
	return out, nil
}

func handleTFAUser(c *ctx) (any, *apiError) {
	u, err := c.tfaTarget(false)
	if err != nil {
		return nil, err
	}
	return tfaEntriesJSON(u), nil
}

func handleTFAEntryGet(c *ctx) (any, *apiError) {
	u, err := c.tfaTarget(false)
	if err != nil {
		return nil, err
	}
	e := u.tfaEntry(c.vars["id"])
	if e == nil {
		return nil, internalErr("no such tfa entry '%s'\n", c.vars["id"])
	}
	return e.json(), nil
}

func handleTFACreate(c *ctx) (any, *apiError) {
	u, err := c.tfaTarget(true)
	if err != nil {
		return nil, err
	}
	typ := c.str("type")
	desc := c.str("description")
	now := c.s.clock.Now()
	needDesc := func() *apiError {
		if desc == "" {
			return internalErr("'description' is required for new entries\n")
		}
		return nil
	}
	switch typ {
	case "totp":
		if err := needDesc(); err != nil {
			return nil, err
		}
		uri, perr := url.Parse(c.str("totp"))
		if perr != nil || uri.Scheme != "otpauth" || uri.Host != "totp" || uri.Query().Get("secret") == "" {
			return nil, internalErr("failed to parse totp URI\n")
		}
		secret := uri.Query().Get("secret")
		if !totpMatches(secret, c.str("value"), now) {
			return nil, internalErr("failed to verify TOTP challenge\n")
		}
		e := &tfaEntry{ID: newUUID(), Type: "totp", Description: desc, Created: now.Unix(), Enable: true, Secret: secret}
		u.TFA = append(u.TFA, e)
		return map[string]any{"id": e.ID}, nil
	case "recovery":
		if u.tfaEntry("recovery") != nil {
			return nil, internalErr("user already has recovery keys\n")
		}
		keys := make([]string, 10)
		for i := range keys {
			b := make([]byte, 8)
			_, _ = rand.Read(b)
			h := hex.EncodeToString(b)
			keys[i] = h[:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:]
		}
		u.TFA = append(u.TFA, &tfaEntry{ID: "recovery", Type: "recovery", Created: now.Unix(), Enable: true, Keys: append([]string{}, keys...)})
		return map[string]any{"id": "recovery", "recovery": keys}, nil
	case "webauthn":
		cfg := c.s.webauthnConfig()
		if cfg == nil {
			return nil, internalErr("no webauthn configuration available\n")
		}
		if err := needDesc(); err != nil {
			return nil, err
		}
		if !c.has("value") {
			challenge := randomB64(32)
			c.s.st.webauthnReg[challenge] = &webauthnPending{user: u.ID, description: desc, expires: now.Add(webauthnRegTimeout)}
			var exclude []map[string]any
			for _, e := range u.enabledTFA("webauthn") {
				exclude = append(exclude, map[string]any{"type": "public-key", "id": e.CredID})
			}
			if exclude == nil {
				exclude = []map[string]any{}
			}
			rp := cfg["rp"]
			if rp == "" {
				rp = cfg["id"]
			}
			opts, _ := json.Marshal(map[string]any{"publicKey": map[string]any{
				"rp":        map[string]any{"name": rp, "id": cfg["id"]},
				"user":      map[string]any{"id": randomB64(16), "name": u.ID, "displayName": u.ID},
				"challenge": challenge,
				"pubKeyCredParams": []map[string]any{
					{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257},
				},
				"timeout": 300000, "excludeCredentials": exclude,
				"authenticatorSelection": map[string]any{"residentKey": "discouraged", "requireResidentKey": false, "userVerification": "discouraged"},
				"hints":                  []string{"securitykey"}, "attestation": "none",
			}})
			return map[string]any{"challenge": string(opts), "id": nil}, nil
		}
		challenge := c.str("challenge")
		p := c.s.st.webauthnReg[challenge]
		delete(c.s.st.webauthnReg, challenge)
		if p == nil || p.user != u.ID || now.After(p.expires) {
			return nil, internalErr("no such challenge\n")
		}
		var r webauthnResponse
		if json.Unmarshal([]byte(c.str("value")), &r) != nil || r.Response.AttestationObject == "" {
			return nil, internalErr("failed to parse webauthn response\n")
		}
		originOK, ok := c.s.clientData(r.Response.ClientDataJSON, "webauthn.create", challenge)
		if !ok {
			return nil, internalErr("webauthn challenge mismatch\n")
		}
		if !originOK {
			return nil, internalErr("The clients relying party origin does not match our servers information\n")
		}
		e := &tfaEntry{ID: newUUID(), Type: "webauthn", Description: desc, Created: now.Unix(), Enable: true, CredID: strings.TrimRight(r.ID, "=")}
		u.TFA = append(u.TFA, e)
		return map[string]any{"id": e.ID}, nil
	case "yubico":
		if typ, _ := c.s.realmTFA(u.ID); typ != "yubico" {
			return nil, internalErr("no yubico otp configuration available for realm %s\n", realmType(u.ID))
		}
		return nil, internalErr("yubico entries are configured through the user's key IDs\n")
	case "u2f":
		return nil, internalErr("u2f registration is not supported\n")
	}
	return nil, paramErr1("type", "value '"+typ+"' does not have a value in the enumeration 'totp, u2f, webauthn, recovery, yubico'")
}

func handleTFAEntryUpdate(c *ctx) (any, *apiError) {
	u, err := c.tfaTarget(true)
	if err != nil {
		return nil, err
	}
	e := u.tfaEntry(c.vars["id"])
	if e == nil || e.Type == "recovery" { // 9.3.1 refuses to edit the recovery entry
		return nil, internalErr("no such entry\n")
	}
	if c.has("description") {
		e.Description = c.str("description")
	}
	if c.has("enable") {
		en, berr := c.boolParam("enable")
		if berr != nil {
			return nil, berr
		}
		e.Enable = en
	}
	return nil, nil
}

func handleTFAEntryDelete(c *ctx) (any, *apiError) {
	if c.r.ContentLength > 0 {
		return nil, errf(http.StatusNotImplemented, "Unexpected content for method 'DELETE'")
	}
	u, err := c.tfaTarget(true)
	if err != nil {
		return nil, err
	}
	for i, e := range u.TFA {
		if e.ID == c.vars["id"] {
			u.TFA = append(u.TFA[:i:i], u.TFA[i+1:]...)
			return nil, nil
		}
	}
	return nil, internalErr("no such tfa entry '%s'\n", c.vars["id"])
}

// handleUserTFAInfo: GET /access/users/{userid}/tfa. 9.3.1 answers {"user":"oath"} for TOTP and
// {"user":"incompatible"} for other entry types.
func handleUserTFAInfo(c *ctx) (any, *apiError) {
	u, err := c.tfaTarget(false)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if typ, _ := c.s.realmTFA(u.ID); typ != "" {
		out["realm"] = typ
	}
	multiple, _ := c.boolParam("multiple")
	if multiple {
		types := []string{}
		for _, e := range u.TFA {
			types = append(types, e.Type)
		}
		out["user"] = types
		return out, nil
	}
	kind := ""
	for _, e := range u.TFA {
		switch e.Type {
		case "totp":
			if kind == "" {
				kind = "oath"
			}
		case "recovery":
		default:
			kind = "incompatible"
		}
	}
	if kind != "" {
		out["user"] = kind
	}
	return out, nil
}

func handleUnlockTFA(c *ctx) (any, *apiError) {
	u, err := c.targetUser()
	if err != nil {
		return nil, err
	}
	if !c.userGroupsAllowed(u.Groups...) {
		return nil, permErr("/access/groups", "User.Modify")
	}
	if len(u.TFA) == 0 {
		return nil, internalErr("no such user\n")
	}
	was := u.TOTPLocked || u.TFALockedUntil > c.s.clock.Now().Unix()
	u.TOTPLocked, u.TOTPFails, u.TFALockedUntil = false, 0, 0
	return boolInt(was), nil
}
