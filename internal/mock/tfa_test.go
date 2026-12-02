package mock

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func form(kv ...string) url.Values {
	out := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		out.Set(kv[i], kv[i+1])
	}
	return out
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func clientDataJSON(typ, challenge, origin string) string {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin})
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestTFAEntries(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	tok := &auth{token: "root@pam!ci=" + CITokenSecret}
	e.mustOK(e.do("POST", "/access/users", root, form("userid", "tess@pve", "password", "tesspass1")))
	tess := e.login("tess@pve", "tesspass1")
	path := "/access/tfa/tess@pve"

	// tokens refused, password required and checked, description required
	if r := e.do("POST", path, tok, form("type", "recovery")); r.code != 403 {
		t.Fatalf("token: %s", r.raw)
	}
	if r := e.do("POST", path, tess, form("type", "recovery")); r.code != 400 || !strings.Contains(r.raw, "password is required") {
		t.Fatalf("no password: %s", r.raw)
	}
	if r := e.do("POST", path, tess, form("type", "recovery", "password", "nope")); r.code != 500 || !strings.Contains(r.raw, "invalid credentials") {
		t.Fatalf("wrong password: %s", r.raw)
	}
	uri := "otpauth://totp/PVE:tess@pve?secret=" + AliceTOTPSecret + "&issuer=Proxmox%20VE"
	if r := e.do("POST", path, tess, form("type", "totp", "totp", uri, "value", "123456", "password", "tesspass1")); !strings.Contains(r.raw, "'description' is required") {
		t.Fatalf("no description: %s", r.raw)
	}
	if r := e.do("POST", path, tess, form("type", "totp", "totp", uri, "value", "000000", "password", "tesspass1", "description", "x")); !strings.Contains(r.raw, "failed to verify TOTP challenge") {
		t.Fatalf("bad code: %s", r.raw)
	}
	code := totpCode(AliceTOTPSecret, e.clock.Now())
	id := e.mustOK(e.do("POST", path, tess, form("type", "totp", "totp", uri, "value", code, "password", "tesspass1", "description", "phone"))).dataMap(t)["id"].(string)

	// recovery keys once
	rec := e.mustOK(e.do("POST", path, tess, form("type", "recovery", "password", "tesspass1"))).dataMap(t)
	keys := rec["recovery"].([]any)
	if len(keys) != 10 || rec["id"] != "recovery" {
		t.Fatalf("recovery: %v", rec)
	}
	if r := e.do("POST", path, tess, form("type", "recovery", "password", "tesspass1")); !strings.Contains(r.raw, "already has recovery keys") {
		t.Fatalf("second set: %s", r.raw)
	}

	// listing: own, all (token too), info, user list marker
	if l := e.mustOK(e.do("GET", path, tess, nil)).dataList(t); len(l) != 2 {
		t.Fatalf("own list: %v", l)
	}
	all := e.mustOK(e.do("GET", "/access/tfa", tok, nil)).dataList(t)
	if len(all) != 2 || all[1]["userid"] != "tess@pve" { // alice, tess
		t.Fatalf("all: %v", all)
	}
	if d := e.mustOK(e.do("GET", "/access/users/tess@pve/tfa", tok, nil)).dataMap(t); d["user"] != "oath" {
		t.Fatalf("info: %v", d)
	}
	for _, u := range e.mustOK(e.do("GET", "/access/users", tok, nil)).dataList(t) {
		if u["userid"] == "tess@pve" && u["keys"] != "x" {
			t.Fatalf("keys marker: %v", u)
		}
	}

	// edit and delete need the password; delete takes no body
	if r := e.do("PUT", path+"/"+id, tess, form("description", "x")); r.code != 400 {
		t.Fatalf("edit without password: %s", r.raw)
	}
	e.mustOK(e.do("PUT", path+"/"+id, tess, form("description", "renamed", "enable", "0", "password", "tesspass1")))
	if g := e.mustOK(e.do("GET", path+"/"+id, tess, nil)).dataMap(t); g["description"] != "renamed" || g["enable"] != float64(0) {
		t.Fatalf("edited: %v", g)
	}
	e.mustOK(e.do("PUT", path+"/"+id, tess, form("enable", "1", "password", "tesspass1")))

	// login: challenge lists unused recovery indices; a recovery key works once
	r := e.mustOK(e.do("POST", "/access/ticket", nil, form("username", "tess@pve", "password", "tesspass1")))
	half := r.dataMap(t)["ticket"].(string)
	ch := tfaTicketChallenge(half)
	if string(ch["totp"]) != "true" || string(ch["recovery"]) != "[0,1,2,3,4,5,6,7,8,9]" {
		t.Fatalf("challenge: %v", ch)
	}
	e.mustOK(e.do("POST", "/access/ticket", nil, form("username", "tess@pve", "tfa-challenge", half, "password", "recovery:"+keys[4].(string))))
	half = e.mustOK(e.do("POST", "/access/ticket", nil, form("username", "tess@pve", "password", "tesspass1"))).dataMap(t)["ticket"].(string)
	if r := e.do("POST", "/access/ticket", nil, form("username", "tess@pve", "tfa-challenge", half, "password", "recovery:"+keys[4].(string))); r.code != 401 {
		t.Fatalf("used key accepted: %s", r.raw)
	}
	if !strings.Contains(string(tfaTicketChallenge(half)["recovery"]), "[0,1,2,3,5,") {
		t.Fatalf("used index listed: %s", tfaTicketChallenge(half)["recovery"])
	}

	// TOTP lock after repeated failures, unlocked by an admin
	for i := 0; i < tfaTOTPLimit; i++ {
		e.do("POST", "/access/ticket", nil, form("username", "tess@pve", "tfa-challenge", half, "password", "totp:000000"))
	}
	if r := e.do("POST", "/access/ticket", nil, form("username", "tess@pve", "tfa-challenge", half, "password", "totp:123456")); r.code != 401 {
		t.Fatalf("locked user passed: %s", r.raw)
	}
	all = e.mustOK(e.do("GET", "/access/tfa", tok, nil)).dataList(t)
	if all[1]["totp-locked"] != true {
		t.Fatalf("lock not listed: %v", all[1])
	}
	if d := e.mustOK(e.do("PUT", "/access/users/tess@pve/unlock-tfa", tok, nil)); d.data() != float64(1) {
		t.Fatalf("unlock: %s", d.raw)
	}
	e.mustOK(e.do("POST", "/access/ticket", nil, form("username", "tess@pve", "tfa-challenge", half, "password", "totp:123456")))

	// delete
	req, _ := http.NewRequest("DELETE", e.hs.URL+"/api2/json"+path+"/"+id, strings.NewReader("password=tesspass1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("CSRFPreventionToken", tess.csrf)
	req.AddCookie(&http.Cookie{Name: "PVEAuthCookie", Value: tess.ticket})
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 501 {
		t.Fatalf("DELETE with body: %v %v", err, res.Status)
	}
	e.mustOK(e.do("DELETE", path+"/"+id, tess, form("password", "tesspass1")))
	if l := e.mustOK(e.do("GET", path, tess, nil)).dataList(t); len(l) != 1 {
		t.Fatalf("after delete: %v", l)
	}
}

func TestWebAuthn(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	e.mustOK(e.do("POST", "/access/users", root, form("userid", "wes@pve", "password", "wespass12")))
	wes := e.login("wes@pve", "wespass12")
	path := "/access/tfa/wes@pve"
	if r := e.do("POST", path, wes, form("type", "webauthn", "description", "key", "password", "wespass12")); !strings.Contains(r.raw, "no webauthn configuration available") {
		t.Fatalf("no config: %s", r.raw)
	}
	origin := "https://hub.example"
	e.mustOK(e.do("PUT", "/cluster/options", root, form("webauthn", "rp=Hub,origin="+origin+",id=hub.example")))

	register := func(o string) resp {
		r := e.mustOK(e.do("POST", path, wes, form("type", "webauthn", "description", "key", "password", "wespass12")))
		var opts struct {
			PublicKey struct {
				Challenge string              `json:"challenge"`
				Rp        struct{ ID string } `json:"rp"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal([]byte(r.dataMap(t)["challenge"].(string)), &opts); err != nil || opts.PublicKey.Rp.ID != "hub.example" {
			t.Fatalf("registration options: %v %s", err, r.raw)
		}
		val, _ := json.Marshal(map[string]any{"id": "Y3JlZDE", "rawId": "Y3JlZDE", "type": "public-key",
			"response": map[string]any{"attestationObject": b64url("att"), "clientDataJSON": clientDataJSON("webauthn.create", opts.PublicKey.Challenge, o)}})
		return e.do("POST", path, wes, form("type", "webauthn", "description", "key", "password", "wespass12",
			"challenge", opts.PublicKey.Challenge, "value", string(val)))
	}
	if r := register("https://evil.example"); !strings.Contains(r.raw, "relying party origin does not match") {
		t.Fatalf("wrong origin: %s", r.raw)
	}
	e.mustOK(register(origin))
	if d := e.mustOK(e.do("GET", "/access/users/wes@pve/tfa", root, nil)).dataMap(t); d["user"] != "incompatible" {
		t.Fatalf("info: %v", d)
	}

	login := func(withChallenge bool, o string) int {
		r := e.mustOK(e.do("POST", "/access/ticket", nil, form("username", "wes@pve", "password", "wespass12")))
		half := r.dataMap(t)["ticket"].(string)
		var ch struct {
			Webauthn struct {
				PublicKey struct {
					Challenge        string              `json:"challenge"`
					RpID             string              `json:"rpId"`
					AllowCredentials []map[string]string `json:"allowCredentials"`
				} `json:"publicKey"`
			} `json:"webauthn"`
		}
		raw, _ := json.Marshal(tfaTicketChallenge(half))
		_ = json.Unmarshal(raw, &ch)
		pk := ch.Webauthn.PublicKey
		if pk.RpID != "hub.example" || len(pk.AllowCredentials) != 1 || pk.AllowCredentials[0]["id"] != "Y3JlZDE" {
			t.Fatalf("login challenge: %s", raw)
		}
		a := map[string]any{"id": "Y3JlZDE", "rawId": "Y3JlZDE", "type": "public-key",
			"response": map[string]any{"authenticatorData": b64url("ad"), "signature": b64url("sig"), "clientDataJSON": clientDataJSON("webauthn.get", pk.Challenge, o)}}
		if withChallenge {
			a["challenge"] = pk.Challenge
		}
		val, _ := json.Marshal(a)
		return e.do("POST", "/access/ticket", nil, form("username", "wes@pve", "tfa-challenge", half, "password", "webauthn:"+string(val))).code
	}
	if c := login(false, origin); c != 401 {
		t.Fatalf("missing challenge accepted: %d", c)
	}
	if c := login(true, "https://evil.example"); c != 401 {
		t.Fatalf("wrong origin accepted: %d", c)
	}
	if c := login(true, origin); c != 200 {
		t.Fatalf("webauthn login: %d", c)
	}
	// pending registrations expire
	r := e.mustOK(e.do("POST", path, wes, form("type", "webauthn", "description", "k2", "password", "wespass12")))
	var opts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.Unmarshal([]byte(r.dataMap(t)["challenge"].(string)), &opts)
	e.clock.Advance(6 * time.Minute)
	val, _ := json.Marshal(map[string]any{"id": "Y3JlZDI", "type": "public-key",
		"response": map[string]any{"attestationObject": b64url("att"), "clientDataJSON": clientDataJSON("webauthn.create", opts.PublicKey.Challenge, origin)}})
	if r := e.do("POST", path, wes, form("type", "webauthn", "description", "k2", "password", "wespass12", "challenge", opts.PublicKey.Challenge, "value", string(val))); !strings.Contains(r.raw, "no such challenge") {
		t.Fatalf("expired challenge: %s", r.raw)
	}
}
