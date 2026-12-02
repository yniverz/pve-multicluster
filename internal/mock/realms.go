package mock

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Realms (authentication domains), realm sync, realm-sync jobs and OpenID logins. Formats follow
// PVE 9.3.1 (probed 2026-11-29); error texts that were not observed are the mock's own.
//
// An OpenID realm's provider is played by the mock itself: auth-url points at /mock-openid/authorize
// on the mock, a page that offers to sign in as an existing user of the realm or as "newuser".

type realmConf struct {
	ID       string
	Type     string
	Comment  string
	Default  bool
	Props    map[string]string // every other property, raw (tfa and sync-defaults-options as property strings)
	Password string            // LDAP bind password; never returned
}

type openidPending struct {
	realm, redirect, state, user string
	expires                      time.Time
}

type realmSyncJob struct {
	ID       string
	Realm    string
	Schedule string
	Enabled  bool
	Comment  string
	Opts     map[string]string // scope, enable-new, remove-vanished
	LastRun  int64
}

func defaultRealms() map[string]*realmConf {
	return map[string]*realmConf{
		"pam": {ID: "pam", Type: "pam", Comment: "Linux PAM standard authentication", Props: map[string]string{}},
		"pve": {ID: "pve", Type: "pve", Comment: "Proxmox VE authentication server", Default: true, Props: map[string]string{}},
	}
}

var realmIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.\-_]+$`)

// configIDRe is the pve-configid format (job IDs).
var configIDRe = regexp.MustCompile(`^[a-z][a-z0-9_-]+$`)

// Properties each realm type takes (besides type, realm, comment, default, password, check-connection).
var realmTypeProps = map[string][]string{
	"pam": {"tfa"},
	"pve": {"tfa"},
	"ldap": {"base_dn", "bind_dn", "capath", "case-sensitive", "cert", "certkey", "filter", "group_classes", "group_dn",
		"group_filter", "group_name_attr", "mode", "port", "secure", "server1", "server2", "sslversion",
		"sync-defaults-options", "sync_attributes", "tfa", "user_attr", "user_classes", "verify"},
	"ad": {"base_dn", "bind_dn", "capath", "case-sensitive", "cert", "certkey", "domain", "filter", "group_classes",
		"group_dn", "group_filter", "group_name_attr", "mode", "port", "secure", "server1", "server2", "sslversion",
		"sync-defaults-options", "sync_attributes", "tfa", "user_classes", "verify"},
	"openid": {"acr-values", "audiences", "autocreate", "client-id", "client-key", "groups-autocreate", "groups-claim",
		"groups-overwrite", "issuer-url", "prompt", "query-userinfo", "scopes", "username-claim"},
}

var realmRequired = map[string][]string{
	"ldap":   {"base_dn", "server1", "user_attr"},
	"ad":     {"domain", "server1"},
	"openid": {"issuer-url", "client-id"},
}

// Properties fixed after creation.
var realmFixed = map[string]bool{"username-claim": true}

func (r *realmConf) listEntry() map[string]any {
	e := map[string]any{"realm": r.ID, "type": r.Type}
	if r.Comment != "" {
		e["comment"] = r.Comment
	}
	if r.Default {
		e["default"] = 1
	}
	if t := r.Props["tfa"]; t != "" {
		e["tfa"] = parseProp(t).vals["type"]
	}
	return e
}

func (s *Server) realmDigest() string {
	h := sha1.New()
	for _, id := range sortedKeys(s.st.realms) {
		r := s.st.realms[id]
		fmt.Fprintf(h, "%s|%s|%s|%v|", r.ID, r.Type, r.Comment, r.Default)
		for _, k := range sortedKeys(r.Props) {
			fmt.Fprintf(h, "%s=%s;", k, r.Props[k])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sortedRealms: pam and pve first, then the others by name.
func (s *Server) sortedRealms() []*realmConf {
	out := []*realmConf{}
	for _, id := range sortedKeys(s.st.realms) {
		out = append(out, s.st.realms[id])
	}
	rank := func(r *realmConf) int {
		switch r.ID {
		case "pam":
			return 0
		case "pve":
			return 1
		}
		return 2
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

func handleDomains(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	for _, r := range c.s.sortedRealms() {
		out = append(out, r.listEntry())
	}
	return out, nil
}

func (c *ctx) realmArg() (*realmConf, *apiError) {
	r := c.s.st.realms[c.vars["realm"]]
	if r == nil {
		return nil, internalErr("domain '%s' does not exist\n", c.vars["realm"])
	}
	return r, nil
}

func handleDomainGet(c *ctx) (any, *apiError) {
	if err := c.requireAny("/access/realm", "Realm.Allocate", "Sys.Audit"); err != nil {
		return nil, err
	}
	r, err := c.realmArg()
	if err != nil {
		return nil, err
	}
	full := c.s.canAll(c.who, "/access/realm", "Realm.Allocate")
	out := map[string]any{"type": r.Type, "digest": c.s.realmDigest()}
	if r.Comment != "" {
		out["comment"] = r.Comment
	}
	if r.Default {
		out["default"] = 1
	}
	for k, v := range r.Props {
		if !full && k == "client-key" {
			continue
		}
		out[k] = v
	}
	return out, nil
}

// applyRealm validates and writes realm properties from the request.
func (c *ctx) applyRealm(r *realmConf, create bool) *apiError {
	allowed := map[string]bool{}
	for _, k := range realmTypeProps[r.Type] {
		allowed[k] = true
	}
	errs := map[string]string{}
	for k := range c.params {
		switch k {
		case "realm", "type", "comment", "default", "delete", "digest", "check-connection":
			continue
		case "password":
			if r.Type == "ldap" || r.Type == "ad" {
				continue
			}
		}
		if !allowed[k] {
			errs[k] = "property is not allowed for realm type '" + r.Type + "'"
		} else if !create && realmFixed[k] {
			errs[k] = "property is fixed and cannot be changed after creation"
		}
	}
	for _, k := range splitList(c.str("delete")) {
		if k != "default" && k != "comment" && !allowed[k] {
			errs[k] = "property is not allowed for realm type '" + r.Type + "'"
		}
	}
	if create {
		for _, k := range realmRequired[r.Type] {
			if c.str(k) == "" {
				errs[k] = "property is missing and it is not optional"
			}
		}
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	if t := c.str("tfa"); t != "" {
		typ := parseProp(t).vals["type"]
		if typ != "oath" && typ != "yubico" {
			return paramErr1("tfa", "invalid format - value '"+typ+"' does not have a value in the enumeration 'oath, yubico'")
		}
	}
	if check, _ := c.boolParam("check-connection"); check && (r.Type == "ldap" || r.Type == "ad") {
		server := c.str("server1")
		if server == "" {
			server = r.Props["server1"]
		}
		if strings.HasSuffix(server, ".invalid") {
			verb := "update"
			if create {
				verb = "add"
			}
			return internalErr("%s auth server failed: Name or service not known\n", verb)
		}
	}
	for _, k := range splitList(c.str("delete")) {
		switch k {
		case "default":
			r.Default = false
		case "comment":
			r.Comment = ""
		default:
			delete(r.Props, k)
		}
	}
	for k, v := range c.params {
		switch k {
		case "realm", "type", "delete", "digest", "check-connection":
		case "comment":
			r.Comment = v
		case "password":
			r.Password = v
		case "default":
			on, _ := c.boolParam("default")
			r.Default = on
		default:
			r.Props[k] = v
		}
	}
	if r.Default {
		for _, o := range c.s.st.realms {
			if o != r {
				o.Default = false
			}
		}
	}
	return nil
}

func handleDomainCreate(c *ctx) (any, *apiError) {
	if err := c.require("/access/realm", "Realm.Allocate"); err != nil {
		return nil, err
	}
	id := c.str("realm")
	if !realmIDRe.MatchString(id) {
		return nil, paramErr1("realm", "value does not look like a valid realm name")
	}
	if c.s.st.realms[id] != nil {
		return nil, internalErr("create auth server failed: domain '%s' already exists\n", id)
	}
	typ := c.str("type")
	if typ == "pam" || typ == "pve" {
		return nil, internalErr("create auth server failed: unable to create builtin type '%s'\n", typ)
	}
	if realmTypeProps[typ] == nil {
		return nil, paramErr1("type", "value '"+typ+"' does not have a value in the enumeration 'ad, ldap, openid, pam, pve'")
	}
	r := &realmConf{ID: id, Type: typ, Props: map[string]string{}}
	if err := c.applyRealm(r, true); err != nil {
		return nil, err
	}
	c.s.st.realms[id] = r
	return nil, nil
}

func handleDomainUpdate(c *ctx) (any, *apiError) {
	if err := c.require("/access/realm", "Realm.Allocate"); err != nil {
		return nil, err
	}
	r, err := c.realmArg()
	if err != nil {
		return nil, err
	}
	if d := c.str("digest"); d != "" && d != c.s.realmDigest() {
		return nil, internalErr("detected modified configuration - file changed by other user? Try again.\n")
	}
	return nil, c.applyRealm(r, false)
}

func handleDomainDelete(c *ctx) (any, *apiError) {
	if err := c.require("/access/realm", "Realm.Allocate"); err != nil {
		return nil, err
	}
	r, err := c.realmArg()
	if err != nil {
		return nil, err
	}
	if r.Type == "pam" || r.Type == "pve" {
		return nil, internalErr("delete auth server failed: can't remove builtin realm '%s'\n", r.ID)
	}
	delete(c.s.st.realms, r.ID)
	return nil, nil
}

// --- sync ---

// syncDirectory is what a mock LDAP/AD directory holds.
var syncDirectory = []struct{ name, first, last, email string }{
	{"jdoe", "John", "Doe", "jdoe@corp.example"},
	{"asmith", "Anna", "Smith", "asmith@corp.example"},
}

// syncOpts merges request parameters over the realm's sync-defaults-options.
func (c *ctx) syncOpts(defaults string) (map[string]string, *apiError) {
	out := map[string]string{"enable-new": "1", "remove-vanished": "none"}
	if defaults != "" {
		p := parseProp(defaults)
		for _, k := range p.keys {
			out[k] = p.vals[k]
		}
	}
	for _, k := range []string{"scope", "enable-new", "remove-vanished"} {
		if c.has(k) {
			out[k] = c.str(k)
		}
	}
	if out["scope"] == "" {
		return nil, paramErr1("scope", "parameter 'scope' is required (not set in the realm's sync defaults)")
	}
	return out, nil
}

func (s *Server) runSync(r *realmConf, opts map[string]string, dry bool, who string) *task {
	typ, prefix := "auth-realm-sync", ""
	if dry {
		typ, prefix = "auth-realm-sync-test", "(dry test run) "
	}
	lines := []taskLine{{0, prefix + "starting sync for realm " + r.ID}, {100 * time.Millisecond, "got data from server, updating users and groups"}}
	at := 200 * time.Millisecond
	add := func(t string) {
		lines = append(lines, taskLine{at, t})
		at += 50 * time.Millisecond
	}
	scope := opts["scope"]
	gname := "staff-" + r.ID
	if scope == "users" || scope == "both" {
		add("syncing users")
		for _, d := range syncDirectory {
			id := d.name + "@" + r.ID
			if s.st.users[id] != nil {
				add(fmt.Sprintf("updating user '%s'", id))
			} else {
				add(fmt.Sprintf("adding user '%s'", id))
			}
		}
	}
	if scope == "groups" || scope == "both" {
		add("syncing groups")
		if s.st.groups[gname] != nil {
			add(fmt.Sprintf("updating gname '%s'", gname))
		} else {
			add(fmt.Sprintf("adding gname '%s'", gname))
		}
	}
	add(prefix + "successfully synced users and groups")
	return s.startTask(s.st.nodes[0].Name, typ, r.ID, who, at, lines, func() string {
		if dry {
			return "OK"
		}
		if scope == "users" || scope == "both" {
			for _, d := range syncDirectory {
				id := d.name + "@" + r.ID
				u := s.st.users[id]
				if u == nil {
					u = &user{ID: id, Enable: opts["enable-new"] != "0", Tokens: map[string]*token{}}
					s.st.users[id] = u
				}
				u.FirstName, u.LastName, u.Email = d.first, d.last, d.email
			}
		}
		if scope == "groups" || scope == "both" {
			if s.st.groups[gname] == nil {
				s.st.groups[gname] = &group{ID: gname, Comment: "synced from " + r.ID}
			}
			for _, d := range syncDirectory {
				if u := s.st.users[d.name+"@"+r.ID]; u != nil && !contains(u.Groups, gname) {
					u.Groups = append(u.Groups, gname)
				}
			}
		}
		return "OK"
	})
}

func handleDomainSync(c *ctx) (any, *apiError) {
	r, err := c.realmArg()
	if err != nil {
		return nil, err
	}
	if !c.s.canAll(c.who, "/access/realm/"+r.ID, "Realm.AllocateUser") || !c.s.canAll(c.who, "/access/groups", "User.Modify") {
		return nil, permErr("/access/realm/"+r.ID, "Realm.AllocateUser")
	}
	if r.Type != "ldap" && r.Type != "ad" {
		return nil, internalErr("realm type '%s' does not support syncing\n", r.Type)
	}
	opts, err := c.syncOpts(r.Props["sync-defaults-options"])
	if err != nil {
		return nil, err
	}
	dry, _ := c.boolParam("dry-run")
	return c.s.runSync(r, opts, dry, c.who.authID()).UPID, nil
}

// --- realm-sync jobs ---

func (s *Server) realmSyncEntry(j *realmSyncJob, list bool) map[string]any {
	e := map[string]any{"realm": j.Realm, "schedule": j.Schedule, "enabled": boolInt(j.Enabled), "type": "realm-sync"}
	if list {
		e["id"] = j.ID
		e["last-run"] = nil
		if j.LastRun > 0 {
			e["last-run"] = j.LastRun
		}
		if ev, err := parseCalEvent(j.Schedule); err == nil && j.Enabled {
			if nx, ok := ev.next(s.clock.Now()); ok {
				e["next-run"] = nx.Unix()
			}
		}
	}
	if j.Comment != "" {
		e["comment"] = j.Comment
	}
	for k, v := range j.Opts {
		e[k] = v
	}
	return e
}

func handleRealmSyncList(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	for _, id := range sortedKeys(c.s.st.realmSync) {
		j := c.s.st.realmSync[id]
		if c.s.canAny(c.who, "/access/realm/"+j.Realm, "Realm.AllocateUser", "Sys.Audit") {
			out = append(out, c.s.realmSyncEntry(j, true))
		}
	}
	return out, nil
}

func (c *ctx) realmSyncArg() (*realmSyncJob, *apiError) {
	j := c.s.st.realmSync[c.vars["id"]]
	if j == nil {
		return nil, internalErr("job '%s' does not exist\n", c.vars["id"])
	}
	return j, nil
}

func (c *ctx) requireRealmSync(realm string) *apiError {
	if !c.s.canAll(c.who, "/access/realm/"+realm, "Realm.AllocateUser") || !c.s.canAll(c.who, "/access/groups", "User.Modify") {
		return permErr("/access/realm/"+realm, "Realm.AllocateUser")
	}
	return nil
}

func (c *ctx) applyRealmSync(j *realmSyncJob) *apiError {
	if c.has("schedule") {
		if err := checkSchedule("schedule", c.str("schedule")); err != nil {
			return err
		}
		j.Schedule = c.str("schedule")
	}
	for _, k := range splitList(c.str("delete")) {
		if k == "comment" {
			j.Comment = ""
		} else {
			delete(j.Opts, k)
		}
	}
	if c.has("comment") {
		j.Comment = c.str("comment")
	}
	if c.has("enabled") {
		on, err := c.boolParam("enabled")
		if err != nil {
			return err
		}
		j.Enabled = on
	}
	for _, k := range []string{"scope", "enable-new", "remove-vanished"} {
		if c.has(k) {
			j.Opts[k] = c.str(k)
		}
	}
	return nil
}

func handleRealmSyncGet(c *ctx) (any, *apiError) {
	j, err := c.realmSyncArg()
	if err != nil {
		return nil, err
	}
	if !c.s.canAny(c.who, "/access/realm/"+j.Realm, "Realm.AllocateUser", "Sys.Audit") {
		return nil, permErr("/access/realm/"+j.Realm, "Realm.AllocateUser", "Sys.Audit")
	}
	return c.s.realmSyncEntry(j, false), nil
}

func handleRealmSyncCreate(c *ctx) (any, *apiError) {
	id := c.vars["id"]
	if !configIDRe.MatchString(id) {
		return nil, paramErr1("id", "invalid format - invalid configuration ID '"+id+"'")
	}
	realm := c.str("realm")
	if realm == "" {
		return nil, paramErr1("realm", "property is missing and it is not optional")
	}
	if err := c.requireRealmSync(realm); err != nil {
		return nil, err
	}
	r := c.s.st.realms[realm]
	if r == nil {
		return nil, internalErr("domain '%s' does not exist\n", realm)
	}
	if r.Type != "ldap" && r.Type != "ad" {
		return nil, internalErr("realm type '%s' does not support syncing\n", r.Type)
	}
	if c.s.st.realmSync[id] != nil {
		return nil, internalErr("config '%s' already exists\n", id)
	}
	if c.str("schedule") == "" {
		return nil, paramErr1("schedule", "property is missing and it is not optional")
	}
	j := &realmSyncJob{ID: id, Realm: realm, Enabled: true, Opts: map[string]string{}}
	if err := c.applyRealmSync(j); err != nil {
		return nil, err
	}
	if j.Opts["scope"] == "" && parseProp(r.Props["sync-defaults-options"]).vals["scope"] == "" {
		return nil, paramErr1("scope", "parameter 'scope' is required (not set in the realm's sync defaults)")
	}
	c.s.st.realmSync[id] = j
	return nil, nil
}

func handleRealmSyncUpdate(c *ctx) (any, *apiError) {
	j, err := c.realmSyncArg()
	if err != nil {
		return nil, err
	}
	if err := c.requireRealmSync(j.Realm); err != nil {
		return nil, err
	}
	return nil, c.applyRealmSync(j)
}

func handleRealmSyncDelete(c *ctx) (any, *apiError) {
	j, err := c.realmSyncArg()
	if err != nil {
		return nil, err
	}
	if err := c.requireRealmSync(j.Realm); err != nil {
		return nil, err
	}
	delete(c.s.st.realmSync, j.ID)
	return nil, nil
}

// --- OpenID ---

func (c *ctx) openidRealm() (*realmConf, *apiError) {
	r := c.s.st.realms[c.str("realm")]
	if r == nil {
		return nil, internalErr("domain '%s' does not exist\n", c.str("realm"))
	}
	if r.Type != "openid" {
		return nil, internalErr("wrong realm type (%s != openid)\n", r.Type)
	}
	return r, nil
}

func handleOpenIDAuthURL(c *ctx) (any, *apiError) {
	r, err := c.openidRealm()
	if err != nil {
		return nil, err
	}
	if iss, perr := url.Parse(r.Props["issuer-url"]); perr != nil || strings.HasSuffix(iss.Hostname(), ".invalid") {
		return nil, internalErr("Request failed: ureq request failed - io: failed to lookup address information: Name or service not known\n")
	}
	redirect := c.str("redirect-url")
	if redirect == "" {
		return nil, paramErr1("redirect-url", "property is missing and it is not optional")
	}
	state := randomB64(18)
	c.s.st.openidStates[state] = &openidPending{realm: r.ID, redirect: redirect, state: state, expires: c.s.clock.Now().Add(10 * time.Minute)}
	scheme := "https"
	if c.r.TLS == nil {
		scheme = "http"
	}
	q := url.Values{"client_id": {r.Props["client-id"]}, "redirect_uri": {redirect}, "state": {state},
		"response_type": {"code"}, "scope": {"openid " + valueOr(r.Props["scopes"], "email profile")}}
	return scheme + "://" + c.r.Host + "/mock-openid/authorize?" + q.Encode(), nil
}

func valueOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func handleOpenIDLogin(c *ctx) (any, *apiError) {
	code := c.str("code")
	p := c.s.st.openidCodes[code]
	delete(c.s.st.openidCodes, code)
	now := c.s.clock.Now()
	if p == nil || p.state != c.str("state") || p.redirect != c.str("redirect-url") || now.After(p.expires) {
		return nil, errAuthFailed
	}
	r := c.s.st.realms[p.realm]
	if r == nil {
		return nil, errAuthFailed
	}
	id := p.user + "@" + r.ID
	u := c.s.st.users[id]
	if u == nil {
		if r.Props["autocreate"] != "1" {
			return nil, internalErr("user '%s' does not exist\n", id)
		}
		u = &user{ID: id, Enable: true, Tokens: map[string]*token{}}
		c.s.st.users[id] = u
	}
	if !c.s.userUsable(u, now) {
		return nil, errAuthFailed
	}
	return c.s.loginResult(id, now), nil
}

// serveOpenIDProvider plays the OpenID provider of the mock's OpenID realms (plain HTML, no
// JavaScript): /mock-openid/authorize lists who to sign in as, /mock-openid/approve redirects back.
func (s *Server) serveOpenIDProvider(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := r.URL.Query()
	p := s.st.openidStates[q.Get("state")]
	if p == nil || s.clock.Now().After(p.expires) {
		http.Error(w, "unknown or expired state", http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/mock-openid/authorize":
		names := []string{}
		for _, id := range sortedKeys(s.st.users) {
			if realmType(id) == p.realm {
				name, _, _ := strings.Cut(id, "@")
				names = append(names, name)
			}
		}
		names = append(names, "newuser")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><title>Mock OpenID provider</title><h1>Sign in to %s</h1><ul>", html.EscapeString(p.realm))
		for _, n := range names {
			v := url.Values{"state": {p.state}, "user": {n}}
			fmt.Fprintf(w, `<li><a href="/mock-openid/approve?%s">Sign in as %s</a></li>`, html.EscapeString(v.Encode()), html.EscapeString(n))
		}
		v := url.Values{"state": {p.state}, "error": {"access_denied"}}
		fmt.Fprintf(w, `</ul><p><a href="/mock-openid/approve?%s">Cancel</a></p>`, html.EscapeString(v.Encode()))
	case "/mock-openid/approve":
		delete(s.st.openidStates, p.state)
		target, err := url.Parse(p.redirect)
		if err != nil {
			http.Error(w, "bad redirect", http.StatusBadRequest)
			return
		}
		tq := target.Query()
		tq.Set("state", p.state)
		if e := q.Get("error"); e != "" {
			tq.Set("error", e)
		} else {
			code := randomB64(18)
			s.st.openidCodes[code] = &openidPending{realm: p.realm, redirect: p.redirect, state: p.state, user: q.Get("user"), expires: s.clock.Now().Add(time.Minute)}
			tq.Set("code", code)
		}
		target.RawQuery = tq.Encode()
		http.Redirect(w, r, target.String(), http.StatusFound)
	default:
		http.NotFound(w, r)
	}
}
