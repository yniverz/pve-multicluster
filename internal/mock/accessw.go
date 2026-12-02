package mock

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Writes to users, groups, roles, ACL entries, API tokens and passwords. Error texts follow what
// PVE 9.3.1 answers (probed 2026-11-29); where none was observed the wording is the mock's own.

// requireTicket refuses API tokens the way PVE does for password and TFA endpoints.
func (c *ctx) requireTicket(uri string) *apiError {
	if c.who.TokenName != "" {
		return errf(http.StatusForbidden, "Permission check failed (URI '%s' not available with API token, need proper ticket.\n)\n", uri)
	}
	return nil
}

var userNameRe = regexp.MustCompile(`^[^\s:/@]+@[A-Za-z][A-Za-z0-9.\-_]+$`)

func (c *ctx) groupList(name, verb string) ([]string, *apiError) {
	var out []string
	for _, g := range splitList(c.str(name)) {
		if c.s.st.groups[g] == nil {
			return nil, internalErr("%s user failed: no such group '%s'\n", verb, g)
		}
		if !contains(out, g) {
			out = append(out, g)
		}
	}
	return out, nil
}

func (c *ctx) checkPassword(name string) *apiError {
	if pw := c.str(name); len(pw) < 8 {
		return paramErr1(name, "value must be at least 8 characters long")
	}
	return nil
}

// userGroupsAllowed follows the 'userid-group' check: User.Modify on /access/groups, or on every
// group the call touches.
func (c *ctx) userGroupsAllowed(groups ...string) bool {
	if c.s.canAll(c.who, "/access/groups", "User.Modify") {
		return true
	}
	if len(groups) == 0 {
		return false
	}
	for _, g := range groups {
		if !c.s.canAll(c.who, "/access/groups/"+g, "User.Modify") {
			return false
		}
	}
	return true
}

func handleUserCreate(c *ctx) (any, *apiError) {
	id := c.str("userid")
	if !userNameRe.MatchString(id) {
		return nil, internalErr("value '%s' does not look like a valid user name\n", id)
	}
	realm := realmType(id)
	groups, err := c.groupList("groups", "create")
	if err != nil {
		return nil, err
	}
	if !c.s.canAll(c.who, "/access/realm/"+realm, "Realm.AllocateUser") || !c.userGroupsAllowed(groups...) {
		return nil, permErr("/access/realm/"+realm, "Realm.AllocateUser")
	}
	if c.s.st.users[id] != nil {
		return nil, internalErr("create user failed: user '%s' already exists\n", id)
	}
	if c.has("password") {
		if err := c.checkPassword("password"); err != nil {
			return nil, err
		}
	}
	enable := true
	if c.has("enable") {
		enable, _ = c.boolParam("enable")
	}
	exp, err := c.intParam("expire", 0)
	if err != nil {
		return nil, err
	}
	c.s.st.users[id] = &user{
		ID: id, Password: c.str("password"), Email: c.str("email"), FirstName: c.str("firstname"),
		LastName: c.str("lastname"), Comment: c.str("comment"), Keys: c.str("keys"), Enable: enable,
		Expire: int64(exp), Groups: groups, Tokens: map[string]*token{},
	}
	return nil, nil
}

func (c *ctx) targetUser() (*user, *apiError) {
	u := c.s.st.users[c.vars["userid"]]
	if u == nil {
		return nil, internalErr("no such user ('%s')\n", c.vars["userid"])
	}
	return u, nil
}

func handleUserUpdate(c *ctx) (any, *apiError) {
	u, err := c.targetUser()
	if err != nil {
		return nil, err
	}
	if !c.userGroupsAllowed(u.Groups...) {
		return nil, permErr("/access/groups", "User.Modify")
	}
	if c.has("groups") {
		groups, err := c.groupList("groups", "update")
		if err != nil {
			return nil, err
		}
		if app, _ := c.boolParam("append"); app {
			for _, g := range groups {
				if !contains(u.Groups, g) {
					u.Groups = append(u.Groups, g)
				}
			}
		} else {
			u.Groups = groups
		}
	}
	for k, f := range map[string]*string{"email": &u.Email, "firstname": &u.FirstName, "lastname": &u.LastName, "comment": &u.Comment, "keys": &u.Keys} {
		if c.has(k) {
			*f = c.str(k)
		}
	}
	if c.has("enable") {
		u.Enable, _ = c.boolParam("enable")
	}
	if c.has("expire") {
		exp, err := c.intParam("expire", 0)
		if err != nil {
			return nil, err
		}
		u.Expire = int64(exp)
	}
	return nil, nil
}

func handleUserDelete(c *ctx) (any, *apiError) {
	u, err := c.targetUser()
	if err != nil {
		return nil, err
	}
	if !c.s.canAll(c.who, "/access/realm/"+realmType(u.ID), "Realm.AllocateUser") || !c.userGroupsAllowed(u.Groups...) {
		return nil, permErr("/access/realm/"+realmType(u.ID), "Realm.AllocateUser")
	}
	if u.ID == "root@pam" {
		return nil, internalErr("delete user failed: refusing to delete 'root@pam'\n")
	}
	delete(c.s.st.users, u.ID)
	c.s.dropACL(func(e *aclEntry) bool {
		return e.Type == "user" && e.UGID == u.ID || e.Type == "token" && strings.HasPrefix(e.UGID, u.ID+"!")
	})
	return nil, nil
}

func (s *Server) dropACL(match func(*aclEntry) bool) {
	keep := s.st.acl[:0]
	for _, e := range s.st.acl {
		if !match(e) {
			keep = append(keep, e)
		}
	}
	s.st.acl = keep
}

// handlePassword: PUT /access/password. Users change their own password; changing another user's
// needs Realm.AllocateUser and User.Modify. The acting user confirms with their own password.
func handlePassword(c *ctx) (any, *apiError) {
	if err := c.requireTicket("/access/password"); err != nil {
		return nil, err
	}
	id := c.str("userid")
	u := c.s.st.users[id]
	if u == nil {
		return nil, internalErr("no such user ('%s')\n", id)
	}
	if id != c.who.UserID {
		if !c.s.canAll(c.who, "/access/realm/"+realmType(id), "Realm.AllocateUser") || !c.userGroupsAllowed(u.Groups...) {
			return nil, permErr("/access/realm/"+realmType(id), "Realm.AllocateUser")
		}
	}
	if err := c.confirmPassword("confirmation-password"); err != nil {
		return nil, err
	}
	if r := realmType(id); r != "pve" && r != "pam" {
		return nil, internalErr("change password failed: realm '%s' does not allow to change passwords\n", r)
	}
	if err := c.checkPassword("password"); err != nil {
		return nil, err
	}
	u.Password = c.str("password")
	return nil, nil
}

// confirmPassword checks the acting user's own password, as PVE does before password and TFA
// changes (9.3.1: missing → 400 on the field, wrong → 500 "invalid credentials").
func (c *ctx) confirmPassword(name string) *apiError {
	if !c.has(name) {
		return paramErr1(name, "password is required to modify user")
	}
	me := c.s.st.users[c.who.UserID]
	if me == nil || me.Password != c.str(name) {
		return internalErr("invalid credentials\n")
	}
	return nil
}

// --- groups ---

func handleGroupCreate(c *ctx) (any, *apiError) {
	if err := c.require("/access/groups", "Group.Allocate"); err != nil {
		return nil, err
	}
	id := c.str("groupid")
	if c.s.st.groups[id] != nil {
		return nil, internalErr("create group failed: group '%s' already exists\n", id)
	}
	c.s.st.groups[id] = &group{ID: id, Comment: c.str("comment")}
	return nil, nil
}

func (c *ctx) groupParam() (*group, *apiError) {
	g := c.s.st.groups[c.vars["groupid"]]
	if g == nil {
		return nil, internalErr("group '%s' does not exist\n", c.vars["groupid"])
	}
	return g, nil
}

func handleGroupGet(c *ctx) (any, *apiError) {
	g, err := c.groupParam()
	if err != nil {
		return nil, err
	}
	if err := c.requireAny("/access/groups/"+g.ID, "Sys.Audit", "Group.Allocate"); err != nil {
		return nil, err
	}
	members := []string{}
	for _, uid := range sortedKeys(c.s.st.users) {
		if contains(c.s.st.users[uid].Groups, g.ID) {
			members = append(members, uid)
		}
	}
	out := map[string]any{"members": members}
	if g.Comment != "" {
		out["comment"] = g.Comment
	}
	return out, nil
}

func handleGroupUpdate(c *ctx) (any, *apiError) {
	g, err := c.groupParam()
	if err != nil {
		return nil, err
	}
	if err := c.require("/access/groups", "Group.Allocate"); err != nil {
		return nil, err
	}
	if c.has("comment") {
		g.Comment = c.str("comment")
	}
	return nil, nil
}

func handleGroupDelete(c *ctx) (any, *apiError) {
	g, err := c.groupParam()
	if err != nil {
		return nil, err
	}
	if err := c.require("/access/groups", "Group.Allocate"); err != nil {
		return nil, err
	}
	delete(c.s.st.groups, g.ID)
	for _, u := range c.s.st.users {
		out := u.Groups[:0]
		for _, x := range u.Groups {
			if x != g.ID {
				out = append(out, x)
			}
		}
		u.Groups = out
	}
	c.s.dropACL(func(e *aclEntry) bool { return e.Type == "group" && e.UGID == g.ID })
	return nil, nil
}

// --- roles ---

func (c *ctx) privList() ([]string, *apiError) {
	known := privSet(allPrivs(c.s.major))
	var out []string
	for _, p := range splitList(c.str("privs")) {
		if !known[p] {
			return nil, paramErr1("privs", fmt.Sprintf("invalid format - invalid privilege '%s'\n", p))
		}
		if !contains(out, p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

func handleRoleCreate(c *ctx) (any, *apiError) {
	if err := c.require("/access", "Sys.Modify"); err != nil {
		return nil, err
	}
	id := c.str("roleid")
	privs, err := c.privList()
	if err != nil {
		return nil, err
	}
	if c.s.st.roles[id] != nil {
		return nil, internalErr("create role failed: role '%s' already exists\n", id)
	}
	c.s.st.roles[id] = &role{ID: id, Privs: privs}
	return nil, nil
}

func (c *ctx) customRole(verb string) (*role, *apiError) {
	r := c.s.st.roles[c.vars["roleid"]]
	if r == nil {
		return nil, internalErr("role '%s' does not exist\n", c.vars["roleid"])
	}
	if r.Special {
		return nil, internalErr("auto-generated role '%s' cannot be %s\n", r.ID, verb)
	}
	return r, nil
}

func handleRoleUpdate(c *ctx) (any, *apiError) {
	if err := c.require("/access", "Sys.Modify"); err != nil {
		return nil, err
	}
	r, err := c.customRole("modified")
	if err != nil {
		return nil, err
	}
	privs, err := c.privList()
	if err != nil {
		return nil, err
	}
	if app, _ := c.boolParam("append"); app {
		for _, p := range privs {
			if !contains(r.Privs, p) {
				r.Privs = append(r.Privs, p)
			}
		}
		sort.Strings(r.Privs)
	} else {
		r.Privs = privs
	}
	return nil, nil
}

func handleRoleDelete(c *ctx) (any, *apiError) {
	if err := c.require("/access", "Sys.Modify"); err != nil {
		return nil, err
	}
	r, err := c.customRole("deleted")
	if err != nil {
		return nil, err
	}
	delete(c.s.st.roles, r.ID)
	c.s.dropACL(func(e *aclEntry) bool { return e.Role == r.ID })
	return nil, nil
}

// --- ACL ---

var aclPathRe = regexp.MustCompile(`^/(` +
	`|access(/groups(/[^/]+)?|/realm(/[^/]+)?)?` +
	`|nodes(/[^/]+)?` +
	`|vms(/\d+)?` +
	`|storage(/[^/]+)?` +
	`|pool(/[^/]+)*` +
	`|sdn(/zones(/[^/]+(/[^/]+(/\d+)?)?)?|/fabrics(/[^/]+)?|/controllers(/[^/]+)?|/ipams(/[^/]+)?|/dns(/[^/]+)?)?` +
	`|mapping(/(pci|usb|dir|notifications)(/[^/]+)?)?` +
	`)$`)

func handleACLUpdate(c *ctx) (any, *apiError) {
	path := "/" + strings.Trim(c.str("path"), "/")
	if !aclPathRe.MatchString(path) {
		return nil, paramErr1("path", fmt.Sprintf("invalid ACL path '%s'", c.str("path")))
	}
	// 9.3: SDN.Allocate on an SDN path is enough, but only for roles within the caller's own
	// privileges there (probed on 9.3.1)
	sdnAlloc := c.s.atLeast("9.3") && strings.HasPrefix(path, "/sdn")
	full := c.s.canAny(c.who, path, "Permissions.Modify")
	if !full && !(sdnAlloc && c.s.canAny(c.who, path, "SDN.Allocate")) {
		if sdnAlloc {
			return nil, permErr(path, "Permissions.Modify", "SDN.Allocate")
		}
		return nil, permErr(path, "Permissions.Modify")
	}
	roles := splitList(c.str("roles"))
	for _, r := range roles {
		if c.s.st.roles[r] == nil {
			return nil, internalErr("ACL update failed: role '%s' does not exist\n", r)
		}
		if !full {
			mine := c.s.privsAt(c.who, path)
			for _, priv := range c.s.st.roles[r].Privs {
				if !mine[priv] {
					return nil, internalErr("ACL update failed: 400 Parameter verification failed.\nrole: Cannot add role '%s' - requires 'Permissions.Modify' or superset of privileges.\n", r)
				}
			}
		}
	}
	type subj struct{ typ, id string }
	var subjects []subj
	for _, u := range splitList(c.str("users")) {
		if c.s.st.users[u] == nil {
			return nil, internalErr("ACL update failed: user '%s' does not exist\n", u)
		}
		subjects = append(subjects, subj{"user", u})
	}
	for _, g := range splitList(c.str("groups")) {
		if c.s.st.groups[g] == nil {
			return nil, internalErr("ACL update failed: group '%s' does not exist\n", g)
		}
		subjects = append(subjects, subj{"group", g})
	}
	for _, t := range splitList(c.str("tokens")) {
		uid, tid, _ := strings.Cut(t, "!")
		if u := c.s.st.users[uid]; u == nil || u.Tokens[tid] == nil {
			return nil, internalErr("ACL update failed: token '%s' does not exist\n", t)
		}
		subjects = append(subjects, subj{"token", t})
	}
	if len(subjects) == 0 {
		return nil, internalErr("ACL update failed: either 'users', 'groups' or 'tokens' is required\n")
	}
	propagate := true
	if c.has("propagate") {
		propagate, _ = c.boolParam("propagate")
	}
	del, _ := c.boolParam("delete")
	for _, sj := range subjects {
		for _, r := range roles {
			match := func(e *aclEntry) bool { return e.Path == path && e.Type == sj.typ && e.UGID == sj.id && e.Role == r }
			if del {
				c.s.dropACL(match)
				continue
			}
			found := false
			for _, e := range c.s.st.acl {
				if match(e) {
					e.Propagate, found = propagate, true
				}
			}
			if !found {
				c.s.st.acl = append(c.s.st.acl, &aclEntry{Path: path, Type: sj.typ, UGID: sj.id, Role: r, Propagate: propagate})
			}
		}
	}
	return nil, nil
}

// --- API tokens ---

func (c *ctx) tokenOwner() (*user, *apiError) {
	u, err := c.targetUser()
	if err != nil {
		return nil, err
	}
	if u.ID != c.who.UserID && !c.userGroupsAllowed(u.Groups...) {
		return nil, permErr("/access/groups", "User.Modify")
	}
	return u, nil
}

// tokenWriteOwner is tokenOwner for creates and updates (9.3): an API token does not count as its
// owning user, and a token without privilege separation for another user (or a regenerated
// secret of one) also needs Realm.AllocateUser on the user's realm and Permissions.Modify on /.
func (c *ctx) tokenWriteOwner(privsepOff, regen bool) (*user, *apiError) {
	u, err := c.targetUser()
	if err != nil {
		return nil, err
	}
	self := u.ID == c.who.UserID && c.who.TokenName == ""
	if self {
		return u, nil
	}
	if !c.userGroupsAllowed(u.Groups...) {
		return nil, permErr("/access/groups", "User.Modify")
	}
	if privsepOff || regen {
		realm := u.ID[strings.LastIndex(u.ID, "@")+1:]
		if err := c.require("/access/realm/"+realm, "Realm.AllocateUser"); err != nil {
			return nil, err
		}
		if err := c.require("/", "Permissions.Modify"); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func newSecret() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// tokenPolicy reads the 9.3 cluster option 'token-policy' (keys of the property string).
func (s *Server) tokenPolicy() map[string]string {
	str, _ := s.st.options["token-policy"].(string)
	if str == "" {
		return map[string]string{}
	}
	return parseProp(str).vals
}

// checkTokenPolicy applies the policy to a create (old == nil) or an update. It returns the
// expiry to store. The messages are the mock's own.
func (c *ctx) checkTokenPolicy(old *token, privsep bool, expire int64, expireSet, regen bool) (int64, *apiError) {
	pol := c.s.tokenPolicy()
	on := func(k string) bool { return pol[k] == "1" }
	now := c.s.clock.Now().Unix()
	maxLife, _ := strconv.ParseInt(pol["max-lifetime"], 10, 64)
	if on("require-privilege-separation") && !privsep && (old == nil || old.Privsep) {
		return 0, paramErr1("privsep", "the cluster's API token policy requires privilege separation")
	}
	if old == nil || expireSet {
		if expire == 0 && (on("require-expiry") || maxLife > 0) {
			if old == nil && on("default-to-max-lifetime") && maxLife > 0 {
				return now + maxLife, nil
			}
			return 0, paramErr1("expire", "the cluster's API token policy requires an expiration date")
		}
		if maxLife > 0 && expire > now+maxLife {
			return 0, paramErr1("expire", fmt.Sprintf("the expiration date exceeds the maximum lifetime of %d seconds", maxLife))
		}
		if old != nil && on("disallow-expiry-extension") && !(regen && on("allow-extension-on-regenerate")) &&
			old.Expire != 0 && (expire == 0 || expire > old.Expire) {
			return 0, paramErr1("expire", "the cluster's API token policy does not allow extending the expiration date")
		}
	}
	return expire, nil
}

func tokenInfo(t *token) map[string]any {
	out := map[string]any{"privsep": boolInt(t.Privsep), "expire": t.Expire}
	if t.Comment != "" {
		out["comment"] = t.Comment
	}
	return out
}

func handleTokenGet(c *ctx) (any, *apiError) {
	u, err := c.targetUser()
	if err != nil {
		return nil, err
	}
	if !c.canSeeUser(u) {
		return nil, permErr("/access/groups", "User.Modify", "Sys.Audit")
	}
	t := u.Tokens[c.vars["tokenid"]]
	if t == nil {
		return nil, internalErr("no such token '%s' for user '%s'\n", c.vars["tokenid"], u.ID)
	}
	return tokenInfo(t), nil
}

func handleTokenCreate(c *ctx) (any, *apiError) {
	privsep := true
	if c.has("privsep") {
		privsep, _ = c.boolParam("privsep")
	}
	u, err := c.tokenWriteOwner(!privsep, false)
	if err != nil {
		return nil, err
	}
	id := c.vars["tokenid"]
	if u.Tokens[id] != nil {
		return nil, internalErr("Token already exists.\n")
	}
	exp, err := c.intParam("expire", int(u.Expire))
	if err != nil {
		return nil, err
	}
	exp64, err := c.checkTokenPolicy(nil, privsep, int64(exp), true, false)
	if err != nil {
		return nil, err
	}
	exp = int(exp64)
	t := &token{ID: id, Secret: newSecret(), Privsep: privsep, Expire: exp64, Comment: c.str("comment")}
	if u.Tokens == nil {
		u.Tokens = map[string]*token{}
	}
	u.Tokens[id] = t
	info := map[string]any{"privsep": fmt.Sprint(boolInt(privsep))}
	if t.Comment != "" {
		info["comment"] = t.Comment
	}
	if c.has("expire") {
		info["expire"] = fmt.Sprint(exp)
	}
	return map[string]any{"info": info, "full-tokenid": u.ID + "!" + id, "value": t.Secret}, nil
}

func handleTokenUpdate(c *ctx) (any, *apiError) {
	u, err := c.tokenOwner()
	if err != nil {
		return nil, err
	}
	t := u.Tokens[c.vars["tokenid"]]
	if t == nil {
		return nil, internalErr("no such token '%s' for user '%s'\n", c.vars["tokenid"], u.ID)
	}
	regen, _ := c.boolParam("regenerate")
	privsep := t.Privsep
	if c.has("privsep") {
		privsep, _ = c.boolParam("privsep")
	}
	if _, err := c.tokenWriteOwner(!privsep, regen); err != nil {
		return nil, err
	}
	expire, expireSet := t.Expire, c.has("expire")
	if expireSet {
		exp, err := c.intParam("expire", 0)
		if err != nil {
			return nil, err
		}
		expire = int64(exp)
	}
	for _, k := range splitList(c.str("delete")) {
		if k == "expire" {
			expire, expireSet = u.Expire, true
		}
	}
	expire, err = c.checkTokenPolicy(t, privsep, expire, expireSet, regen)
	if err != nil {
		return nil, err
	}
	for _, k := range splitList(c.str("delete")) {
		if k == "comment" {
			t.Comment = ""
		}
	}
	if c.has("comment") {
		t.Comment = c.str("comment")
	}
	t.Privsep, t.Expire = privsep, expire
	out := tokenInfo(t)
	if regen {
		t.Secret = newSecret()
		out["full-tokenid"] = u.ID + "!" + t.ID
		out["value"] = t.Secret
		if t.Comment == "" {
			out["comment"] = ""
		}
	}
	return out, nil
}

func handleTokenDelete(c *ctx) (any, *apiError) {
	u, err := c.tokenOwner()
	if err != nil {
		return nil, err
	}
	id := c.vars["tokenid"]
	if u.Tokens[id] == nil {
		return nil, internalErr("no such token '%s' for user '%s'\n", id, u.ID)
	}
	delete(u.Tokens, id)
	full := u.ID + "!" + id
	c.s.dropACL(func(e *aclEntry) bool { return e.Type == "token" && e.UGID == full })
	return nil, nil
}
