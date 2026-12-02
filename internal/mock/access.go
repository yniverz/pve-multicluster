package mock

import (
	"strings"
)

func handleAccessIndex(c *ctx) (any, *apiError) {
	return index("subdir", "users", "groups", "roles", "acl", "domains", "openid", "tfa", "ticket", "password", "permissions"), nil
}

func realmType(userid string) string {
	_, realm, _ := strings.Cut(userid, "@")
	return realm
}

// canSeeUser follows the rule of GET /access/users: User.Modify or Sys.Audit
// on /access/groups (or a group of the user); the caller always sees itself.
func (c *ctx) canSeeUser(u *user) bool {
	if u.ID == c.who.UserID {
		return true
	}
	if c.s.canAny(c.who, "/access/groups", "User.Modify", "Sys.Audit") {
		return true
	}
	for _, g := range u.Groups {
		if c.s.canAny(c.who, "/access/groups/"+g, "User.Modify", "Sys.Audit") {
			return true
		}
	}
	return false
}

// tokenEntries lists a user's tokens; PVE sends null (not []) for a user without tokens.
func tokenEntries(u *user) []map[string]any {
	var out []map[string]any
	for _, id := range sortedKeys(u.Tokens) {
		t := u.Tokens[id]
		e := map[string]any{"tokenid": id, "privsep": boolInt(t.Privsep), "expire": t.Expire}
		if t.Comment != "" {
			e["comment"] = t.Comment
		}
		out = append(out, e)
	}
	return out
}

func userEntry(u *user) map[string]any {
	e := map[string]any{
		"userid": u.ID, "enable": boolInt(u.Enable), "expire": u.Expire, "realm-type": realmType(u.ID),
	}
	for k, v := range map[string]string{"email": u.Email, "firstname": u.FirstName, "lastname": u.LastName, "comment": u.Comment, "keys": u.Keys} {
		if v != "" {
			e[k] = v
		}
	}
	e["groups"] = strings.Join(u.Groups, ",")
	// PVE marks users with TFA entries by keys "x" (9.3.1).
	if u.Keys == "" && len(u.TFA) > 0 {
		e["keys"] = "x"
	}
	return e
}

func handleUsers(c *ctx) (any, *apiError) {
	full, err := c.boolParam("full")
	if err != nil {
		return nil, err
	}
	enabledOnly := c.has("enabled")
	want, _ := c.boolParam("enabled")
	out := []map[string]any{}
	for _, id := range sortedKeys(c.s.st.users) {
		u := c.s.st.users[id]
		if !c.canSeeUser(u) || enabledOnly && u.Enable != want {
			continue
		}
		e := userEntry(u)
		if full {
			e["tokens"] = tokenEntries(u)
		}
		out = append(out, e)
	}
	return out, nil
}

func (c *ctx) userParam() (*user, *apiError) {
	id := c.vars["userid"]
	u := c.s.st.users[id]
	if u == nil {
		if !strings.Contains(id, "@") {
			return nil, paramErr1("userid", "invalid format - value does not look like a valid user ID")
		}
		return nil, internalErr("no such user ('%s')", id)
	}
	if !c.canSeeUser(u) {
		return nil, permErr("/access/groups", "User.Modify", "Sys.Audit")
	}
	return u, nil
}

func handleUserGet(c *ctx) (any, *apiError) {
	u, err := c.userParam()
	if err != nil {
		return nil, err
	}
	e := userEntry(u)
	delete(e, "userid")
	delete(e, "realm-type")
	e["groups"] = append([]string{}, u.Groups...)
	var toks map[string]any
	for id, t := range u.Tokens {
		if toks == nil {
			toks = map[string]any{}
		}
		toks[id] = tokenInfo(t)
	}
	e["tokens"] = toks
	return e, nil
}

func handleUserTokens(c *ctx) (any, *apiError) {
	u, err := c.userParam()
	if err != nil {
		return nil, err
	}
	if t := tokenEntries(u); t != nil {
		return t, nil
	}
	return []map[string]any{}, nil
}

func handleGroups(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	for _, id := range sortedKeys(c.s.st.groups) {
		if !c.s.canAny(c.who, "/access/groups/"+id, "User.Modify", "Sys.Audit", "Group.Allocate") {
			continue
		}
		g := c.s.st.groups[id]
		var members []string
		for _, uid := range sortedKeys(c.s.st.users) {
			if contains(c.s.st.users[uid].Groups, id) {
				members = append(members, uid)
			}
		}
		e := map[string]any{"groupid": id, "users": strings.Join(members, ",")}
		if g.Comment != "" {
			e["comment"] = g.Comment
		}
		out = append(out, e)
	}
	return out, nil
}

func handleRoles(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	for _, id := range sortedKeys(c.s.st.roles) {
		r := c.s.st.roles[id]
		out = append(out, map[string]any{"roleid": id, "privs": strings.Join(r.Privs, ","), "special": boolInt(r.Special)})
	}
	return out, nil
}

func handleRoleGet(c *ctx) (any, *apiError) {
	r := c.s.st.roles[c.vars["roleid"]]
	if r == nil {
		return nil, internalErr("role '%s' does not exist", c.vars["roleid"])
	}
	out := map[string]any{}
	for _, p := range r.Privs {
		out[p] = 1
	}
	return out, nil
}

func handleACL(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	for _, e := range c.s.st.acl {
		if !c.s.canAny(c.who, e.Path, "Permissions.Modify", "Sys.Audit") &&
			!(c.s.atLeast("9.3") && strings.HasPrefix(e.Path, "/sdn") && c.s.canAny(c.who, e.Path, "SDN.Allocate")) {
			continue
		}
		out = append(out, map[string]any{
			"path": e.Path, "type": e.Type, "ugid": e.UGID, "roleid": e.Role, "propagate": boolInt(e.Propagate),
		})
	}
	return out, nil
}
