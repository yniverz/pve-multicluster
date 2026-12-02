package mock

import (
	"sort"
	"strconv"
	"strings"
)

// Privilege names as listed in the PVE admin guide (user management chapter).
var basePrivs = []string{
	"Datastore.Allocate", "Datastore.AllocateSpace", "Datastore.AllocateTemplate", "Datastore.Audit",
	"Group.Allocate",
	"Mapping.Audit", "Mapping.Modify", "Mapping.Use",
	"Permissions.Modify",
	"Pool.Allocate", "Pool.Audit",
	"Realm.Allocate", "Realm.AllocateUser",
	"SDN.Allocate", "SDN.Audit", "SDN.Use",
	"Sys.AccessNetwork", "Sys.Audit", "Sys.Console", "Sys.Incoming", "Sys.Modify", "Sys.PowerMgmt", "Sys.Syslog",
	"User.Modify",
	"VM.Allocate", "VM.Audit", "VM.Backup", "VM.Clone",
	"VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk", "VM.Config.HWType",
	"VM.Config.Memory", "VM.Config.Network", "VM.Config.Options",
	"VM.Console", "VM.Migrate", "VM.PowerMgmt", "VM.Snapshot", "VM.Snapshot.Rollback",
}

// 9.x split VM.Monitor into finer guest agent privileges and added VM.Replicate.
var privs9 = []string{
	"VM.GuestAgent.Audit", "VM.GuestAgent.FileRead", "VM.GuestAgent.FileSystemMgmt",
	"VM.GuestAgent.FileWrite", "VM.GuestAgent.Unrestricted", "VM.Replicate",
}
var privs8 = []string{"VM.Monitor"}

func allPrivs(major int) []string {
	out := append([]string{}, basePrivs...)
	if major >= 9 {
		out = append(out, privs9...)
	} else {
		out = append(out, privs8...)
	}
	sort.Strings(out)
	return out
}

// builtinRoles returns the special roles shipped with PVE. Membership follows
// the role descriptions in the admin guide.
func builtinRoles(major int) map[string]*role {
	all := allPrivs(major)
	filter := func(keep func(string) bool) []string {
		var out []string
		for _, p := range all {
			if keep(p) {
				out = append(out, p)
			}
		}
		return out
	}
	vmUser := []string{"VM.Audit", "VM.Backup", "VM.Config.CDROM", "VM.Config.Cloudinit", "VM.Console", "VM.PowerMgmt", "Pool.Audit"}
	auditor := []string{"Datastore.Audit", "Mapping.Audit", "Pool.Audit", "SDN.Audit", "Sys.Audit", "VM.Audit"}
	if major >= 9 {
		// 9.3.1: PVEVMUser may also use the agent's file and filesystem calls
		vmUser = append(vmUser, "VM.GuestAgent.Audit", "VM.GuestAgent.FileRead", "VM.GuestAgent.FileSystemMgmt", "VM.GuestAgent.FileWrite")
		auditor = append(auditor, "VM.GuestAgent.Audit")
	}
	roles := map[string]*role{
		"Administrator": {Privs: all},
		"NoAccess":      {Privs: nil},
		"PVEAdmin": {Privs: filter(func(p string) bool {
			return p != "Sys.Modify" && p != "Permissions.Modify" && p != "Realm.Allocate"
		})},
		"PVEAuditor":        {Privs: auditor},
		"PVEDatastoreAdmin": {Privs: []string{"Datastore.Allocate", "Datastore.AllocateSpace", "Datastore.AllocateTemplate", "Datastore.Audit"}},
		"PVEDatastoreUser":  {Privs: []string{"Datastore.AllocateSpace", "Datastore.Audit"}},
		"PVEMappingAdmin":   {Privs: []string{"Mapping.Audit", "Mapping.Modify", "Mapping.Use"}},
		"PVEMappingUser":    {Privs: []string{"Mapping.Audit", "Mapping.Use"}},
		"PVEPoolAdmin":      {Privs: []string{"Pool.Allocate", "Pool.Audit"}},
		"PVEPoolUser":       {Privs: []string{"Pool.Audit"}},
		"PVESDNAdmin":       {Privs: []string{"SDN.Allocate", "SDN.Audit", "SDN.Use"}},
		"PVESDNUser":        {Privs: []string{"SDN.Audit", "SDN.Use"}},
		"PVESysAdmin":       {Privs: []string{"Permissions.Modify", "Sys.Audit", "Sys.Console", "Sys.Syslog", "Sys.PowerMgmt", "Sys.Modify"}},
		"PVETemplateUser":   {Privs: []string{"VM.Audit", "VM.Clone"}},
		"PVEUserAdmin":      {Privs: []string{"Group.Allocate", "Realm.AllocateUser", "User.Modify"}},
		"PVEVMAdmin": {Privs: filter(func(p string) bool {
			return strings.HasPrefix(p, "VM.") || p == "Pool.Audit" || p == "Datastore.AllocateSpace"
		})},
		"PVEVMUser": {Privs: vmUser},
	}
	for id, r := range roles {
		r.ID = id
		r.Special = true
		sort.Strings(r.Privs)
	}
	return roles
}

func privSet(privs []string) map[string]bool {
	m := make(map[string]bool, len(privs))
	for _, p := range privs {
		m[p] = true
	}
	return m
}

// pathPrefixes returns "/", "/a", "/a/b" for "/a/b".
func pathPrefixes(path string) []string {
	path = "/" + strings.Trim(path, "/")
	out := []string{"/"}
	if path == "/" {
		return out
	}
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	cur := ""
	for _, s := range segs {
		cur += "/" + s
		out = append(out, cur)
	}
	return out
}

// aclPrivs computes privileges of one subject set at path. More specific
// paths override less specific ones; at one level, entries for the user (or
// token) override entries for its groups; non-propagating entries only count
// on their own path.
func (s *Server) aclPrivs(userid string, groups []string, tokenFull string, path string) map[string]bool {
	inGroup := privSet(groups)
	var result map[string]bool
	prefixes := pathPrefixes(path)
	for i, p := range prefixes {
		leaf := i == len(prefixes)-1
		var subj, grp []string
		for _, e := range s.st.acl {
			if e.Path != p || (!e.Propagate && !leaf) {
				continue
			}
			switch {
			case tokenFull != "" && e.Type == "token" && e.UGID == tokenFull:
				subj = append(subj, e.Role)
			case tokenFull == "" && e.Type == "user" && e.UGID == userid:
				subj = append(subj, e.Role)
			case tokenFull == "" && e.Type == "group" && inGroup[e.UGID]:
				grp = append(grp, e.Role)
			}
		}
		roles := subj
		if len(roles) == 0 {
			roles = grp
		}
		if len(roles) == 0 {
			continue
		}
		result = map[string]bool{}
		for _, rn := range roles {
			if rn == "NoAccess" {
				result = map[string]bool{}
				break
			}
			if r := s.st.roles[rn]; r != nil {
				for _, pv := range r.Privs {
					result[pv] = true
				}
			}
		}
	}
	if result == nil {
		result = map[string]bool{}
	}
	return result
}

// privsAt returns the effective privileges of p on path, including those a
// guest or storage inherits from its pool.
func (s *Server) privsAt(p *principal, path string) map[string]bool {
	if p.UserID == "root@pam" && (p.TokenName == "" || !p.Privsep) {
		return privSet(allPrivs(s.major))
	}
	compute := func(path string) map[string]bool {
		u := s.st.users[p.UserID]
		var groups []string
		if u != nil {
			groups = u.Groups
		}
		up := s.aclPrivs(p.UserID, groups, "", path)
		if p.TokenName != "" && p.Privsep {
			tp := s.aclPrivs(p.UserID, nil, p.authID(), path)
			for k := range up {
				if !tp[k] {
					delete(up, k)
				}
			}
		}
		return up
	}
	res := compute(path)
	if poolPath := s.poolPathFor(path); poolPath != "" {
		for k := range compute(poolPath) {
			res[k] = true
		}
	}
	return res
}

// poolPathFor maps /vms/<id> and /storage/<id> to the path of the pool they
// belong to.
func (s *Server) poolPathFor(path string) string {
	if rest, ok := strings.CutPrefix(path, "/vms/"); ok {
		if id, err := strconv.Atoi(rest); err == nil {
			if g := s.st.guests[id]; g != nil && g.Pool != "" {
				return "/pool/" + g.Pool
			}
		}
		return ""
	}
	if rest, ok := strings.CutPrefix(path, "/storage/"); ok {
		for _, pl := range s.st.pools {
			for _, st := range pl.Storages {
				if st == rest {
					return "/pool/" + pl.ID
				}
			}
		}
	}
	return ""
}

func (s *Server) canAll(p *principal, path string, privs ...string) bool {
	have := s.privsAt(p, path)
	for _, pv := range privs {
		if !have[pv] {
			return false
		}
	}
	return true
}

func (s *Server) canAny(p *principal, path string, privs ...string) bool {
	have := s.privsAt(p, path)
	for _, pv := range privs {
		if have[pv] {
			return true
		}
	}
	return false
}

// require checks that the caller has all privs on path.
func (c *ctx) require(path string, privs ...string) *apiError {
	if c.s.canAll(c.who, path, privs...) {
		return nil
	}
	return permErr(path, privs...)
}

// requireAny checks that the caller has at least one of privs on path.
func (c *ctx) requireAny(path string, privs ...string) *apiError {
	if c.s.canAny(c.who, path, privs...) {
		return nil
	}
	return permErr(path, privs...)
}

// capabilities computes the "cap" object of a login response: per area, the
// privileges the user holds anywhere in that part of the tree.
func (s *Server) capabilities(p *principal) map[string]map[string]int {
	areas := map[string]struct {
		prefix string
		keep   func(string) bool
	}{
		"vms":     {"/vms", func(x string) bool { return strings.HasPrefix(x, "VM.") || x == "Permissions.Modify" }},
		"storage": {"/storage", func(x string) bool { return strings.HasPrefix(x, "Datastore.") || x == "Permissions.Modify" }},
		"access": {"/access", func(x string) bool {
			return x == "User.Modify" || x == "Group.Allocate" || x == "Permissions.Modify" || strings.HasPrefix(x, "Realm.")
		}},
		"nodes":   {"/nodes", func(x string) bool { return strings.HasPrefix(x, "Sys.") || x == "Permissions.Modify" }},
		"dc":      {"/", func(x string) bool { return x == "Sys.Audit" || x == "Sys.Modify" || strings.HasPrefix(x, "SDN.") }},
		"sdn":     {"/sdn", func(x string) bool { return strings.HasPrefix(x, "SDN.") || x == "Permissions.Modify" }},
		"mapping": {"/mapping", func(x string) bool { return strings.HasPrefix(x, "Mapping.") || x == "Permissions.Modify" }},
	}
	out := map[string]map[string]int{}
	for name, a := range areas {
		m := map[string]int{}
		paths := []string{a.prefix}
		for _, e := range s.st.acl {
			if a.prefix != "/" && strings.HasPrefix(e.Path, a.prefix+"/") {
				paths = append(paths, e.Path)
			}
			if name == "vms" && strings.HasPrefix(e.Path, "/pool/") {
				paths = append(paths, e.Path)
			}
		}
		for _, path := range paths {
			for pv := range s.privsAt(p, path) {
				if a.keep(pv) {
					m[pv] = 1
				}
			}
		}
		out[name] = m
	}
	return out
}

// permissionPaths lists the paths /access/permissions reports for p.
func (s *Server) permissionPaths(p *principal) []string {
	seen := map[string]bool{"/": true}
	u := s.st.users[p.UserID]
	groups := map[string]bool{}
	if u != nil {
		for _, g := range u.Groups {
			groups[g] = true
		}
	}
	for _, e := range s.st.acl {
		match := (e.Type == "user" && e.UGID == p.UserID) || (e.Type == "group" && groups[e.UGID]) ||
			(e.Type == "token" && e.UGID == p.authID())
		if !match {
			continue
		}
		seen[e.Path] = true
		if pl, ok := strings.CutPrefix(e.Path, "/pool/"); ok {
			for _, g := range s.st.guests {
				if g.Pool == pl {
					seen["/vms/"+strconv.Itoa(g.VMID)] = true
				}
			}
			if pool := s.st.pools[pl]; pool != nil {
				for _, st := range pool.Storages {
					seen["/storage/"+st] = true
				}
			}
		}
	}
	return sortedKeys(seen)
}

func handlePermissions(c *ctx) (any, *apiError) {
	target := c.who
	if uid := c.str("userid"); uid != "" && uid != c.who.authID() {
		userid, tok, _ := strings.Cut(uid, "!")
		owned := userid == c.who.UserID && c.who.TokenName == ""
		if !owned {
			if err := c.require("/access", "Sys.Audit"); err != nil {
				return nil, err
			}
		}
		u := c.s.st.users[userid]
		if u == nil {
			return nil, internalErr("no such user ('%s')", userid)
		}
		target = &principal{UserID: userid}
		if tok != "" {
			tk := u.Tokens[tok]
			if tk == nil {
				return nil, internalErr("no such token '%s' for user '%s'", tok, userid)
			}
			target.TokenName, target.Privsep = tok, tk.Privsep
		}
	}
	// Each privilege maps to whether it propagates: what a child path would still get.
	toMap := func(path string) map[string]int {
		m := map[string]int{}
		sub := func(p string) map[string]bool { return c.s.privsAt(target, strings.TrimSuffix(p, "/")+"/\x00child") }
		child := sub(path)
		if pool := c.s.poolPathFor(path); pool != "" {
			for pv := range sub(pool) {
				child[pv] = true
			}
		}
		for pv := range c.s.privsAt(target, path) {
			m[pv] = 0
			if child[pv] {
				m[pv] = 1
			}
		}
		return m
	}
	out := map[string]map[string]int{}
	if path := c.str("path"); path != "" {
		out[path] = toMap(path)
		return out, nil
	}
	for _, path := range c.s.permissionPaths(target) {
		out[path] = toMap(path)
	}
	return out, nil
}
