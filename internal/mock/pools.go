package mock

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Pool writes as PVE 9.3.1 answers them: POST/PUT/DELETE /pools with `poolid` as parameter (the
// older /pools/{poolid} forms still work for top-level pools). Nested pools use '/' up to three
// levels, and the parent must exist. Members are guests (stored on the guest), storages and, since
// 9.3, SDN network entries. Unknown VMIDs and storages are accepted and ignored, as PVE does.

var poolLevelRe = regexp.MustCompile(`^[A-Za-z0-9.\-_]+$`)

// poolNetRe: 'vnet/<zone>/<vnet>[/<tag>|/*]'.
var poolNetRe = regexp.MustCompile(`^vnet/([^/]+)/([^/]+)(?:/(\d+|\*))?$`)

const poolMaxLevels = 3

// poolIDArg validates a pool ID; PVE answers a malformed one with an odd permission error.
func (c *ctx) poolIDArg(id string) *apiError {
	if id == "" {
		return paramErr1("poolid", "property is missing and it is not optional")
	}
	parts := strings.Split(id, "/")
	for _, p := range parts {
		if !poolLevelRe.MatchString(p) {
			return errf(http.StatusForbidden, "Permission check failed (, Pool.Allocate)")
		}
	}
	if len(parts) > poolMaxLevels {
		return paramErr1("poolid", fmt.Sprintf("invalid format - pool name '%s' nested too deeply (max levels = %d)", id, poolMaxLevels))
	}
	return nil
}

func handlePoolCreate(c *ctx) (any, *apiError) {
	id := c.str("poolid")
	if err := c.poolIDArg(id); err != nil {
		return nil, err
	}
	if err := c.require("/pool/"+id, "Pool.Allocate"); err != nil {
		return nil, err
	}
	st := c.s.st
	if st.pools[id] != nil {
		return nil, internalErr("create pool failed: pool '%s' already exists", id)
	}
	if i := strings.LastIndex(id, "/"); i > 0 && st.pools[id[:i]] == nil {
		return nil, internalErr("create pool failed: parent '%s' of pool '%s' does not exist", id[:i], id)
	}
	st.pools[id] = &pool{ID: id, Comment: c.str("comment")}
	return nil, nil
}

func (c *ctx) poolArg(verb string) (*pool, *apiError) {
	id := c.str("poolid")
	if id == "" {
		id = c.vars["poolid"]
	}
	if err := c.poolIDArg(id); err != nil {
		return nil, err
	}
	if err := c.require("/pool/"+id, "Pool.Allocate"); err != nil {
		return nil, err
	}
	p := c.s.st.pools[id]
	if p == nil {
		return nil, internalErr("%s failed: pool '%s' does not exist", verb, id)
	}
	return p, nil
}

func handlePoolUpdate(c *ctx) (any, *apiError) {
	p, err := c.poolArg("update pools")
	if err != nil {
		return nil, err
	}
	del, err := c.boolParam("delete")
	if err != nil {
		return nil, err
	}
	move, err := c.boolParam("allow-move")
	if err != nil {
		return nil, err
	}
	st := c.s.st
	var vmids []int
	for _, v := range splitList(c.str("vms")) {
		n, e := strconv.Atoi(v)
		if e != nil || n < 100 {
			return nil, paramErr1("vms", fmt.Sprintf("invalid format - value '%s' does not look like a valid VM ID", v))
		}
		vmids = append(vmids, n)
	}
	// check everything first, then change: PVE refuses the whole request
	for _, n := range vmids {
		g := st.guests[n]
		if g == nil {
			continue
		}
		if del && g.Pool != p.ID {
			return nil, internalErr("update pools failed: VM %d is not a pool member", n)
		}
		if !del && g.Pool != "" && g.Pool != p.ID && !move {
			return nil, internalErr("update pools failed: VM %d belongs already to pool '%s' and 'allow-move' is not set", n, g.Pool)
		}
	}
	for _, n := range vmids {
		if g := st.guests[n]; g != nil {
			if del {
				g.Pool = ""
			} else {
				g.Pool = p.ID
			}
		}
	}
	for _, sid := range splitList(c.str("storage")) {
		has := slices.Contains(p.Storages, sid)
		switch {
		case del && has:
			p.Storages = slices.DeleteFunc(p.Storages, func(x string) bool { return x == sid })
		case !del && !has && c.s.storageByID(sid) != nil:
			p.Storages = append(p.Storages, sid)
		}
	}
	if c.has("network") && !c.s.atLeast("9.3") {
		return nil, paramErr1("network", "property is not defined in schema and the schema does not allow additional properties")
	}
	if c.s.atLeast("9.3") {
		for _, n := range splitList(c.str("network")) {
			m := poolNetRe.FindStringSubmatch(n)
			if m == nil {
				return nil, paramErr1("network", fmt.Sprintf("invalid format - '%s' is not a valid network resource, expected 'vnet/<zone>/<vnet>[/<tag>|/*]'\n", n))
			}
			if c.s.st.sdn == nil || c.s.st.sdn.run["zones"][m[1]] == nil {
				return nil, internalErr("update pools failed: SDN zone '%s' does not exist or is not applied", m[1])
			}
			if v := c.s.st.sdn.run["vnets"][m[2]]; v == nil || v["zone"] != m[1] {
				return nil, internalErr("update pools failed: SDN vnet '%s' does not exist in zone '%s' or is not applied", m[2], m[1])
			}
		}
		for _, n := range splitList(c.str("network")) {
			has := slices.Contains(p.Networks, n)
			if del && has {
				p.Networks = slices.DeleteFunc(p.Networks, func(x string) bool { return x == n })
			} else if !del && !has {
				p.Networks = append(p.Networks, n)
			}
		}
	}
	if c.has("comment") {
		p.Comment = c.str("comment")
	}
	return nil, nil
}

func handlePoolDelete(c *ctx) (any, *apiError) {
	p, err := c.poolArg("delete pool")
	if err != nil {
		return nil, err
	}
	st := c.s.st
	for _, id := range sortedKeys(st.pools) {
		if strings.HasPrefix(id, p.ID+"/") {
			return nil, internalErr("delete pool failed: pool '%s' is not empty (contains pool '%s')", p.ID, id)
		}
	}
	for _, n := range c.s.sortedVMIDs() {
		if st.guests[n].Pool == p.ID {
			return nil, internalErr("delete pool failed: pool '%s' is not empty (contains VM %d)", p.ID, n)
		}
	}
	if len(p.Storages) > 0 {
		return nil, internalErr("delete pool failed: pool '%s' is not empty (contains storage '%s')", p.ID, p.Storages[0])
	}
	delete(st.pools, p.ID)
	// ACL entries on the pool go with it
	st.acl = slices.DeleteFunc(st.acl, func(a *aclEntry) bool { return a.Path == "/pool/"+p.ID })
	return nil, nil
}
