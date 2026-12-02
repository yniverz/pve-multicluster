package mock

import (
	"fmt"
	"sort"
	"strconv"
	"time"
)

func handleVersion(c *ctx) (any, *apiError) {
	v := c.s.ver
	m := map[string]any{"version": v.version, "release": v.release, "repoid": v.repoid}
	if con, ok := c.s.st.options["console"]; ok {
		m["console"] = con
	}
	return m, nil
}

func handleRootIndex(c *ctx) (any, *apiError) {
	return index("subdir", "version", "cluster", "nodes", "storage", "access", "pools"), nil
}

func handleClusterIndex(c *ctx) (any, *apiError) {
	names := []string{"log", "options", "resources", "replication", "tasks", "backup", "backup-info", "ha", "acme",
		"ceph", "jobs", "mapping", "metrics", "notifications", "sdn", "firewall", "config", "nextid", "status"}
	if c.s.major >= 9 {
		names = append(names, "bulk-action", "qemu")
	}
	sort.Strings(names)
	return index("name", names...), nil
}

func handleClusterStatus(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	st := c.s.st
	var out []map[string]any
	if st.clusterName != "" {
		online := 0
		for _, n := range st.nodes {
			if n.Online {
				online++
			}
		}
		out = append(out, map[string]any{
			"type": "cluster", "id": "cluster", "name": st.clusterName, "nodes": len(st.nodes),
			"quorate": boolInt(online*2 > len(st.nodes)), "version": st.configVer,
		})
		if c.s.major >= 9 {
			out[0]["cluster-id"] = st.clusterID
		}
	}
	for i, n := range st.nodes {
		e := map[string]any{
			"type": "node", "id": "node/" + n.Name, "name": n.Name, "nodeid": n.ID, "ip": n.IP,
			"online": boolInt(n.Online), "local": boolInt(i == 0), "level": "",
		}
		if n.ID == 1 && st.clusterName != "" { // matches handleNodeSubscription
			e["level"] = "c"
		}
		if st.clusterName == "" {
			e["cluster-id"] = st.clusterID
			delete(e, "nodeid")
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *Server) nodeResource(n *node, now time.Time) map[string]any {
	m := map[string]any{
		"id": "node/" + n.Name, "type": "node", "node": n.Name, "status": "online", "level": "",
		"maxcpu": n.Threads, "maxmem": n.MemTotal, "maxdisk": n.RootTotal, "cgroup-mode": 2,
	}
	if !n.Online {
		m["status"] = "offline"
		return m
	}
	m["cpu"] = s.nodeCPU(n, now)
	m["mem"] = s.nodeMemUsed(n, now)
	m["disk"] = s.nodeRootUsed(n)
	m["uptime"] = int64(now.Sub(n.BootTime).Seconds())
	if s.major >= 9 {
		m["host-arch"] = "x86_64"
	}
	return m
}

func (s *Server) guestResource(g *guest, now time.Time) map[string]any {
	e := s.guestListEntry(g, now)
	delete(e, "cpus")
	delete(e, "qmpstatus")
	delete(e, "pid")
	delete(e, "maxswap")
	delete(e, "swap")
	e["id"] = g.Type + "/" + strconv.Itoa(g.VMID)
	e["type"] = g.Type
	e["node"] = g.Node
	e["maxcpu"] = guestCPUs(g)
	e["template"] = boolInt(g.isTemplate())
	if n := s.st.nodeByName[g.Node]; n != nil && !n.Online {
		// nothing is known about guests on a node that is down
		e["status"] = "unknown"
		for _, k := range []string{"cpu", "mem", "uptime", "diskread", "diskwrite", "netin", "netout"} {
			delete(e, k)
		}
	}
	if g.Pool != "" {
		e["pool"] = g.Pool
	}
	if g.HA != nil {
		e["hastate"] = g.HA.State
	}
	return e
}

func (s *Server) storageResource(st *storage, n *node) map[string]any {
	used := s.storageUsed(st, n.Name)
	m := map[string]any{
		"id": "storage/" + n.Name + "/" + st.ID, "type": "storage", "storage": st.ID, "node": n.Name,
		"status": "available", "plugintype": st.Type, "content": st.Content, "shared": boolInt(st.Shared),
		"disk": used, "maxdisk": st.Total,
	}
	if st.Disabled || !n.Online {
		m["status"] = "unknown"
	}
	return m
}

func handleClusterResources(c *ctx) (any, *apiError) {
	typ, err := c.enumParamOpt("type", "vm", "storage", "node", "sdn")
	// PVE 9 lists SDN zones as type "network" (checked on 9.3.1); 8.4 uses type "sdn".
	if err != nil {
		return nil, err
	}
	s := c.s
	now := s.clock.Now()
	out := []map[string]any{}
	if typ == "" || typ == "vm" {
		for _, id := range s.sortedVMIDs() {
			g := s.st.guests[id]
			if s.canAll(c.who, "/vms/"+strconv.Itoa(id), "VM.Audit") {
				out = append(out, s.guestResource(g, now))
			}
		}
	}
	if typ == "" || typ == "node" {
		for _, n := range s.st.nodes {
			if s.canAll(c.who, "/nodes/"+n.Name, "Sys.Audit") {
				out = append(out, s.nodeResource(n, now))
			}
		}
	}
	if typ == "" || typ == "storage" {
		for _, n := range s.st.nodes {
			for _, st := range s.st.storages {
				if st.onNode(n.Name) && s.canAny(c.who, "/storage/"+st.ID, "Datastore.Audit", "Datastore.AllocateSpace") {
					out = append(out, s.storageResource(st, n))
				}
			}
		}
	}
	if typ == "" {
		for _, id := range sortedKeys(s.st.pools) {
			if s.canAll(c.who, "/pool/"+id, "Pool.Audit") {
				out = append(out, map[string]any{"id": "/pool/" + id, "type": "pool", "pool": id})
			}
		}
	}
	if typ == "" || typ == "sdn" {
		for _, n := range s.st.nodes {
			zones := append([]string{"localnetwork"}, sortedKeys(s.st.sdn.run["zones"])...)
			for _, zid := range zones {
				z := s.st.sdn.run["zones"][zid]
				if z != nil && !zoneOnNode(z, n.Name) {
					continue
				}
				if !s.canAny(c.who, "/sdn/zones/"+zid, "SDN.Audit", "SDN.Allocate") {
					continue
				}
				status := "ok"
				if z != nil && s.zoneBroken(n, z) {
					status = "error"
				}
				e := map[string]any{"id": "sdn/" + n.Name + "/" + zid, "type": "sdn", "sdn": zid, "node": n.Name, "status": status}
				if c.s.major >= 9 {
					e = map[string]any{"id": "network/" + n.Name + "/zone/" + zid, "type": "network", "network": zid, "network-type": "zone", "node": n.Name, "status": status}
				}
				if z != nil {
					e["zone-type"] = objStr(z, "type")
				}
				out = append(out, e)
			}
		}
		if c.s.major >= 9 {
			out = append(out, s.fabricResources(c)...)
		}
	}
	return out, nil
}

func (c *ctx) enumParamOpt(name string, allowed ...string) (string, *apiError) {
	if c.str(name) == "" {
		return "", nil
	}
	return c.enumParam(name, "", allowed...)
}

// --- options / nextid ---

func (s *Server) allTags() []string {
	set := map[string]bool{}
	for _, g := range s.st.guests {
		for _, t := range splitList(g.Config["tags"]) {
			set[t] = true
		}
	}
	return sortedKeys(set)
}

func handleNextID(c *ctx) (any, *apiError) {
	if c.str("vmid") != "" {
		id, err := parseVMID(c.str("vmid"))
		if err != nil {
			return nil, err
		}
		if c.s.st.guests[id] != nil {
			return nil, paramErr1("vmid", fmt.Sprintf("VM %d already exists", id))
		}
		return strconv.Itoa(id), nil
	}
	lower, upper := 100, 1000000
	if nid, ok := c.s.st.options["next-id"].(string); ok {
		p := parseProp(nid)
		if v, err := strconv.Atoi(p.get("lower")); err == nil {
			lower = v
		}
		if v, err := strconv.Atoi(p.get("upper")); err == nil {
			upper = v
		}
	}
	for id := lower; id < upper; id++ {
		if c.s.st.guests[id] == nil {
			// PVE returns the id as a JSON string.
			return strconv.Itoa(id), nil
		}
	}
	return nil, internalErr("unable to get any free VMID in range [%d, %d]", lower, upper)
}

// --- pools ---

func (s *Server) poolMembers(p *pool, typ string, now time.Time) []map[string]any {
	out := []map[string]any{}
	for _, id := range s.sortedVMIDs() {
		g := s.st.guests[id]
		if g.Pool != p.ID || typ != "" && g.Type != typ {
			continue
		}
		out = append(out, s.guestResource(g, now))
	}
	if typ == "" || typ == "storage" {
		for _, sid := range p.Storages {
			st := s.storageByID(sid)
			if st == nil {
				continue
			}
			// one entry, from the node that answers (9.3.1), not one per node
			for _, n := range s.st.nodes {
				if st.onNode(n.Name) {
					out = append(out, s.storageResource(st, n))
					break
				}
			}
		}
	}
	if typ == "" || typ == "network" {
		for _, n := range p.Networks {
			m := poolNetRe.FindStringSubmatch(n)
			if m == nil {
				continue
			}
			text := fmt.Sprintf("VNet %s (zone %s), untagged", m[2], m[1])
			switch m[3] {
			case "":
			case "*":
				text = fmt.Sprintf("VNet %s (zone %s), any VLAN tag", m[2], m[1])
			default:
				text = fmt.Sprintf("VNet %s (zone %s), VLAN %s", m[2], m[1], m[3])
			}
			out = append(out, map[string]any{"id": "network/" + n, "type": "network", "network": n, "network-type": "vnet", "text": text})
		}
	}
	return out
}

func handlePools(c *ctx) (any, *apiError) {
	typ, err := c.enumParamOpt("type", "qemu", "lxc", "storage", "network")
	if err != nil {
		return nil, err
	}
	now := c.s.clock.Now()
	if pid := c.str("poolid"); pid != "" {
		if err := c.require("/pool/"+pid, "Pool.Audit"); err != nil {
			return nil, err
		}
		p := c.s.st.pools[pid]
		if p == nil {
			return nil, internalErr("pool '%s' does not exist", pid)
		}
		e := map[string]any{"poolid": p.ID, "members": c.s.poolMembers(p, typ, now)}
		if p.Comment != "" {
			e["comment"] = p.Comment
		}
		return []map[string]any{e}, nil
	}
	out := []map[string]any{}
	for _, id := range sortedKeys(c.s.st.pools) {
		if !c.s.canAll(c.who, "/pool/"+id, "Pool.Audit") {
			continue
		}
		p := c.s.st.pools[id]
		e := map[string]any{"poolid": id}
		if p.Comment != "" {
			e["comment"] = p.Comment
		}
		out = append(out, e)
	}
	return out, nil
}

func handlePoolGet(c *ctx) (any, *apiError) {
	pid := c.vars["poolid"]
	if err := c.require("/pool/"+pid, "Pool.Audit"); err != nil {
		return nil, err
	}
	p := c.s.st.pools[pid]
	if p == nil {
		return nil, internalErr("pool '%s' does not exist", pid)
	}
	typ, err := c.enumParamOpt("type", "qemu", "lxc", "storage", "network")
	if err != nil {
		return nil, err
	}
	e := map[string]any{"poolid": p.ID, "members": c.s.poolMembers(p, typ, c.s.clock.Now())}
	if p.Comment != "" {
		e["comment"] = p.Comment
	}
	return e, nil
}

// --- SDN (read-only basics) ---

func handleSDNFabrics(c *ctx) (any, *apiError) {
	if err := c.require("/sdn/fabrics", "SDN.Audit"); err != nil {
		return nil, err
	}
	return index("subdir", "fabric", "node", "all"), nil
}

func handleSDNFabricList(c *ctx) (any, *apiError) {
	return []map[string]any{}, nil
}

func handleSDNFabricAll(c *ctx) (any, *apiError) {
	return map[string]any{"fabrics": []any{}, "nodes": []any{}}, nil
}
