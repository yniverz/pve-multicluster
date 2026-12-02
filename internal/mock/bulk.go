package mock

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Bulk guest actions: node startall/stopall/suspendall/migrateall and the PVE 9 datacenter API
// /cluster/bulk-action/guest/*. Each runs as one worker task that starts the guests' own tasks
// (through the regular power and migrate handlers) and fails when one of them fails, like PVE:
// "Some guests failed to start: 100, 101".

var bulkVerb = map[string][2]string{
	"start":    {"Starting", "start"},
	"shutdown": {"Shutting down", "shutdown"},
	"suspend":  {"Suspending", "suspend"},
	"migrate":  {"Migrating", "migrate"},
}

// bulkPick resolves the `vms` list (or every guest of the node when empty) to guests, sorted by VMID.
func (c *ctx) bulkPick(node string) ([]*guest, *apiError) {
	var out []*guest
	ids := splitList(c.str("vms"))
	if len(ids) == 0 {
		for _, g := range c.s.st.guests {
			if node == "" || g.Node == node {
				out = append(out, g)
			}
		}
	}
	for _, id := range ids {
		vmid, err := strconv.Atoi(id)
		if err != nil {
			return nil, paramErr1("vms", fmt.Sprintf("invalid format - value '%s' does not look like a valid VM ID", id))
		}
		g := c.s.st.guests[vmid]
		if g == nil || (node != "" && g.Node != node) {
			continue // PVE ignores IDs that are not (on this node)
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VMID < out[j].VMID })
	return out, nil
}

// bulkSub runs one guest's action through its regular handler and returns the UPID or the error.
func (c *ctx) bulkSub(g *guest, action string, params map[string]string) (string, *apiError) {
	sub := &ctx{s: c.s, r: c.r, who: c.who, method: "POST",
		vars: map[string]string{"node": g.Node, "vmid": strconv.Itoa(g.VMID)}, params: params}
	var h handlerFunc
	if action == "migrate" {
		sub.path = fmt.Sprintf("/nodes/%s/%s/%d/migrate", g.Node, g.Type, g.VMID)
		h = handleMigrate(g.Type)
	} else {
		sub.path = fmt.Sprintf("/nodes/%s/%s/%d/status/%s", g.Node, g.Type, g.VMID, action)
		h = handlePower(g.Type, action)
	}
	res, err := h(sub)
	if err != nil {
		return "", err
	}
	upid, _ := res.(string)
	return upid, nil
}

// runBulk starts the parent task on taskNode and the guests' tasks.
func (c *ctx) runBulk(taskNode, ttype, action string, gs []*guest, params func(*guest) map[string]string) string {
	s := c.s
	verb := bulkVerb[action]
	ids := make([]string, len(gs))
	for i, g := range gs {
		ids[i] = strconv.Itoa(g.VMID)
	}
	// The datacenter API logs a summary line first; node stopall names each guest with its timeout.
	var lines []taskLine
	if strings.HasPrefix(ttype, "bulk-") {
		lines = append(lines, taskLine{0, fmt.Sprintf("%s guests: %s", verb[0], strings.Join(ids, ", "))})
	}
	var subs []*task
	var failed []string
	end := 300 * time.Millisecond
	for _, g := range gs {
		line := fmt.Sprintf("%s %s %d", verb[0], guestKind(g), g.VMID)
		if ttype == "stopall" {
			timeout := c.str("timeout")
			if timeout == "" {
				timeout = "180"
			}
			line = fmt.Sprintf("Stopping %s %d (timeout = %s seconds)", guestKind(g), g.VMID, timeout)
		}
		lines = append(lines, taskLine{50 * time.Millisecond, line})
		upid, err := c.bulkSub(g, action, params(g))
		if err != nil {
			lines = append(lines, taskLine{60 * time.Millisecond, fmt.Sprintf("WARN: %d %s", err.Status, err.Message)})
			failed = append(failed, strconv.Itoa(g.VMID))
			continue
		}
		if t := s.st.taskByID[upid]; t != nil {
			subs = append(subs, t)
			if d := t.End.Sub(s.clock.Now()) + 200*time.Millisecond; d > end {
				end = d
			}
		}
	}
	t := s.startTask(taskNode, ttype, "", c.who.authID(), end, lines, func() string {
		bad := append([]string(nil), failed...)
		for _, st := range subs {
			if st.ExitStatus != "OK" {
				bad = append(bad, st.ID)
			}
		}
		if len(bad) == 0 {
			return "OK"
		}
		sort.Strings(bad)
		return fmt.Sprintf("Some guests failed to %s: %s", verb[1], strings.Join(bad, ", "))
	})
	return t.UPID
}

// bulkGuests filters the picked guests to those the action applies to.
func bulkGuests(gs []*guest, action, target string, explicit, onbootOnly bool) []*guest {
	var out []*guest
	for _, g := range gs {
		if action != "migrate" && g.isTemplate() {
			continue
		}
		switch action {
		case "start":
			if !explicit && g.running() {
				continue
			}
			if onbootOnly && g.Config["onboot"] != "1" {
				continue
			}
		case "shutdown":
			if !explicit && !g.running() {
				continue
			}
		case "suspend":
			if g.Type != "qemu" || (!explicit && !g.running()) {
				continue
			}
		case "migrate":
			if g.Node == target {
				continue
			}
		}
		out = append(out, g)
	}
	return out
}

func (c *ctx) bulkParams(action string, todisk bool) func(*guest) map[string]string {
	return func(g *guest) map[string]string {
		p := map[string]string{}
		switch action {
		case "shutdown":
			force := "1"
			if v, ok := c.params["force-stop"]; ok && v != "" {
				force = v
			}
			p["forceStop"] = force
			if v := c.str("timeout"); v != "" {
				p["timeout"] = v
			}
		case "suspend":
			if todisk {
				p["todisk"] = "1"
			}
		case "migrate":
			p["target"] = c.str("target")
			if v := c.str("with-local-disks"); v != "" {
				p["with-local-disks"] = v
			}
			if g.running() {
				if g.Type == "qemu" {
					p["online"] = "1"
				} else {
					p["restart"] = "1"
				}
			}
		}
		return p
	}
}

func (c *ctx) bulkTarget(action string) *apiError {
	if action != "migrate" {
		return nil
	}
	n := c.s.st.nodeByName[c.str("target")]
	if n == nil {
		return paramErr1("target", fmt.Sprintf("no such cluster node '%s'", c.str("target")))
	}
	if !n.Online {
		return internalErr("target node '%s' is not online", n.Name)
	}
	return nil
}

var nodeBulkType = map[string]string{"start": "startall", "shutdown": "stopall", "suspend": "suspendall", "migrate": "migrateall"}

// handleNodeBulk: POST /nodes/{node}/{startall,stopall,suspendall,migrateall}. Guests already in the
// wanted state are skipped silently; startall without `force` starts only guests with onboot.
func handleNodeBulk(action string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, err := c.node()
		if err != nil {
			return nil, err
		}
		if !n.Online {
			return nil, errf(595, "no route to host")
		}
		if err := c.bulkTarget(action); err != nil {
			return nil, err
		}
		if action == "migrate" && c.str("target") == n.Name {
			return nil, internalErr("target is local node.")
		}
		picked, err := c.bulkPick(n.Name)
		if err != nil {
			return nil, err
		}
		force, _ := c.boolParam("force")
		gs := bulkGuests(picked, action, c.str("target"), false, action == "start" && !force)
		return c.runBulk(n.Name, nodeBulkType[action], action, gs, c.bulkParams(action, true)), nil
	}
}

// handleClusterBulk: POST /cluster/bulk-action/guest/{action} (PVE 9). Listed guests are acted on
// even when already in the state (start then fails for them, as on PVE).
func handleClusterBulk(action string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if err := c.bulkTarget(action); err != nil {
			return nil, err
		}
		picked, err := c.bulkPick("")
		if err != nil {
			return nil, err
		}
		explicit := c.str("vms") != ""
		todisk, _ := c.boolParam("to-disk")
		gs := bulkGuests(picked, action, c.str("target"), explicit, false)
		node := ""
		for _, name := range c.s.sortedNodeNames() {
			if c.s.st.nodeByName[name].Online {
				node = name
				break
			}
		}
		return c.runBulk(node, "bulk-"+action, action, gs, c.bulkParams(action, todisk)), nil
	}
}

func handleBulkIndex(c *ctx) (any, *apiError) {
	return []map[string]any{{"name": "guest"}}, nil
}

func handleBulkGuestIndex(c *ctx) (any, *apiError) {
	return []map[string]any{{"name": "start"}, {"name": "shutdown"}, {"name": "migrate"}, {"name": "suspend"}}, nil
}
