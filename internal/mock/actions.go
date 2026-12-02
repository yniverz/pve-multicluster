package mock

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Guest actions: clone, convert to template, migrate, destroy. Behaviour follows the API schema and
// what PVE 9.3 returns; messages are the ones PVE shows.

// guestDisks lists the disk keys with a volume (unused included).
func guestDisks(g *guest, conf map[string]string) []string {
	var out []string
	for _, k := range sortedKeys(conf) {
		if isDiskKey(g.Type, k) && diskVolume(conf[k]) != "" && !strings.Contains(conf[k], "media=cdrom") {
			out = append(out, k)
		}
	}
	return out
}

func (s *Server) localDisk(vol string) bool {
	st := s.storageByID(strings.SplitN(vol, ":", 2)[0])
	return st != nil && !st.Shared
}

func handleClone(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Clone")
		if err != nil {
			return nil, err
		}
		s := c.s
		newid, perr := parseVMID(c.str("newid"))
		if perr != nil {
			return nil, paramErr1("newid", "invalid VMID")
		}
		if s.st.guests[newid] != nil {
			return nil, internalErr("unable to create %s %d: config file already exists", guestKind(g), newid)
		}
		target := c.str("target")
		if target == "" {
			target = g.Node
		}
		if n := s.st.nodeByName[target]; n == nil || !n.Online {
			return nil, paramErr1("target", fmt.Sprintf("no such cluster node '%s'", target))
		}
		full, hasFull := c.boolParamOK("full")
		if !hasFull {
			full = !g.isTemplate()
		}
		if !full && !g.isTemplate() {
			return nil, internalErr("linked clone feature is only available for templates")
		}
		store := c.str("storage")
		if store != "" && !full {
			return nil, paramErr1("storage", "option is only allowed with full clone")
		}
		conf := copyMap(g.Config)
		if sn := c.str("snapname"); sn != "" && sn != "current" {
			snap := g.Snapshots[sn]
			if snap == nil {
				return nil, internalErr("snapshot '%s' does not exist", sn)
			}
			conf = copyMap(snap.Config)
		}
		for _, k := range []string{"lock", "parent", "template", "vmstate"} {
			delete(conf, k)
		}
		for _, k := range guestDisks(g, conf) {
			if strings.HasPrefix(k, "unused") {
				delete(conf, k)
				continue
			}
			if target != g.Node && s.localDisk(diskVolume(conf[k])) && store == "" {
				return nil, internalErr("can't clone %s to node '%s' (%s uses local storage)", guestKind(g), target, guestKind(g))
			}
		}
		name := c.str("name")
		nameKey := "name"
		if typ == "lxc" {
			name, nameKey = c.str("hostname"), "hostname"
		}
		if name == "" {
			name = fmt.Sprintf("Copy-of-%s-%s", map[string]string{"qemu": "VM", "lxc": "CT"}[typ], g.Config[nameKey])
		}
		if !dnsNameRe.MatchString(name) {
			return nil, paramErr1(nameKey, "invalid format - value does not look like a valid DNS name")
		}
		conf[nameKey] = name
		if d := c.str("description"); d != "" {
			conf["description"] = d
		}
		// new disks (same size), new MAC addresses
		now := s.clock.Now().Unix()
		for _, k := range guestDisks(g, conf) {
			p := parseProp(conf[k])
			vol := diskVolume(conf[k])
			size := parseSize(p.get("size"))
			if v := s.findVolume(vol); v != nil {
				size = v.Size
			}
			on := store
			if on == "" {
				on = strings.SplitN(vol, ":", 2)[0]
			}
			nv, aerr := s.allocVolume(on, target, newid, typ, size, now)
			if aerr != nil {
				return nil, aerr
			}
			if p.first != "" {
				p.first = nv.VolID
			} else {
				p.set("volume", nv.VolID)
			}
			conf[k] = p.String()
		}
		for _, k := range sortedKeys(conf) {
			if strings.HasPrefix(k, "net") && idxRe.MatchString(k) {
				conf[k] = macRe.ReplaceAllStringFunc(conf[k], func(m string) string {
					return m[:strings.Index(m, "=")+1] + s.randomMAC()
				})
			}
		}
		delete(conf, "vmgenid")
		conf["lock"] = "clone"
		ng := &guest{VMID: newid, Type: typ, Node: target, Status: "stopped", Config: conf,
			Pending: map[string]string{}, Snapshots: map[string]*snapshot{}, Pool: c.str("pool"), MemFrac: g.MemFrac, Load: g.Load}
		s.st.guests[newid] = ng
		g.Config["lock"] = "clone"
		lines := []taskLine{{100 * time.Millisecond, fmt.Sprintf("create %s clone of drives", map[bool]string{true: "full", false: "linked"}[full])}}
		t := s.startTask(g.Node, taskPrefix(typ)+"clone", strconv.Itoa(g.VMID), c.who.authID(), 1500*time.Millisecond, lines, func() string {
			delete(ng.Config, "lock")
			delete(g.Config, "lock")
			return "OK"
		})
		return t.UPID, nil
	}
}

var volVMRe = regexp.MustCompile(`:(\d+/)?vm-(\d+)-disk-`)

func handleTemplate(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Allocate")
		if err != nil {
			return nil, err
		}
		if g.isTemplate() {
			return nil, internalErr("you can't convert a template to a template")
		}
		if g.running() {
			return nil, internalErr("you can't convert a %s to template if %s is running", map[string]string{"qemu": "vm", "lxc": "CT"}[typ], map[string]string{"qemu": "vm", "lxc": "CT"}[typ])
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		convert := func() {
			for _, k := range guestDisks(g, g.Config) {
				vol := diskVolume(g.Config[k])
				nvol := volVMRe.ReplaceAllString(vol, ":${1}base-${2}-disk-")
				if v := c.s.findVolume(vol); v != nil {
					v.VolID = nvol
				}
				g.Config[k] = strings.Replace(g.Config[k], vol, nvol, 1)
			}
			g.Config["template"] = "1"
		}
		if typ == "lxc" {
			convert()
			return nil, nil
		}
		t := c.s.startTask(g.Node, "qmtemplate", strconv.Itoa(g.VMID), c.who.authID(), 800*time.Millisecond, nil, func() string {
			convert()
			return "OK"
		})
		return t.UPID, nil
	}
}

// handleMigratePrecondition: GET /nodes/{node}/{qemu,lxc}/{vmid}/migrate. Like PVE 9.3.1, a VM's
// not_allowed_nodes also lists the allowed nodes (with no reasons); containers answer with dashes.
func handleMigratePrecondition(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Migrate")
		if err != nil {
			return nil, err
		}
		s := c.s
		var vols []string
		for _, k := range guestDisks(g, g.Config) {
			vols = append(vols, diskVolume(g.Config[k]))
		}
		allowed := []string{}
		notAllowed := map[string]any{}
		for _, name := range s.sortedNodeNames() {
			n := s.st.nodeByName[name]
			if name == g.Node || !n.Online {
				continue
			}
			var missing []string
			for _, vol := range vols {
				st := s.storageByID(strings.SplitN(vol, ":", 2)[0])
				if st != nil && st.Shared && !st.onNode(name) && !slices.Contains(missing, st.ID) {
					missing = append(missing, st.ID)
				}
			}
			if len(missing) > 0 {
				key := "unavailable_storages"
				notAllowed[name] = map[string]any{key: missing}
				continue
			}
			allowed = append(allowed, name)
			if typ == "qemu" {
				notAllowed[name] = map[string]any{}
			}
		}
		if typ == "lxc" {
			return map[string]any{"running": boolInt(g.running()), "allowed-nodes": allowed, "not-allowed-nodes": notAllowed}, nil
		}
		local := []map[string]any{}
		for _, k := range guestDisks(g, g.Config) {
			vol := diskVolume(g.Config[k])
			if s.localDisk(vol) {
				e := map[string]any{"volid": vol, "is_unused": boolInt(strings.HasPrefix(k, "unused"))}
				if v := s.findVolume(vol); v != nil {
					e["size"] = v.Size
				}
				local = append(local, e)
			}
		}
		localRes := []string{}
		for _, k := range sortedKeys(g.Config) {
			if (strings.HasPrefix(k, "hostpci") || strings.HasPrefix(k, "usb")) && !strings.Contains(g.Config[k], "mapping=") {
				localRes = append(localRes, k)
			}
		}
		out := map[string]any{
			"running": boolInt(g.running()), "allowed_nodes": allowed, "not_allowed_nodes": notAllowed,
			"local_disks": local, "local_resources": localRes, "mapped-resources": []string{}, "mapped-resource-info": map[string]any{},
		}
		if s.major >= 9 {
			out["has-dbus-vmstate"] = 1
		}
		return out, nil
	}
}

func handleMigrate(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Migrate")
		if err != nil {
			return nil, err
		}
		s := c.s
		target := c.str("target")
		n := s.st.nodeByName[target]
		if n == nil {
			return nil, paramErr1("target", fmt.Sprintf("no such cluster node '%s'", target))
		}
		if target == g.Node {
			return nil, internalErr("target is local node.")
		}
		if !n.Online {
			return nil, internalErr("target node '%s' is not online", target)
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		online, _ := c.boolParam("online")
		restart, _ := c.boolParam("restart")
		if g.running() {
			if typ == "qemu" && !online {
				return nil, internalErr("can't migrate running VM without --online")
			}
			if typ == "lxc" && !restart {
				return nil, internalErr("lxc live migration is currently not implemented")
			}
		}
		storeParam := map[string]string{"qemu": "targetstorage", "lxc": "target-storage"}[typ]
		toStore := c.str(storeParam)
		if toStore == "1" {
			toStore = ""
		}
		if toStore != "" {
			if st := s.storageByID(toStore); st == nil || !st.onNode(target) {
				return nil, paramErr1(storeParam, fmt.Sprintf("storage '%s' is not available on node '%s'", toStore, target))
			}
		}
		withLocal, _ := c.boolParam("with-local-disks")
		var local []string
		for _, k := range guestDisks(g, g.Config) {
			if s.localDisk(diskVolume(g.Config[k])) {
				local = append(local, k)
			}
		}
		if typ == "qemu" {
			for _, k := range sortedKeys(g.Config) {
				if (strings.HasPrefix(k, "hostpci") || strings.HasPrefix(k, "usb")) && !strings.Contains(g.Config[k], "mapping=") {
					return nil, internalErr("can't migrate VM which uses local devices: %s", k)
				}
			}
		}
		if typ == "qemu" && g.running() && len(local) > 0 && !withLocal {
			return nil, internalErr("can't migrate local disk '%s': can't live migrate attached local disks without with-local-disks option", diskVolume(g.Config[local[0]]))
		}
		conntrack, _ := c.boolParam("with-conntrack-state")
		ttype := map[string]string{"qemu": "qmigrate", "lxc": "vzmigrate"}[typ]
		kind := map[string]string{"qemu": "vm", "lxc": "ct"}[typ]

		// HA-managed guests: PVE hands the request to the HA manager, which migrates the guest itself.
		if g.HA != nil && g.HA.State != "ignored" {
			lines := []taskLine{{100 * time.Millisecond, fmt.Sprintf("Requesting HA migration for %s %d to node %s", strings.ToUpper(kind), g.VMID, target)}}
			t := s.startTask(g.Node, "hamigrate", strconv.Itoa(g.VMID), c.who.authID(), 300*time.Millisecond, lines, func() string {
				s.runMigration(g, target, ttype, "root@pam", local, toStore, conntrack && g.running())
				return "OK"
			})
			return t.UPID, nil
		}
		t := s.runMigration(g, target, ttype, c.who.authID(), local, toStore, conntrack && g.running())
		return t.UPID, nil
	}
}

// runMigration starts the migration task: moves the guest, and local disks (to toStore if set).
func (s *Server) runMigration(g *guest, target, ttype, user string, local []string, toStore string, conntrack bool) *task {
	n := s.st.nodeByName[target]
	g.Config["lock"] = "migrate"
	lines := []taskLine{
		{100 * time.Millisecond, fmt.Sprintf("starting migration of %s %d to node '%s' (%s)", guestKind(g), g.VMID, target, n.IP)},
	}
	for _, k := range local {
		vol := diskVolume(g.Config[k])
		dest := vol
		if toStore != "" {
			dest = toStore + ":…"
		}
		lines = append(lines, taskLine{400 * time.Millisecond, fmt.Sprintf("copying local disk '%s' to '%s'", vol, dest)})
	}
	if conntrack {
		lines = append(lines, taskLine{900 * time.Millisecond, "migrating conntrack state"})
	}
	lines = append(lines, taskLine{1500 * time.Millisecond, "migration finished successfully"})
	return s.startTask(g.Node, ttype, strconv.Itoa(g.VMID), user, 2*time.Second, lines, func() string {
		delete(g.Config, "lock")
		for _, k := range local {
			vol := diskVolume(g.Config[k])
			v := s.findVolume(vol)
			if toStore != "" && !strings.HasPrefix(vol, toStore+":") {
				size := int64(1 << 30)
				if v != nil {
					size = v.Size
				}
				nv, err := s.allocVolume(toStore, target, g.VMID, g.Type, size, s.clock.Now().Unix())
				if err == nil {
					s.deleteVolume(vol)
					p := parseProp(g.Config[k])
					if p.first != "" {
						p.first = nv.VolID
					} else {
						p.set("volume", nv.VolID)
					}
					g.Config[k] = p.String()
					continue
				}
			}
			if v != nil {
				v.Node = target
			}
		}
		g.Node = target
		return "OK"
	})
}

func handleDestroy(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Allocate")
		if err != nil {
			return nil, err
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		if g.running() {
			return nil, internalErr("%s %d is running - destroy failed", guestKind(g), g.VMID)
		}
		if g.Config["protection"] == "1" {
			return nil, internalErr("can't remove %s %d - protection mode enabled", guestKind(g), g.VMID)
		}
		purge, _ := c.boolParam("purge")
		if g.HA != nil && !purge {
			return nil, internalErr("unable to remove %s %d - used in HA resources and purge parameter not set.", guestKind(g), g.VMID)
		}
		unref, _ := c.boolParam("destroy-unreferenced-disks")
		s := c.s
		g.Config["lock"] = "destroyed"
		ttype := map[string]string{"qemu": "qmdestroy", "lxc": "vzdestroy"}[typ]
		t := s.startTask(g.Node, ttype, strconv.Itoa(g.VMID), c.who.authID(), 800*time.Millisecond,
			[]taskLine{{100 * time.Millisecond, fmt.Sprintf("purging %s %d", guestKind(g), g.VMID)}}, func() string {
				for _, k := range guestDisks(g, g.Config) {
					s.deleteVolume(diskVolume(g.Config[k]))
				}
				if unref {
					var keep []*volume
					for _, v := range s.st.volumes {
						if v.VMID == g.VMID && (v.Content == "images" || v.Content == "rootdir") {
							continue
						}
						keep = append(keep, v)
					}
					s.st.volumes = keep
				}
				if g.HA != nil {
					s.haPurgeRules(g.HA.SID) // purge also removes the guest from HA rules (9.1+)
				}
				delete(s.st.guests, g.VMID)
				delete(s.st.firewall, "vm/"+strconv.Itoa(g.VMID))
				return "OK"
			})
		return t.UPID, nil
	}
}

// boolParamOK reads a boolean parameter and says whether it was given at all.
func (c *ctx) boolParamOK(name string) (bool, bool) {
	if v, ok := c.params[name]; !ok || v == "" {
		return false, false
	}
	b, _ := c.boolParam(name)
	return b, true
}

func (s *Server) sortedNodeNames() []string {
	out := make([]string, 0, len(s.st.nodes))
	for _, n := range s.st.nodes {
		out = append(out, n.Name)
	}
	sort.Strings(out)
	return out
}

// snapshotStorage: storage types that can snapshot a volume (file storages only with qcow2).
var snapshotStorage = privSet(strings.Fields("lvmthin rbd zfspool btrfs"))

// handleFeature: GET /nodes/{node}/{qemu,lxc}/{vmid}/feature. Like PVE 9.3.1, VMs also list the
// nodes that have the guest's storages; containers answer with hasFeature only.
func handleFeature(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Audit")
		if err != nil {
			return nil, err
		}
		feature := c.str("feature")
		if feature != "snapshot" && feature != "clone" && feature != "copy" {
			return nil, paramErr1("feature", fmt.Sprintf("value '%s' does not have a value in the enumeration 'snapshot, clone, copy'", feature))
		}
		s := c.s
		has := s.hasFeature(g, feature)
		out := map[string]any{"hasFeature": boolInt(has)}
		if typ == "qemu" {
			nodes := []string{}
			for _, name := range s.sortedNodeNames() {
				nodes = append(nodes, name)
			}
			out["nodes"] = nodes
		}
		return out, nil
	}
}

// hasFeature: whether every volume of the guest supports the feature (snapshot, clone, copy).
func (s *Server) hasFeature(g *guest, feature string) bool {
	typ := g.Type
	has := true
	for _, k := range sortedKeys(g.Config) {
		if !isDiskKey(g.Type, k) || strings.HasPrefix(k, "unused") || strings.Contains(g.Config[k], "media=cdrom") {
			continue
		}
		val := g.Config[k]
		first := parseProp(val).first
		if first == "" {
			first = parseProp(val).get("volume")
		}
		if strings.HasPrefix(first, "/") { // passed-through device or bind mount
			if typ == "qemu" || feature != "snapshot" {
				has = false
			}
			continue
		}
		vol := diskVolume(val)
		if vol == "" {
			continue
		}
		st := s.storageByID(strings.SplitN(vol, ":", 2)[0])
		if st == nil {
			has = false
			continue
		}
		switch feature {
		case "snapshot":
			if !snapshotStorage[st.Type] && !strings.HasSuffix(vol, ".qcow2") {
				has = false
			}
		case "clone":
			if !g.isTemplate() || !snapshotStorage[st.Type] && !strings.HasSuffix(vol, ".qcow2") {
				has = false
			}
		}
	}
	return has
}
