package mock

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) storageByID(id string) *storage {
	for _, st := range s.st.storages {
		if st.ID == id {
			return st
		}
	}
	return nil
}

func contentHas(content, want string) bool {
	for _, c := range strings.Split(content, ",") {
		if c == want {
			return true
		}
	}
	return false
}

// volumesOn returns volumes visible on node for storage st.
func (s *Server) volumesOn(st *storage, nodeName string) []*volume {
	var out []*volume
	for _, v := range s.st.volumes {
		if v.Storage != st.ID {
			continue
		}
		if !st.Shared && v.Node != nodeName {
			continue
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) storageUsed(st *storage, nodeName string) int64 {
	used := st.BaseUsed
	for _, v := range s.volumesOn(st, nodeName) {
		if v.Used > 0 {
			used += v.Used
		} else {
			used += v.Size
		}
	}
	if used > st.Total {
		used = st.Total
	}
	return used
}

func (s *Server) findVolume(volid string) *volume {
	for _, v := range s.st.volumes {
		if v.VolID == volid {
			return v
		}
	}
	return nil
}

func (s *Server) deleteVolume(volid string) {
	for i, v := range s.st.volumes {
		if v.VolID == volid {
			s.st.volumes = append(s.st.volumes[:i], s.st.volumes[i+1:]...)
			return
		}
	}
}

var volNameRe = regexp.MustCompile(`(?:vm|subvol|base)-(\d+)-disk-(\d+)`)

// allocVolume creates a new guest volume like PVE's storage layer names them.
func (s *Server) allocVolume(storeID, nodeName string, vmid int, typ string, size int64, now int64) (*volume, *apiError) {
	st := s.storageByID(storeID)
	if st == nil {
		return nil, internalErr("storage '%s' does not exist", storeID)
	}
	if !st.onNode(nodeName) {
		return nil, internalErr("storage '%s' is not available on node '%s'", storeID, nodeName)
	}
	content := "images"
	if typ == "lxc" {
		content = "rootdir"
	}
	if !contentHas(st.Content, content) {
		return nil, internalErr("storage '%s' does not support content-type '%s'", storeID, content)
	}
	used := map[int]bool{}
	marker := "-" + strconv.Itoa(vmid) + "-disk-"
	for _, v := range s.st.volumes {
		if v.Storage != storeID || v.VMID != vmid && !strings.Contains(v.VolID, marker) {
			continue
		}
		if m := volNameRe.FindStringSubmatch(v.VolID); m != nil && m[1] == strconv.Itoa(vmid) {
			n, _ := strconv.Atoi(m[2])
			used[n] = true
		}
	}
	n := 0
	for used[n] {
		n++
	}
	v := &volume{Storage: storeID, Size: size, VMID: vmid, Content: content, CTime: now}
	if !st.Shared {
		v.Node = nodeName
	}
	switch st.Type {
	case "dir", "nfs", "cifs", "cephfs", "btrfs":
		v.Format = "qcow2"
		if typ == "lxc" {
			v.Format = "raw"
		}
		v.VolID = fmt.Sprintf("%s:%d/vm-%d-disk-%d.%s", storeID, vmid, vmid, n, v.Format)
		v.Used = size / 10
	case "zfspool":
		v.Format = "raw"
		name := "vm"
		if typ == "lxc" {
			v.Format, name = "subvol", "subvol"
		}
		v.VolID = fmt.Sprintf("%s:%s-%d-disk-%d", storeID, name, vmid, n)
	default:
		v.Format = "raw"
		v.VolID = fmt.Sprintf("%s:vm-%d-disk-%d", storeID, vmid, n)
	}
	if size > st.Total-s.storageUsed(st, nodeName) {
		return nil, internalErr("not enough free space on storage '%s'", storeID)
	}
	s.st.volumes = append(s.st.volumes, v)
	return v, nil
}

var cloudinitRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9\-_.]*):cloudinit$`)
var allocRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9\-_.]*):(\d+(?:\.\d+)?)$`)

// processDiskValue turns "storage:SIZE,opts" into a newly allocated volume
// reference and validates references to existing volumes.
func (s *Server) processDiskValue(g *guest, key, val string, now int64) (string, *apiError) {
	if strings.HasPrefix(key, "unused") {
		if s.findVolume(val) == nil {
			return "", paramErr1(key, fmt.Sprintf("unable to parse volume ID '%s'", val))
		}
		return val, nil
	}
	p := parseProp(val)
	if p.first == "" && p.get("volume") != "" {
		p.first = p.get("volume")
		delete(p.vals, "volume")
		for i, k := range p.keys {
			if k == "volume" {
				p.keys = append(p.keys[:i], p.keys[i+1:]...)
				break
			}
		}
	}
	if ci := cloudinitRe.FindStringSubmatch(p.first); ci != nil {
		// STORAGE:cloudinit allocates the Cloud-Init drive image.
		st := s.storageByID(ci[1])
		if st == nil {
			return "", internalErr("storage '%s' does not exist", ci[1])
		}
		v := &volume{Storage: st.ID, Size: 4 << 20, VMID: g.VMID, Content: "images", CTime: now, Format: "raw",
			VolID: fmt.Sprintf("%s:vm-%d-cloudinit", st.ID, g.VMID)}
		if !st.Shared {
			v.Node = g.Node
		}
		s.st.volumes = append(s.st.volumes, v)
		return v.VolID + ",media=cdrom", nil
	}
	m := allocRe.FindStringSubmatch(p.first)
	if m == nil {
		if vol := diskVolume(val); vol != "" && s.findVolume(vol) == nil {
			return "", internalErr("volume '%s' does not exist", vol)
		}
		return val, nil
	}
	gib, _ := strconv.ParseFloat(m[2], 64)
	size := int64(gib * float64(1<<30))
	if src := p.get("import-from"); src != "" {
		// STORAGE:0,import-from=VOLUME copies an existing image; the size comes from the source.
		if _, d := s.importSource(src); d != nil {
			size = d.Size // a disk of an OVA/OVF or ESXi guest
		} else {
			sv := s.findVolume(src)
			if sv == nil {
				return "", internalErr("%s: volume '%s' does not exist", key, src)
			}
			if sv.Content != "import" && sv.Content != "images" && sv.Content != "rootdir" || sv.Import != nil ||
				sv.Format == "ova" || sv.Format == "ovf" || sv.Format == "vmx" {
				return "", paramErr1(key, fmt.Sprintf("invalid format - format error\n%s.import-from: '%s' is not an importable image", key, src))
			}
			size = sv.Size
		}
		delete(p.vals, "import-from")
		for i, k := range p.keys {
			if k == "import-from" {
				p.keys = append(p.keys[:i], p.keys[i+1:]...)
				break
			}
		}
	}
	switch key {
	case "efidisk0":
		size = 4 << 20
		if p.get("efitype") != "4m" {
			size = 128 << 10
		}
		// new disks with pre-enrolled keys come with the 2023 certificates (9.3.1)
		if p.get("pre-enrolled-keys") == "1" && p.get("ms-cert") == "" && s.major >= 9 {
			p.set("ms-cert", "2023k")
		}
	case "tpmstate0":
		size = 4 << 20
	}
	if size <= 0 {
		return "", paramErr1(key, "invalid size")
	}
	v, err := s.allocVolume(m[1], g.Node, g.VMID, g.Type, size, now)
	if err != nil {
		return "", err
	}
	// file-level storages take the requested image format
	if f := p.get("format"); f != "" && f != v.Format && strings.HasSuffix(v.VolID, "."+v.Format) {
		v.VolID = strings.TrimSuffix(v.VolID, v.Format) + f
		v.Format = f
	}
	p.first = v.VolID
	p.set("size", formatSize(size))
	sort.Strings(p.keys)
	return p.String(), nil
}

// processNetValue fills in a MAC address like PVE does for new NICs.
func (s *Server) processNetValue(g *guest, key, val string) (string, *apiError) {
	p := parseProp(val)
	if g.Type == "lxc" {
		if p.get("name") == "" {
			return "", paramErr1(key, "missing property - 'name'")
		}
		if p.get("hwaddr") == "" {
			p.set("hwaddr", s.randomMAC())
		}
		if p.get("type") == "" {
			p.set("type", "veth")
		}
		p.first = ""
		sort.Strings(p.keys)
		return p.String(), nil
	}
	models := []string{"virtio", "e1000", "e1000e", "rtl8139", "vmxnet3"}
	if p.first != "" {
		ok := false
		for _, m := range models {
			if p.first == m {
				ok = true
			}
		}
		if !ok {
			return "", paramErr1(key, fmt.Sprintf("invalid format - format error\n%s.model: value '%s' does not have a value in the enumeration '%s'", key, p.first, strings.Join(models, ", ")))
		}
		mac := p.get("macaddr")
		if mac == "" {
			mac = s.randomMAC()
		} else if !macAddrRe.MatchString(mac) {
			return "", badMAC(key)
		}
		delete(p.vals, "macaddr")
		p.first = p.first + "=" + mac
		return p.String(), nil
	}
	for _, m := range models {
		if mac, ok := p.vals[m]; ok {
			if !macAddrRe.MatchString(mac) {
				return "", badMAC(key)
			}
			return val, nil
		}
	}
	return "", paramErr1(key, "invalid format - missing property 'model'")
}

var macAddrRe = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$`)

func badMAC(key string) *apiError {
	return paramErr1(key, fmt.Sprintf("invalid format - format error\n%s.macaddr: value does not match the regex pattern", key))
}

func (s *Server) randomMAC() string {
	return fmt.Sprintf("BC:24:11:%02X:%02X:%02X", s.rnd.Intn(256), s.rnd.Intn(256), s.rnd.Intn(256))
}

// --- handlers ---

func storageEntry(s *Server, st *storage) map[string]any {
	m := storageConfig(st)
	m["digest"] = s.defDigest()
	return m
}

// storageConfig is a storage definition as storage.cfg holds it (secrets are kept elsewhere).
func storageConfig(st *storage) map[string]any {
	m := map[string]any{
		"storage": st.ID,
		"type":    st.Type,
		"content": st.Content,
	}
	if st.Shared {
		m["shared"] = 1
	}
	if st.Nodes != nil {
		m["nodes"] = strings.Join(st.Nodes, ",")
	}
	if st.Disabled {
		m["disable"] = 1
	}
	for k, v := range st.Extra {
		m[k] = v
	}
	return m
}

func handleStorageList(c *ctx) (any, *apiError) {
	typ := c.str("type")
	out := []map[string]any{}
	for _, st := range c.s.st.storages {
		if typ != "" && st.Type != typ {
			continue
		}
		if !c.s.canAny(c.who, "/storage/"+st.ID, "Datastore.Audit", "Datastore.AllocateSpace") {
			continue
		}
		out = append(out, storageEntry(c.s, st))
	}
	return out, nil
}

func handleStorageGet(c *ctx) (any, *apiError) {
	id := c.vars["storage"]
	if err := c.requireAny("/storage/"+id, "Datastore.Audit", "Datastore.AllocateSpace"); err != nil {
		return nil, err
	}
	st := c.s.storageByID(id)
	if st == nil {
		return nil, internalErr("storage '%s' does not exist", id)
	}
	return storageEntry(c.s, st), nil
}

func (s *Server) nodeStorageStatus(st *storage, nodeName string) map[string]any {
	used := s.storageUsed(st, nodeName)
	m := map[string]any{
		"storage": st.ID,
		"type":    st.Type,
		"content": st.Content,
		"active":  1,
		"enabled": 1,
		"shared":  0,
		"total":   st.Total,
		"used":    used,
		"avail":   st.Total - used,
	}
	if st.Shared {
		m["shared"] = 1
	}
	if st.Disabled {
		m["enabled"], m["active"] = 0, 0
		delete(m, "total")
		delete(m, "used")
		delete(m, "avail")
	}
	return m
}

func handleNodeStorage(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	content := c.str("content")
	onlyEnabled, _ := c.boolParam("enabled")
	withFormat, _ := c.boolParam("format")
	only := c.str("storage")
	target := c.str("target")
	if target != "" && c.s.st.nodeByName[target] == nil {
		return nil, paramErr1("target", "no such cluster node '"+target+"'")
	}
	out := []map[string]any{}
	for _, st := range c.s.st.storages {
		if !st.onNode(n.Name) || only != "" && st.ID != only {
			continue
		}
		// another target node: only shared storages that node can reach as well
		if target != "" && target != n.Name && (!st.Shared || !st.onNode(target)) {
			continue
		}
		if !c.s.canAny(c.who, "/storage/"+st.ID, "Datastore.Audit", "Datastore.AllocateSpace") {
			continue
		}
		if content != "" {
			ok := false
			for _, ct := range splitList(content) {
				if contentHas(st.Content, ct) {
					ok = true
				}
			}
			if !ok {
				continue
			}
		}
		if onlyEnabled && st.Disabled {
			continue
		}
		m := c.s.nodeStorageStatus(st, n.Name)
		if tot, ok := m["total"].(int64); ok && tot > 0 {
			m["used_fraction"] = float64(m["used"].(int64)) / float64(tot)
		}
		if withFormat {
			// 9.3.1 sends both shapes: format = [{fmt: 1, …}, default] and formats = {supported, default}
			sup, def := storageFormats(st)
			set := map[string]any{}
			for _, f := range sup {
				set[f] = 1
			}
			m["format"] = []any{set, def}
			m["formats"] = map[string]any{"supported": sup, "default": def}
		}
		out = append(out, m)
	}
	return out, nil
}

// storageFormats lists the image formats a storage takes and its default.
func storageFormats(st *storage) ([]string, string) {
	switch st.Type {
	case "dir", "nfs", "cifs", "cephfs", "btrfs", "glusterfs":
		def := "qcow2"
		if f, ok := st.Extra["format"].(string); ok && f != "" {
			def = f
		}
		return []string{"raw", "qcow2", "vmdk"}, def
	case "zfspool":
		return []string{"raw", "subvol"}, "raw"
	case "lvm":
		if v := fmt.Sprint(st.Extra["snapshot-as-volume-chain"]); v == "1" || v == "true" {
			return []string{"raw", "qcow2"}, "raw"
		}
	}
	return []string{"raw"}, "raw"
}

func (c *ctx) nodeStorage() (*node, *storage, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, nil, err
	}
	id := c.vars["storage"]
	if err := c.requireAny("/storage/"+id, "Datastore.Audit", "Datastore.AllocateSpace"); err != nil {
		return nil, nil, err
	}
	st := c.s.storageByID(id)
	if st == nil {
		return nil, nil, internalErr("storage '%s' does not exist", id)
	}
	if !st.onNode(n.Name) {
		return nil, nil, internalErr("storage '%s' is not available on node '%s'", id, n.Name)
	}
	return n, st, nil
}

func handleNodeStorageIndex(c *ctx) (any, *apiError) {
	if _, _, err := c.nodeStorage(); err != nil {
		return nil, err
	}
	return index("subdir", "content", "download-url", "file-restore", "import-metadata", "prunebackups", "rrd", "rrddata", "status", "upload"), nil
}

func handleNodeStorageStatus(c *ctx) (any, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	m := c.s.nodeStorageStatus(st, n.Name)
	delete(m, "storage")
	return m, nil
}

func handleNodeStorageContent(c *ctx) (any, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	content := c.str("content")
	vmid, err := c.intParam("vmid", 0)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, v := range c.s.volumesOn(st, n.Name) {
		if content != "" && v.Content != content {
			continue
		}
		if vmid != 0 && v.VMID != vmid {
			continue
		}
		if v.VMID != 0 && !c.s.canAny(c.who, "/vms/"+strconv.Itoa(v.VMID), "VM.Audit") &&
			!c.s.canAll(c.who, "/storage/"+st.ID, "Datastore.Allocate") {
			continue
		}
		m := map[string]any{
			"volid":   v.VolID,
			"format":  v.Format,
			"size":    v.Size,
			"content": v.Content,
			"ctime":   v.CTime,
		}
		if v.Used > 0 {
			m["used"] = v.Used
		}
		if v.Format == "vmx" && v.Size == 0 {
			delete(m, "size") // ESXi guests (verify: what 9.3 lists for them)
		}
		if v.VMID != 0 {
			m["vmid"] = v.VMID
		}
		if c.s.major >= 9 {
			// 9.x tells guest volumes apart (PVE 9.3.1 sends vtype on every guest volume)
			switch v.Content {
			case "images":
				m["vtype"] = "vm-vol"
				if strings.Contains(v.VolID, "-state-") {
					m["vtype"] = "vm-state"
				}
			case "rootdir":
				m["vtype"] = "ct-vol"
			}
		}
		if v.Notes != "" {
			// multi-line notes: only the first line, as PVE returns them in lists
			m["notes"], _, _ = strings.Cut(v.Notes, "\n")
		}
		if v.Protect {
			m["protected"] = 1
		}
		if v.Content == "backup" {
			m["subtype"] = backupType(v)
			if v.Encrypted != "" {
				m["encrypted"] = v.Encrypted
			}
			if v.Verified != "" {
				m["verification"] = map[string]any{"state": v.Verified,
					"upid": formatUPID(n.Name, 4242, 1, time.Unix(v.CTime+3600, 0), "verificationjob", st.ID+":v-1", "root@pam")}
			}
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["volid"].(string) < out[j]["volid"].(string) })
	return out, nil
}

func handleNodeStorageRRD(c *ctx) (any, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	tf, cf, err := rrdParams(c)
	if err != nil {
		return nil, err
	}
	total := st.Total
	used := c.s.storageUsed(st, n.Name)
	return c.s.rrdSeries(tf, cf, "storage/"+n.Name+"/"+st.ID, func(t int64, w func(string) float64) map[string]any {
		return map[string]any{"total": float64(total), "used": float64(used) * (0.97 + 0.03*w("u"))}
	}), nil
}
