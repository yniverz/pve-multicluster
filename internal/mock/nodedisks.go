package mock

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Node disks with the shapes of PVE 9.3.1 (probed 2026-11-30): the disk list (with partitions),
// S.M.A.R.T., GPT init, wipe, and the LVM, LVM-thin, directory and ZFS panels.
//
//   - disks/list: a disk with partitions shows `used: "partitions"` with include-partitions, else
//     the usage of its first partition; partitions have type "partition" and `parent`. OSD disks
//     carry `osdid` as a string ("2"), `osdid-list` of strings and `bluestore`; others osdid -1.
//     `wearout` is a number or "N/A".
//   - An unknown device is 500 "not a valid block device" (smart, initgpt and every create); a
//     disk in use 500 "device '/dev/x' is already in use". Creates and removes run tasks
//     (lvmcreate, lvmthincreate, dircreate, zfscreate; lvmremove, lvmthinremove with ID vg-name,
//     dirremove, zfsremove); removing something that does not exist fails in the task ("no such
//     volume group 'x'", "no such thin pool vg/x", "command 'systemctl stop mnt-pve-x.mount' failed:
//     exit code 5", "command 'zpool destroy x' failed: exit code 1").
//   - wipedisk is root@pam's alone (a root token gets 403 "Permission check failed (user !=
//     root@pam)").
//   - GET zfs/{name} of an unknown pool is 500 "command '/sbin/zpool status -P x' failed: exit
//     code 1".

type mDisk struct {
	Dev, Type, Model, Serial, Vendor, WWN, ByID string
	Size                                        int64
	RPM                                         int
	Wearout                                     any // int or "N/A"
	Health                                      string
	GPT                                         bool
	Used                                        string // usage of the whole disk ("" = unused)
	OSD                                         int    // -1 = none
	Parts                                       []*mPart
}

type mPart struct {
	Dev, Used string
	Size      int64
	Mounted   bool
}

type mVG struct {
	Name    string
	PVs     []string
	Size    int64
	Free    int64
	LVCount int
}

type mThin struct {
	LV, VG                     string
	Size, Used, MetaSize, Meta int64
}

type mDir struct {
	Path, Device, Type, Options, Unit string
}

type mPool struct {
	Name, Raid, Health, Compression string
	Devices                         []string
	Size, Alloc                     int64
	Frag                            int
	Ashift                          int
	Scan                            string
}

type nodeDisks struct {
	Disks []*mDisk
	VGs   []*mVG
	Thins []*mThin
	Dirs  []*mDir
	Pools []*mPool
}

func (s *Server) disksOf(n *node) *nodeDisks {
	if s.st.disks == nil {
		s.st.disks = map[string]*nodeDisks{}
	}
	if d := s.st.disks[n.Name]; d != nil {
		return d
	}
	id := n.ID
	ser := fmt.Sprintf("S7DNNJ0W%03d%03dK", id, len(n.Name))
	d := &nodeDisks{}
	root := &mDisk{Dev: "/dev/nvme0n1", Type: "nvme", Model: "Samsung SSD 980 PRO 1TB", Serial: ser + "R", Vendor: "unknown",
		WWN: fmt.Sprintf("eui.002538b231a0%04d", id), ByID: "/dev/disk/by-id/nvme-Samsung_SSD_980_PRO_1TB_" + ser + "R",
		Size: 1000204886016, Wearout: 97, Health: "PASSED", GPT: true, OSD: -1, Parts: []*mPart{
			{Dev: "/dev/nvme0n1p1", Used: "BIOS boot", Size: 1031168},
			{Dev: "/dev/nvme0n1p2", Used: "EFI", Size: 1073741824},
			{Dev: "/dev/nvme0n1p3", Used: "ZFS", Size: 999129890816},
		}}
	data := &mDisk{Dev: "/dev/nvme1n1", Type: "nvme", Model: "Samsung SSD 990 PRO 2TB", Serial: ser, Vendor: "unknown",
		WWN: fmt.Sprintf("eui.0025384b21406%03d", 100+id), ByID: "/dev/disk/by-id/nvme-Samsung_SSD_990_PRO_2TB_" + ser,
		Size: 2000398934016, Wearout: 98, Health: "PASSED", GPT: true, Used: "LVM", OSD: -1}
	d.Disks = []*mDisk{root, data}
	d.Pools = []*mPool{{Name: "rpool", Raid: "single", Health: "ONLINE", Compression: "on", Devices: []string{"/dev/nvme0n1p3"},
		Size: 992137445376, Alloc: 41 * gib, Frag: 4, Ashift: 12,
		Scan: "scrub repaired 0B in 00:03:12 with 0 errors on Sun Nov  8 00:27:13 2026"}}
	d.VGs = []*mVG{{Name: "pve", PVs: []string{"/dev/nvme1n1"}, Size: 2000397795328, Free: 16 * gib, LVCount: 3}}
	d.Thins = []*mThin{{LV: "data", VG: "pve", Size: 1700 * gib, Used: 212 * gib, MetaSize: 16 * gib, Meta: 1 * gib}}
	if s.cephInstalled() {
		d.Disks = append(d.Disks, &mDisk{Dev: "/dev/sda", Type: "ssd", Model: "KINGSTON SEDC600M1920G", Serial: fmt.Sprintf("50026B7686%06d", id*111),
			Vendor: "ATA     ", WWN: fmt.Sprintf("0x50026b7686%06x", id), Size: 1920383410176, Wearout: 100, Health: "PASSED",
			Used: "LVM", OSD: id - 1})
		d.VGs = append(d.VGs, &mVG{Name: fmt.Sprintf("ceph-0d4c9a7e-%04d-4b1e-9c2f-5a6b7c8d9e0f", id), PVs: []string{"/dev/sda"},
			Size: 1920379994112, LVCount: 1})
	}
	hdd := func(dev string, i int) *mDisk {
		return &mDisk{Dev: dev, Type: "hdd", Model: "ST8000NM017B-2TJ103", Serial: fmt.Sprintf("WWZ4%04dX", id*7+i), Vendor: "ATA     ",
			WWN: fmt.Sprintf("0x5000c500e%06x%d", id, i), Size: 8001563222016, RPM: 7200, Wearout: "N/A", Health: "PASSED", OSD: -1}
	}
	d.Disks = append(d.Disks, hdd("/dev/sdb", 1), hdd("/dev/sdc", 2))
	scratch := &mDisk{Dev: "/dev/sdd", Type: "ssd", Model: "Micron_5300_MTFDDAK480TDS", Serial: fmt.Sprintf("2134302E%04d", id),
		Vendor: "ATA     ", WWN: fmt.Sprintf("0x500a07512e%06x", id), Size: 480103981056, Wearout: 91, Health: "PASSED", GPT: true, OSD: -1,
		Parts: []*mPart{{Dev: "/dev/sdd1", Used: "ext4", Size: 480102932480, Mounted: true}}}
	d.Disks = append(d.Disks, scratch)
	d.Dirs = []*mDir{{Path: "/mnt/pve/scratch", Device: "/dev/sdd1", Type: "ext4", Options: "defaults", Unit: "/etc/systemd/system/mnt-pve-scratch.mount"}}
	s.st.disks[n.Name] = d
	return d
}

// find returns the disk or partition with this device path.
func (d *nodeDisks) find(dev string) (*mDisk, *mPart) {
	for _, x := range d.Disks {
		if x.Dev == dev {
			return x, nil
		}
		for _, p := range x.Parts {
			if p.Dev == dev {
				return x, p
			}
		}
	}
	return nil, nil
}

func (x *mDisk) inUse() bool { return x.Used != "" || len(x.Parts) > 0 || x.OSD >= 0 }

func (x *mDisk) json(withParts bool, smart bool) map[string]any {
	m := map[string]any{"devpath": x.Dev, "type": x.Type, "model": x.Model, "serial": x.Serial, "vendor": x.Vendor, "wwn": x.WWN,
		"size": x.Size, "rpm": x.RPM, "wearout": x.Wearout, "gpt": boolInt(x.GPT), "osdid": -1, "osdid-list": nil}
	if x.ByID != "" {
		m["by_id_link"] = x.ByID
	}
	if smart {
		m["health"] = x.Health
	}
	if x.OSD >= 0 {
		m["osdid"], m["osdid-list"], m["bluestore"], m["osdencrypted"] = strconv.Itoa(x.OSD), []string{strconv.Itoa(x.OSD)}, 1, 0
	}
	switch {
	case x.Used != "":
		m["used"] = x.Used
	case len(x.Parts) > 0 && withParts:
		m["used"] = "partitions"
	case len(x.Parts) > 0:
		// without partitions PVE shows the usage of the first one
		m["used"] = x.Parts[0].Used
	}
	return m
}

func handleDiskList(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if !c.s.canAll(c.who, "/", "Sys.Audit") && !c.s.canAll(c.who, "/nodes/"+n.Name, "Sys.Audit") {
		return nil, permErr("/nodes/"+n.Name, "Sys.Audit")
	}
	parts, err := c.boolParam("include-partitions")
	if err != nil {
		return nil, err
	}
	skip, err := c.boolParam("skipsmart")
	if err != nil {
		return nil, err
	}
	typ := c.str("type")
	if typ != "" && typ != "unused" && typ != "journal_disks" {
		return nil, paramErr1("type", "value '"+typ+"' does not have a value in the enumeration 'unused, journal_disks'")
	}
	out := []map[string]any{}
	for _, x := range c.s.disksOf(n).Disks {
		if typ == "unused" && x.inUse() || typ == "journal_disks" && (x.Used != "" || x.OSD >= 0) {
			continue
		}
		out = append(out, x.json(parts, !skip))
		if parts {
			for _, p := range x.Parts {
				m := map[string]any{"devpath": p.Dev, "parent": x.Dev, "type": "partition", "size": p.Size, "gpt": boolInt(x.GPT),
					"osdid": -1, "osdid-list": nil, "used": p.Used}
				if p.Mounted {
					m["mounted"] = 1
				}
				out = append(out, m)
			}
		}
	}
	return out, nil
}

func (c *ctx) diskNode(priv string) (*node, *nodeDisks, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, nil, err
	}
	if err := c.require("/", priv); err != nil {
		return nil, nil, err
	}
	return n, c.s.disksOf(n), nil
}

func handleDiskSmart(c *ctx) (any, *apiError) {
	_, d, err := c.diskNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	x, _ := d.find(c.str("disk"))
	if x == nil {
		return nil, internalErr("not a valid block device")
	}
	if ho, _ := c.boolParam("healthonly"); ho {
		return map[string]any{"health": x.Health}, nil
	}
	if x.Type == "nvme" {
		return map[string]any{"type": "text", "health": x.Health, "text": "SMART/Health Information (NVMe Log 0x02)\n" +
			"Critical Warning:                   0x00\nTemperature:                        38 Celsius\nAvailable Spare:                    100%\n" +
			"Available Spare Threshold:          10%\nPercentage Used:                    2%\nData Units Read:                    18,342,117 [9.39 TB]\n" +
			"Data Units Written:                 24,005,812 [12.2 TB]\nPower Cycles:                       41\nPower On Hours:                     6,214\n" +
			"Unsafe Shutdowns:                   7\nMedia and Data Integrity Errors:    0\nError Information Log Entries:      0\n"}, nil
	}
	attr := func(id int, name string, v, w, th int, raw, flags string) map[string]any {
		return map[string]any{"id": fmt.Sprintf("%3d", id), "name": name, "value": v, "worst": w, "threshold": th, "raw": raw,
			"flags": flags, "fail": "-", "normalized": v}
	}
	attrs := []any{
		attr(1, "Raw_Read_Error_Rate", 83, 64, 44, "193476536", "POSR--"), attr(5, "Reallocated_Sector_Ct", 100, 100, 10, "0", "PO--CK"),
		attr(9, "Power_On_Hours", 93, 93, 0, "6214", "-O--CK"), attr(12, "Power_Cycle_Count", 100, 100, 20, "41", "-O--CK"),
		attr(194, "Temperature_Celsius", 34, 46, 0, "34 (0 18 0 0 0)", "-O---K"), attr(197, "Current_Pending_Sector", 100, 100, 0, "0", "-O--C-"),
		attr(199, "UDMA_CRC_Error_Count", 200, 200, 0, "0", "-OSRCK"),
	}
	return map[string]any{"type": "ata", "health": x.Health, "attributes": attrs}, nil
}

func (s *Server) diskTask(c *ctx, n *node, typ, id string, lines []string, finish func() string) string {
	tl := make([]taskLine, len(lines))
	for i, l := range lines {
		tl[i] = taskLine{time.Duration(i+1) * 150 * time.Millisecond, l}
	}
	t := s.startTask(n.Name, typ, id, c.who.authID(), time.Duration(len(lines)+2)*150*time.Millisecond, tl, finish)
	return t.UPID
}

// unusedDisk checks a device for a create: it must exist and be unused.
func (d *nodeDisks) unusedDisk(dev string) (*mDisk, *apiError) {
	x, p := d.find(dev)
	if x == nil {
		return nil, internalErr("not a valid block device")
	}
	if p != nil || x.inUse() {
		return nil, internalErr("device '%s' is already in use", dev)
	}
	return x, nil
}

func handleDiskInitGPT(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	dev := c.str("disk")
	x, aerr := d.unusedDisk(dev)
	if aerr != nil {
		return nil, aerr
	}
	return c.s.diskTask(c, n, "diskinit", strings.TrimPrefix(dev, "/dev/"), []string{"Creating new GPT entries in the GUID partition table (GPT).",
		"The operation has completed successfully."}, func() string {
		x.GPT = true
		return "OK"
	}), nil
}

func handleDiskWipe(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	if c.who.UserID != "root@pam" || c.who.TokenName != "" {
		return nil, errf(http.StatusForbidden, "Permission check failed (user != root@pam)")
	}
	dev := c.str("disk")
	x, p := d.find(dev)
	if x == nil {
		return nil, internalErr("not a valid block device")
	}
	if p != nil && (p.Used != "" && p.Used != "ext4" && p.Used != "xfs" || p.Mounted) || p == nil && (x.Used != "" || x.OSD >= 0 || x.mountedParts()) {
		return nil, internalErr("disk/partition '%s' is still in use (%s)", dev, d.usage(x, p))
	}
	return c.s.diskTask(c, n, "wipedisk", strings.TrimPrefix(dev, "/dev/"), []string{
		fmt.Sprintf("wiping block device %s", dev), "200+0 records in", "200+0 records out",
		"209715200 bytes (210 MB, 200 MiB) copied, 0.41 s, 512 MB/s"}, func() string {
		if p != nil {
			p.Used = ""
			return "OK"
		}
		x.Parts, x.GPT, x.Used = nil, false, ""
		return "OK"
	}), nil
}

func (x *mDisk) mountedParts() bool {
	for _, p := range x.Parts {
		if p.Mounted || p.Used == "ZFS" || p.Used == "LVM" {
			return true
		}
	}
	return false
}

func (d *nodeDisks) usage(x *mDisk, p *mPart) string {
	if p != nil {
		if p.Mounted {
			return "mounted"
		}
		return p.Used
	}
	if x.OSD >= 0 {
		return "Ceph OSD"
	}
	if x.Used != "" {
		return x.Used
	}
	return "partitions"
}

// --- LVM ---

func handleLVMList(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	vgs := []any{}
	add := func(name string, size, free int64, lvs int, pvs []string) {
		ch := []any{}
		for _, pv := range pvs {
			pfree := int64(0)
			if len(pvs) == 1 {
				pfree = free
			}
			ch = append(ch, map[string]any{"name": pv, "size": size / int64(len(pvs)), "free": pfree, "leaf": 1})
		}
		vgs = append(vgs, map[string]any{"name": name, "size": size, "free": free, "lvcount": lvs, "leaf": 0, "children": ch})
	}
	for _, vg := range d.VGs {
		add(vg.Name, vg.Size, vg.Free, vg.LVCount, vg.PVs)
	}
	// shared VGs on SAN LUNs the node sees
	for _, l := range c.s.st.san.luns {
		if l.VGName != "" && l.Paths[n.Name] != nil {
			add(l.VGName, l.Size, l.Size/2, 4, []string{c.s.lunDevpath(l, n.Name)})
		}
	}
	return map[string]any{"leaf": 0, "children": vgs}, nil
}

func (c *ctx) createCommon(d *nodeDisks) (name, dev string, x *mDisk, add bool, err *apiError) {
	name, dev = c.str("name"), c.str("device")
	if msg := storageIDError(name); msg != "" {
		return "", "", nil, false, paramErr1("name", msg)
	}
	if add, err = c.boolParam("add_storage"); err != nil {
		return
	}
	if add {
		if err = c.require("/storage", "Datastore.Allocate"); err != nil {
			return
		}
	}
	if x, err = d.unusedDisk(dev); err != nil {
		return
	}
	if add && c.s.storageByID(name) != nil {
		err = internalErr("storage ID '%s' already defined", name)
	}
	return
}

func storageIDError(id string) string {
	if id == "" {
		return "property is missing and it is not optional"
	}
	if !storageIDRe.MatchString(id) {
		return fmt.Sprintf("invalid format - storage ID '%s' contains illegal characters", id)
	}
	return ""
}

func (s *Server) addLocalStorage(n *node, st *storage) {
	st.Nodes = []string{n.Name}
	s.st.storages = append(s.st.storages, st)
}

func handleLVMCreate(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	// SAN LUNs (shared VG) are handled by the SAN code
	if x, _ := d.find(c.str("device")); x == nil {
		return handleCreateVG(c)
	}
	name, dev, x, add, err := c.createCommon(d)
	if err != nil {
		return nil, err
	}
	for _, vg := range d.VGs {
		if vg.Name == name {
			return nil, internalErr("volume group '%s' already exists", name)
		}
	}
	s := c.s
	return s.diskTask(c, n, "lvmcreate", name, []string{fmt.Sprintf("  Physical volume \"%s\" successfully created.", dev),
		fmt.Sprintf("  Volume group \"%s\" successfully created", name)}, func() string {
		x.Used = "LVM"
		d.VGs = append(d.VGs, &mVG{Name: name, PVs: []string{dev}, Size: x.Size - 4*1024*1024, Free: x.Size - 4*1024*1024})
		if add {
			s.addLocalStorage(n, &storage{ID: name, Type: "lvm", Content: "rootdir,images", Total: x.Size, Extra: map[string]any{"vgname": name, "shared": 0}})
		}
		return "OK"
	}), nil
}

// cleanupStorage removes this node from storages matching `match`, or the storage when it was
// for this node only.
func (s *Server) cleanupStorage(n *node, match func(st *storage) bool) {
	keep := s.st.storages[:0]
	for _, st := range s.st.storages {
		if !match(st) {
			keep = append(keep, st)
			continue
		}
		if st.Nodes != nil && len(st.Nodes) == 1 && st.Nodes[0] == n.Name {
			continue
		}
		nodes := st.Nodes
		if nodes == nil {
			nodes = s.sortedNodeNames()
		}
		var rest []string
		for _, x := range nodes {
			if x != n.Name {
				rest = append(rest, x)
			}
		}
		st.Nodes = rest
		keep = append(keep, st)
	}
	s.st.storages = keep
}

func (c *ctx) removeOpts() (cfg, disks bool, err *apiError) {
	if cfg, err = c.boolParam("cleanup-config"); err != nil {
		return
	}
	if cfg {
		if err = c.require("/storage", "Datastore.Allocate"); err != nil {
			return
		}
	}
	disks, err = c.boolParam("cleanup-disks")
	return
}

func (d *nodeDisks) release(devs []string, wipe bool) {
	for _, dev := range devs {
		x, p := d.find(dev)
		switch {
		case x == nil:
		case p != nil:
			p.Used, p.Mounted = "", false
			if wipe {
				p.Used = ""
			}
		default:
			x.Used = ""
			if wipe {
				x.Parts, x.GPT = nil, false
			}
		}
	}
}

func handleLVMRemove(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	cfg, wipe, err := c.removeOpts()
	if err != nil {
		return nil, err
	}
	name := c.vars["name"]
	s := c.s
	return s.diskTask(c, n, "lvmremove", name, []string{fmt.Sprintf("  Volume group \"%s\" successfully removed", name)}, func() string {
		for i, vg := range d.VGs {
			if vg.Name != name {
				continue
			}
			for _, t := range d.Thins {
				if t.VG == name {
					return fmt.Sprintf("volume group '%s' still has thin pool '%s'", name, t.LV)
				}
			}
			if strings.HasPrefix(name, "ceph-") {
				return fmt.Sprintf("  Logical volume %s/osd-block is in use.", name)
			}
			d.VGs = append(d.VGs[:i], d.VGs[i+1:]...)
			d.release(vg.PVs, wipe)
			if cfg {
				s.cleanupStorage(n, func(st *storage) bool { return st.Type == "lvm" && st.Extra["vgname"] == name })
			}
			return "OK"
		}
		return fmt.Sprintf("no such volume group '%s'", name)
	}), nil
}

// --- LVM-thin ---

func handleThinList(c *ctx) (any, *apiError) {
	_, d, err := c.diskNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, t := range d.Thins {
		out = append(out, map[string]any{"lv": t.LV, "vg": t.VG, "lv_size": t.Size, "used": t.Used, "metadata_size": t.MetaSize,
			"metadata_used": t.Meta, "lv_state": "a", "lv_type": "t"})
	}
	return out, nil
}

func handleThinCreate(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	name, dev, x, add, err := c.createCommon(d)
	if err != nil {
		return nil, err
	}
	for _, vg := range d.VGs {
		if vg.Name == name {
			return nil, internalErr("volume group '%s' already exists", name)
		}
	}
	s := c.s
	meta := x.Size / 100
	return s.diskTask(c, n, "lvmthincreate", name, []string{fmt.Sprintf("  Physical volume \"%s\" successfully created.", dev),
		fmt.Sprintf("  Volume group \"%s\" successfully created", name), fmt.Sprintf("  Logical volume \"%s\" created.", name)}, func() string {
		x.Used = "LVM"
		d.VGs = append(d.VGs, &mVG{Name: name, PVs: []string{dev}, Size: x.Size, Free: 0, LVCount: 1})
		d.Thins = append(d.Thins, &mThin{LV: name, VG: name, Size: x.Size - 2*meta, MetaSize: meta, Meta: meta / 50})
		if add {
			s.addLocalStorage(n, &storage{ID: name, Type: "lvmthin", Content: "rootdir,images", Total: x.Size - 2*meta,
				Extra: map[string]any{"vgname": name, "thinpool": name}})
		}
		return "OK"
	}), nil
}

func handleThinRemove(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	cfg, wipe, err := c.removeOpts()
	if err != nil {
		return nil, err
	}
	name, vgName := c.vars["name"], c.str("volume-group")
	if msg := storageIDError(vgName); msg != "" {
		return nil, paramErr1("volume-group", msg)
	}
	s := c.s
	return s.diskTask(c, n, "lvmthinremove", vgName+"-"+name, []string{fmt.Sprintf("  Logical volume \"%s\" successfully removed.", name)}, func() string {
		for i, t := range d.Thins {
			if t.LV != name || t.VG != vgName {
				continue
			}
			if vgName == "pve" && name == "data" {
				return "Logical volume pve/data in use."
			}
			d.Thins = append(d.Thins[:i], d.Thins[i+1:]...)
			if cfg {
				s.cleanupStorage(n, func(st *storage) bool {
					return st.Type == "lvmthin" && st.Extra["vgname"] == vgName && st.Extra["thinpool"] == name
				})
			}
			if wipe {
				for j, vg := range d.VGs {
					if vg.Name == vgName {
						d.VGs = append(d.VGs[:j], d.VGs[j+1:]...)
						d.release(vg.PVs, true)
						break
					}
				}
			}
			return "OK"
		}
		return fmt.Sprintf("no such thin pool %s/%s", vgName, name)
	}), nil
}

// --- directories ---

func handleDirList(c *ctx) (any, *apiError) {
	_, d, err := c.diskNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, x := range d.Dirs {
		out = append(out, map[string]any{"path": x.Path, "device": x.Device, "type": x.Type, "options": x.Options, "unitfile": x.Unit})
	}
	return out, nil
}

func handleDirCreate(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	fs, err := c.enumParam("filesystem", "ext4", "ext4", "xfs")
	if err != nil {
		return nil, err
	}
	name, dev, x, add, err := c.createCommon(d)
	if err != nil {
		return nil, err
	}
	path := "/mnt/pve/" + name
	unit := "mnt-pve-" + strings.ReplaceAll(name, "-", "\\x2d") + ".mount"
	for _, m := range d.Dirs {
		if m.Path == path {
			return nil, internalErr("unable to create mount unit - '/etc/systemd/system/%s' already exists", unit)
		}
	}
	s := c.s
	part := dev + "1"
	if strings.Contains(dev, "nvme") {
		part = dev + "p1"
	}
	return s.diskTask(c, n, "dircreate", name, []string{"Creating new GPT entries in the GUID partition table (GPT).",
		fmt.Sprintf("Creating filesystem with %d 4k blocks", x.Size/4096), "Writing superblocks and filesystem accounting information: done",
		fmt.Sprintf("Created symlink '/etc/systemd/system/multi-user.target.wants/%s'.", unit)}, func() string {
		x.GPT = true
		x.Parts = []*mPart{{Dev: part, Used: fs, Size: x.Size - 2*1024*1024, Mounted: true}}
		d.Dirs = append(d.Dirs, &mDir{Path: path, Device: part, Type: fs, Options: "defaults", Unit: "/etc/systemd/system/" + unit})
		if add {
			s.addLocalStorage(n, &storage{ID: name, Type: "dir", Content: "rootdir,images,iso,backup,vztmpl,snippets,import", Total: x.Size,
				Extra: map[string]any{"path": path, "is_mountpoint": "yes", "shared": 0}})
		}
		return "OK"
	}), nil
}

func handleDirRemove(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	cfg, wipe, err := c.removeOpts()
	if err != nil {
		return nil, err
	}
	name := c.vars["name"]
	path := "/mnt/pve/" + name
	s := c.s
	return s.diskTask(c, n, "dirremove", name, []string{"Removed '/etc/systemd/system/multi-user.target.wants/mnt-pve-" + name + ".mount'."}, func() string {
		for i, m := range d.Dirs {
			if m.Path != path {
				continue
			}
			d.Dirs = append(d.Dirs[:i], d.Dirs[i+1:]...)
			d.release([]string{m.Device}, wipe)
			if x, p := d.find(m.Device); p != nil && wipe {
				x.Parts, x.GPT = nil, false
			}
			if cfg {
				s.cleanupStorage(n, func(st *storage) bool { return st.Type == "dir" && st.Extra["path"] == path })
			}
			return "OK"
		}
		return fmt.Sprintf("command 'systemctl stop mnt-pve-%s.mount' failed: exit code 5", name)
	}), nil
}

// --- ZFS ---

func (p *mPool) json() map[string]any {
	free := p.Size - p.Alloc
	return map[string]any{"name": p.Name, "size": p.Size, "alloc": p.Alloc, "free": free, "frag": p.Frag, "dedup": 1, "health": p.Health}
}

func handleZFSList(c *ctx) (any, *apiError) {
	_, d, err := c.diskNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, p := range d.Pools {
		out = append(out, p.json())
	}
	return out, nil
}

func handleZFSDetail(c *ctx) (any, *apiError) {
	_, d, err := c.diskNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	name := c.vars["name"]
	for _, p := range d.Pools {
		if p.Name != name {
			continue
		}
		leaf := func(dev string) map[string]any {
			return map[string]any{"name": dev, "state": "ONLINE", "read": 0, "write": 0, "cksum": 0, "msg": "", "leaf": 1}
		}
		var vdevs []any
		group := map[string]string{"mirror": "mirror", "raid10": "mirror", "raidz": "raidz1", "raidz2": "raidz2", "raidz3": "raidz3",
			"draid": "draid1", "draid2": "draid2", "draid3": "draid3"}[p.Raid]
		switch {
		case group == "":
			for _, dev := range p.Devices {
				vdevs = append(vdevs, leaf(dev))
			}
		case p.Raid == "raid10":
			for i := 0; i+1 < len(p.Devices); i += 2 {
				vdevs = append(vdevs, map[string]any{"name": fmt.Sprintf("mirror-%d", i/2), "state": "ONLINE", "read": 0, "write": 0,
					"cksum": 0, "msg": "", "leaf": 0, "children": []any{leaf(p.Devices[i]), leaf(p.Devices[i+1])}})
			}
		default:
			ch := []any{}
			for _, dev := range p.Devices {
				ch = append(ch, leaf(dev))
			}
			vdevs = append(vdevs, map[string]any{"name": group + "-0", "state": "ONLINE", "read": 0, "write": 0, "cksum": 0, "msg": "",
				"leaf": 0, "children": ch})
		}
		out := map[string]any{"name": p.Name, "state": p.Health, "errors": "No known data errors", "leaf": 0,
			"children": []any{map[string]any{"name": p.Name, "state": p.Health, "read": 0, "write": 0, "cksum": 0, "msg": "",
				"leaf": 0, "children": vdevs}}}
		if p.Scan != "" {
			out["scan"] = p.Scan
		}
		return out, nil
	}
	return nil, internalErr("command '/sbin/zpool status -P %s' failed: exit code 1", name)
}

var raidMin = map[string]int{"single": 1, "mirror": 2, "raid10": 4, "raidz": 3, "raidz2": 4, "raidz3": 5}

func handleZFSCreate(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	name := c.str("name")
	if msg := storageIDError(name); msg != "" {
		return nil, paramErr1("name", msg)
	}
	raid, err := c.enumParam("raidlevel", "", "single", "mirror", "raid10", "raidz", "raidz2", "raidz3", "draid", "draid2", "draid3")
	if err != nil {
		return nil, err
	}
	comp, err := c.enumParam("compression", "on", "on", "off", "gzip", "lz4", "lzjb", "zle", "zstd")
	if err != nil {
		return nil, err
	}
	ashift, err := c.intParam("ashift", 12)
	if err != nil {
		return nil, err
	}
	if ashift < 9 || ashift > 16 {
		return nil, paramErr1("ashift", fmt.Sprintf("value must have a minimum value of 9 and a maximum value of 16"))
	}
	add, err := c.boolParam("add_storage")
	if err != nil {
		return nil, err
	}
	if add {
		if err := c.require("/storage", "Datastore.Allocate"); err != nil {
			return nil, err
		}
	}
	devs := splitList(c.str("devices"))
	if len(devs) == 0 {
		return nil, paramErr1("devices", "property is missing and it is not optional")
	}
	var disks []*mDisk
	for _, dev := range devs {
		x, aerr := d.unusedDisk(dev)
		if aerr != nil {
			return nil, aerr
		}
		disks = append(disks, x)
	}
	// device counts as PVE checks them (dRAID: data + parity + spares)
	if strings.HasPrefix(raid, "draid") {
		dc := c.str("draid-config")
		if dc == "" {
			return nil, paramErr1("draid-config", "draid-config is required for draid raidlevels")
		}
		p := parseProp(dc)
		data, _ := strconv.Atoi(p.get("data"))
		spares, _ := strconv.Atoi(p.get("spares"))
		parity := 1
		if raid != "draid" {
			parity, _ = strconv.Atoi(strings.TrimPrefix(raid, "draid"))
		}
		if need := data + parity + spares; len(devs) < need {
			return nil, internalErr("Wrong number of disks for '%s': %d data + %d parity + %d spares needs at least %d disks", raid, data, parity, spares, need)
		}
	} else {
		if c.str("draid-config") != "" {
			return nil, paramErr1("draid-config", "draid-config set without using dRAID level")
		}
		if len(devs) < raidMin[raid] || raid == "single" && len(devs) != 1 || raid == "raid10" && len(devs)%2 != 0 {
			return nil, internalErr("%s needs at least %d disks", raid, raidMin[raid])
		}
	}
	for _, p := range d.Pools {
		if p.Name == name {
			return nil, internalErr("pool '%s' already exists on node '%s'", name, n.Name)
		}
	}
	if add && c.s.storageByID(name) != nil {
		return nil, internalErr("storage ID '%s' already defined", name)
	}
	min := disks[0].Size
	for _, x := range disks {
		if x.Size < min {
			min = x.Size
		}
	}
	k := int64(len(devs))
	size := map[string]int64{"single": min, "mirror": min, "raid10": min * k / 2, "raidz": min * (k - 1), "raidz2": min * (k - 2),
		"raidz3": min * (k - 3)}[raid]
	if size == 0 {
		size = min * k / 2
	}
	s := c.s
	return s.diskTask(c, n, "zfscreate", name, []string{fmt.Sprintf("# /sbin/zpool create -o ashift=%d %s %s %s", ashift, name,
		strings.TrimPrefix(raid, "single"), strings.Join(devs, " ")), fmt.Sprintf("# /sbin/zfs set compression=%s %s", comp, name),
		fmt.Sprintf("# systemctl enable zfs-import@%s.service", name)}, func() string {
		for _, x := range disks {
			x.GPT, x.Used = true, "ZFS"
		}
		d.Pools = append(d.Pools, &mPool{Name: name, Raid: raid, Health: "ONLINE", Compression: comp, Devices: devs, Size: size,
			Alloc: 600 * 1024, Ashift: ashift})
		if add {
			s.addLocalStorage(n, &storage{ID: name, Type: "zfspool", Content: "rootdir,images", Total: size,
				Extra: map[string]any{"pool": name, "mountpoint": "/" + name}})
		}
		return "OK"
	}), nil
}

func handleZFSRemove(c *ctx) (any, *apiError) {
	n, d, err := c.diskNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	cfg, wipe, err := c.removeOpts()
	if err != nil {
		return nil, err
	}
	name := c.vars["name"]
	s := c.s
	return s.diskTask(c, n, "zfsremove", name, []string{"# /sbin/zpool destroy " + name}, func() string {
		for i, p := range d.Pools {
			if p.Name != name {
				continue
			}
			if name == "rpool" {
				return "cannot destroy 'rpool': pool is busy"
			}
			d.Pools = append(d.Pools[:i], d.Pools[i+1:]...)
			d.release(p.Devices, wipe)
			if cfg {
				s.cleanupStorage(n, func(st *storage) bool {
					pool, _ := st.Extra["pool"].(string)
					return st.Type == "zfspool" && (pool == name || strings.HasPrefix(pool, name+"/"))
				})
			}
			return "OK"
		}
		return fmt.Sprintf("command 'zpool destroy %s' failed: exit code 1", name)
	}), nil
}

func (s *Server) diskRoutes(r *router) {
	r.add("GET", "/nodes/{node}/disks/list", handleDiskList)
	r.add("GET", "/nodes/{node}/disks/smart", handleDiskSmart)
	r.add("POST", "/nodes/{node}/disks/initgpt", handleDiskInitGPT)
	r.add("PUT", "/nodes/{node}/disks/wipedisk", handleDiskWipe)
	r.add("GET", "/nodes/{node}/disks/lvm", handleLVMList)
	r.add("POST", "/nodes/{node}/disks/lvm", handleLVMCreate)
	r.add("DELETE", "/nodes/{node}/disks/lvm/{name}", handleLVMRemove)
	r.add("GET", "/nodes/{node}/disks/lvmthin", handleThinList)
	r.add("POST", "/nodes/{node}/disks/lvmthin", handleThinCreate)
	r.add("DELETE", "/nodes/{node}/disks/lvmthin/{name}", handleThinRemove)
	r.add("GET", "/nodes/{node}/disks/directory", handleDirList)
	r.add("POST", "/nodes/{node}/disks/directory", handleDirCreate)
	r.add("DELETE", "/nodes/{node}/disks/directory/{name}", handleDirRemove)
	r.add("GET", "/nodes/{node}/disks/zfs", handleZFSList)
	r.add("POST", "/nodes/{node}/disks/zfs", handleZFSCreate)
	r.add("GET", "/nodes/{node}/disks/zfs/{name}", handleZFSDetail)
	r.add("DELETE", "/nodes/{node}/disks/zfs/{name}", handleZFSRemove)
}
