package mock

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Disk operations: resize, move to another storage, unlink. Behaviour follows the API schema and
// what PVE 9.3 returns (all three run as tasks except unlink).

var sizeArgRe = regexp.MustCompile(`^(\+)?(\d+(?:\.\d+)?)([KMGT])?$`)

// diskOf returns the config value of a guest disk key, refusing keys that are no disks.
func (c *ctx) diskOf(g *guest, key, param string) (string, *apiError) {
	val, ok := g.effectiveConfig()[key]
	if ok && strings.HasPrefix(key, "unused") && c.str("target-vmid") != "" {
		return val, nil // unused volumes can be reassigned
	}
	if !ok {
		return "", paramErr1(param, fmt.Sprintf("unable to find disk '%s'", key))
	}
	if !isDiskKey(g.Type, key) || strings.HasPrefix(key, "unused") || strings.Contains(val, "media=cdrom") {
		return "", paramErr1(param, fmt.Sprintf("'%s' is not a disk", key))
	}
	if diskVolume(val) == "" {
		return "", internalErr("disk '%s' has no volume", key)
	}
	return val, nil
}

func handleResize(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Config.Disk")
		if err != nil {
			return nil, err
		}
		if d := c.str("digest"); d != "" && d != g.configDigest() {
			return nil, internalErr("detected modified configuration - file changed by other user? Try again.")
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		key := c.str("disk")
		val, err := c.diskOf(g, key, "disk")
		if err != nil {
			return nil, err
		}
		m := sizeArgRe.FindStringSubmatch(c.str("size"))
		if m == nil {
			return nil, paramErr1("size", "value does not match the regex pattern")
		}
		p := parseProp(val)
		cur := parseSize(p.get("size"))
		n, _ := strconv.ParseFloat(m[2], 64)
		unit := map[string]float64{"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m[3]]
		want := int64(n * unit)
		if m[1] == "+" {
			want += cur
		}
		if want < cur {
			return nil, internalErr("shrinking disks is not supported")
		}
		vol := diskVolume(val)
		user := c.who.authID()
		lines := []taskLine{{100 * time.Millisecond, fmt.Sprintf("Image resized to %s.", formatSize(want))}}
		t := c.s.startTask(g.Node, "resize", strconv.Itoa(g.VMID), user, 600*time.Millisecond, lines, func() string {
			p.set("size", formatSize(want))
			if _, pend := g.Pending[key]; pend {
				g.Pending[key] = p.String()
			}
			if _, ok := g.Config[key]; ok {
				cp := parseProp(g.Config[key])
				cp.set("size", formatSize(want))
				g.Config[key] = cp.String()
			}
			if v := c.s.findVolume(vol); v != nil {
				v.Size = want
			}
			return "OK"
		})
		return t.UPID, nil
	}
}

func handleMoveDisk(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		g, err := c.guest(typ, "VM.Config.Disk")
		if err != nil {
			return nil, err
		}
		if d := c.str("digest"); d != "" && d != g.configDigest() {
			return nil, internalErr("detected modified configuration - file changed by other user? Try again.")
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		keyParam := "disk"
		if typ == "lxc" {
			keyParam = "volume"
			if g.running() {
				return nil, internalErr("cannot move volumes of a running container")
			}
		}
		key := c.str(keyParam)
		val, err := c.diskOf(g, key, keyParam)
		if err != nil {
			return nil, err
		}
		if tv := c.str("target-vmid"); tv != "" {
			return c.reassignDisk(g, key, val, tv, keyParam)
		}
		target := c.str("storage")
		oldVol := diskVolume(val)
		if strings.SplitN(oldVol, ":", 2)[0] == target {
			return nil, internalErr("you can't move to the same storage with same format")
		}
		old := c.s.findVolume(oldVol)
		size := int64(1 << 30)
		if old != nil {
			size = old.Size
		}
		nv, aerr := c.s.allocVolume(target, g.Node, g.VMID, g.Type, size, c.s.clock.Now().Unix())
		if aerr != nil {
			return nil, aerr
		}
		del, _ := c.boolParam("delete")
		ttype := "qmmove"
		if typ == "lxc" {
			ttype = "move_volume"
		}
		lines := []taskLine{
			{100 * time.Millisecond, fmt.Sprintf("moving disk '%s' to '%s'", oldVol, nv.VolID)},
			{800 * time.Millisecond, "transferred 100% of the data"},
		}
		g.Config["lock"] = "disk"
		t := c.s.startTask(g.Node, ttype, strconv.Itoa(g.VMID), c.who.authID(), 1200*time.Millisecond, lines, func() string {
			delete(g.Config, "lock")
			p := parseProp(g.Config[key])
			if p.first != "" {
				p.first = nv.VolID
			} else {
				p.set("volume", nv.VolID)
			}
			g.Config[key] = p.String()
			if del {
				c.s.deleteVolume(oldVol)
			} else {
				g.Config[nextUnused(g)] = oldVol
			}
			return "OK"
		})
		return t.UPID, nil
	}
}

func handleUnlink(c *ctx) (any, *apiError) {
	g, err := c.guest("qemu", "VM.Config.Disk")
	if err != nil {
		return nil, err
	}
	if err := c.checkLock(g); err != nil {
		return nil, err
	}
	force, _ := c.boolParam("force")
	for _, k := range splitList(c.str("idlist")) {
		val, ok := g.Config[k]
		if !ok {
			continue
		}
		if !isDiskKey(g.Type, k) {
			return nil, paramErr1("idlist", fmt.Sprintf("invalid disk ID '%s'", k))
		}
		if force || strings.HasPrefix(k, "unused") {
			if g.Config["protection"] == "1" {
				return nil, internalErr("unable to delete '%s' - protection mode enabled", k)
			}
			delete(g.Config, k)
			if v := diskVolume(val); v != "" {
				c.s.deleteVolume(v)
			}
		} else {
			c.s.removeConfigKey(g, k)
		}
		delete(g.Pending, k)
	}
	return nil, nil
}

// Capabilities as PVE 9.3 reports them, shortened.
func handleQemuMachines(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, v := range []string{"10.1", "10.0", "9.2+pve1", "9.0", "8.1"} {
		out = append(out,
			map[string]any{"id": "pc-i440fx-" + v, "type": "i440fx", "version": v},
			map[string]any{"id": "pc-q35-" + v, "type": "q35", "version": v})
	}
	return out, nil
}

func handleQemuCPUModels(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	if c.str("arch") == "aarch64" {
		for _, m := range []string{"host", "max", "cortex-a57", "cortex-a72", "neoverse-n1"} {
			out = append(out, map[string]any{"name": m, "vendor": "ARM", "custom": 0})
		}
		return out, nil
	}
	for _, m := range []string{"host", "kvm64", "max", "qemu64", "x86-64-v2", "x86-64-v2-AES", "x86-64-v3", "x86-64-v4", "EPYC-Milan", "Skylake-Server"} {
		vendor := "default"
		if strings.HasPrefix(m, "EPYC") {
			vendor = "AuthenticAMD"
		} else if strings.HasPrefix(m, "Skylake") {
			vendor = "GenuineIntel"
		}
		out = append(out, map[string]any{"name": m, "vendor": vendor, "custom": 0})
	}
	for _, m := range c.s.customCPUNames() {
		out = append(out, map[string]any{"name": m, "vendor": "default", "custom": 1})
	}
	return out, nil
}

// reassignDisk hands a volume to another guest on the same node (move_disk/move_volume with
// target-vmid), renaming it to the new owner.
func (c *ctx) reassignDisk(g *guest, key, val, targetID, keyParam string) (any, *apiError) {
	tid, _ := strconv.Atoi(targetID)
	tg := c.s.st.guests[tid]
	if tg == nil || tg.Type != g.Type {
		return nil, paramErr1("target-vmid", fmt.Sprintf("guest %s does not exist", targetID))
	}
	if tg.Node != g.Node {
		return nil, internalErr("both guests need to be on the same node")
	}
	tkParam := "target-disk"
	if g.Type == "lxc" {
		tkParam = "target-volume"
	}
	tkey := c.str(tkParam)
	if tkey == "" || !validConfigKey(tg.Type, tkey) || !isDiskKey(tg.Type, tkey) {
		return nil, paramErr1(tkParam, "invalid target disk")
	}
	if _, used := tg.effectiveConfig()[tkey]; used {
		return nil, paramErr1(tkParam, fmt.Sprintf("target disk '%s' is already in use", tkey))
	}
	if c.s.st.guests[tid].running() && !strings.HasPrefix(tkey, "unused") && g.Type == "lxc" {
		return nil, internalErr("cannot reassign to a running container")
	}
	oldVol := diskVolume(val)
	newVol := strings.Replace(oldVol, fmt.Sprintf("-%d-", g.VMID), fmt.Sprintf("-%d-", tid), 1)
	newVol = strings.Replace(newVol, fmt.Sprintf(":%d/", g.VMID), fmt.Sprintf(":%d/", tid), 1)
	t := c.s.startTask(g.Node, "qmmove", strconv.Itoa(g.VMID), c.who.authID(), 600*time.Millisecond,
		[]taskLine{{100 * time.Millisecond, fmt.Sprintf("reassigning disk '%s' to %s %d", oldVol, guestKind(tg), tid)}},
		func() string {
			if v := c.s.findVolume(oldVol); v != nil {
				v.VolID, v.VMID = newVol, tid
			}
			delete(g.Config, key)
			delete(g.Pending, key)
			nv := strings.Replace(val, oldVol, newVol, 1)
			if strings.HasPrefix(key, "unused") || strings.HasPrefix(tkey, "unused") {
				nv = newVol
			}
			tg.Config[tkey] = nv
			return "OK"
		})
	_ = keyParam
	return t.UPID, nil
}
