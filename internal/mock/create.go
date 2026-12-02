package mock

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Guest creation (POST /nodes/{node}/qemu). Behaviour follows the API schema: disks given as
// STORAGE:SIZE are allocated, import-from copies an existing image, NICs get MAC addresses, and the
// new VM is locked while the create task runs.

// Parameters of the create call that are not config keys.
var createParams = privSet([]string{"node", "vmid", "pool", "start", "archive", "force", "unique", "storage",
	"bwlimit", "live-restore", "ha-managed", "import-working-storage", "allow-identity-mismatch"})

func (s *Server) randomUUID() string {
	r := s.rnd
	return fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<12), 0x8000|r.Intn(0x4000), r.Int63n(1<<48))
}

func handleQemuCreate(c *ctx) (any, *apiError) {
	s := c.s
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	vmid, perr := parseVMID(c.str("vmid"))
	if perr != nil {
		return nil, paramErr1("vmid", "invalid VMID")
	}
	pool := c.str("pool")
	if pool != "" {
		if s.st.pools[pool] == nil {
			return nil, internalErr("pool '%s' does not exist", pool)
		}
		if err := c.requireAny("/pool/"+pool, "VM.Allocate"); err != nil {
			if err := c.require("/vms/"+strconv.Itoa(vmid), "VM.Allocate"); err != nil {
				return nil, err
			}
		}
	} else if err := c.require("/vms/"+strconv.Itoa(vmid), "VM.Allocate"); err != nil {
		return nil, err
	}
	if a := c.str("archive"); a != "" {
		return restoreGuest(c, "qemu", n, vmid, a, createParams)
	}
	if old := s.st.guests[vmid]; old != nil {
		return nil, internalErr("unable to create VM %d - VM %d already exists on node '%s'", vmid, vmid, old.Node)
	}

	g := &guest{VMID: vmid, Type: "qemu", Node: n.Name, Status: "stopped", QMPStatus: "stopped",
		Config: map[string]string{}, Pending: map[string]string{}, Snapshots: map[string]*snapshot{},
		Pool: pool, Load: 0.05, MemFrac: 0.4}
	sets := map[string]string{}
	errs := map[string]string{}
	for k, v := range c.params {
		if createParams[k] {
			continue
		}
		if k == "cdrom" { // shorthand for ide2
			k, v = "ide2", v+",media=cdrom"
		}
		if !validConfigKey("qemu", k) {
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
			continue
		}
		nv, msg := validateValue("qemu", k, v)
		if msg != "" {
			errs[k] = msg
			continue
		}
		sets[k] = nv
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	for _, k := range sortedKeys(sets) {
		if err := c.require("/vms/"+strconv.Itoa(vmid), configPriv("qemu", k)); err != nil && pool == "" {
			return nil, err
		}
	}
	if aerr := s.checkImportWorkingStorage(c); aerr != nil {
		return nil, aerr
	}
	imports := map[string]string{}
	for k, v := range sets {
		if isDiskKey("qemu", k) {
			if src := parseProp(v).get("import-from"); src != "" {
				imports[k] = src
			}
		}
	}
	now := s.clock.Now().Unix()
	var allocated []string
	undo := func() {
		for _, v := range allocated {
			s.deleteVolume(v)
		}
	}
	for _, k := range sortedKeys(sets) {
		v := sets[k]
		var aerr *apiError
		switch {
		case isDiskKey("qemu", k):
			v, aerr = s.processDiskValue(g, k, v, now)
			if aerr == nil {
				if vol := diskVolume(v); vol != "" {
					allocated = append(allocated, vol)
				}
			}
		case strings.HasPrefix(k, "net") && idxRe.MatchString(k):
			v, aerr = s.processNetValue(g, k, v)
		}
		if aerr != nil {
			undo()
			return nil, aerr
		}
		g.Config[k] = v
	}
	if _, ok := g.Config["smbios1"]; !ok {
		g.Config["smbios1"] = "uuid=" + s.randomUUID()
	}
	if _, ok := g.Config["vmgenid"]; !ok {
		g.Config["vmgenid"] = s.randomUUID()
	}
	qv := "10.1.2"
	if s.major < 9 {
		qv = "9.2.0"
	}
	g.Config["meta"] = fmt.Sprintf("creation-qemu=%s,ctime=%d", qv, now)
	g.Config["lock"] = "create"
	s.st.guests[vmid] = g
	start, _ := c.boolParam("start")
	ha, _ := c.boolParam("ha-managed")
	lines := []taskLine{{100 * time.Millisecond, fmt.Sprintf("creating VM %d on node '%s'", vmid, n.Name)}}
	lines = append(lines, importLines(s, vmid, imports, c.str("import-working-storage"))...)
	live, _ := c.boolParam("live-restore")
	if live && len(imports) > 0 {
		start = true
	}
	for _, k := range sortedKeys(g.Config) {
		if vol := diskVolume(g.Config[k]); vol != "" && isDiskKey("qemu", k) {
			lines = append(lines, taskLine{200 * time.Millisecond, fmt.Sprintf("%s: successfully created disk '%s'", k, g.Config[k])})
		}
	}
	user := c.who.authID()
	t := s.startTask(n.Name, "qmcreate", strconv.Itoa(vmid), user, 1200*time.Millisecond, lines, func() string {
		delete(g.Config, "lock")
		if ha {
			g.HA = newHA("vm:"+strconv.Itoa(vmid), haCreateState(start), nil)
		}
		if start {
			s.startTask(n.Name, "qmstart", strconv.Itoa(vmid), user, 800*time.Millisecond,
				[]taskLine{{100 * time.Millisecond, "start VM " + strconv.Itoa(vmid)}}, func() string {
					s.doStart(g, s.clock.Now())
					return "OK"
				})
		}
		return "OK"
	})
	return t.UPID, nil
}

// Parameters of the CT create call that are not config keys.
var lxcCreateParams = privSet([]string{"node", "vmid", "pool", "start", "force", "unique", "storage",
	"bwlimit", "ha-managed", "ostemplate", "password", "ssh-public-keys", "restore", "ignore-unpack-errors",
	"allow-identity-mismatch"})

func handleLxcCreate(c *ctx) (any, *apiError) {
	s := c.s
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	vmid, perr := parseVMID(c.str("vmid"))
	if perr != nil {
		return nil, paramErr1("vmid", "invalid VMID")
	}
	pool := c.str("pool")
	if pool != "" {
		if s.st.pools[pool] == nil {
			return nil, internalErr("pool '%s' does not exist", pool)
		}
		if err := c.requireAny("/pool/"+pool, "VM.Allocate"); err != nil {
			if err := c.require("/vms/"+strconv.Itoa(vmid), "VM.Allocate"); err != nil {
				return nil, err
			}
		}
	} else if err := c.require("/vms/"+strconv.Itoa(vmid), "VM.Allocate"); err != nil {
		return nil, err
	}
	if r, _ := c.boolParam("restore"); r {
		return restoreGuest(c, "lxc", n, vmid, c.str("ostemplate"), lxcCreateParams)
	}
	if old := s.st.guests[vmid]; old != nil {
		return nil, internalErr("CT %d already exists on node '%s'", vmid, old.Node)
	}
	tmpl := c.str("ostemplate")
	if tmpl == "" {
		return nil, paramErr1("ostemplate", "property is missing and it is not optional")
	}
	tv := s.findVolume(tmpl)
	if tv == nil || tv.Content != "vztmpl" {
		return nil, internalErr("volume '%s' does not exist", tmpl)
	}
	if pw := c.str("password"); pw != "" && len(pw) < 5 {
		return nil, paramErr1("password", "value must be at least 5 characters long")
	}
	g := &guest{VMID: vmid, Type: "lxc", Node: n.Name, Status: "stopped",
		Config: map[string]string{}, Pending: map[string]string{}, Snapshots: map[string]*snapshot{},
		Pool: pool, Load: 0.02, MemFrac: 0.2}
	sets := map[string]string{}
	errs := map[string]string{}
	for k, v := range c.params {
		if lxcCreateParams[k] {
			continue
		}
		if !validConfigKey("lxc", k) {
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
			continue
		}
		nv, msg := validateValue("lxc", k, v)
		if msg != "" {
			errs[k] = msg
			continue
		}
		sets[k] = nv
	}
	if _, ok := sets["rootfs"]; !ok {
		errs["rootfs"] = "property is missing and it is not optional"
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	now := s.clock.Now().Unix()
	var allocated []string
	undo := func() {
		for _, v := range allocated {
			s.deleteVolume(v)
		}
	}
	for _, k := range sortedKeys(sets) {
		v := sets[k]
		var aerr *apiError
		switch {
		case isDiskKey("lxc", k):
			v, aerr = s.processDiskValue(g, k, v, now)
			if aerr == nil {
				if vol := diskVolume(v); vol != "" {
					allocated = append(allocated, vol)
				}
			}
		case strings.HasPrefix(k, "net") && idxRe.MatchString(k):
			v, aerr = s.processNetValue(g, k, v)
		}
		if aerr != nil {
			undo()
			return nil, aerr
		}
		g.Config[k] = v
	}
	if _, ok := g.Config["unprivileged"]; !ok {
		g.Config["unprivileged"] = "1" // the create default
	}
	if g.Config["unprivileged"] == "0" {
		delete(g.Config, "unprivileged")
	}
	if _, ok := g.Config["hostname"]; !ok {
		g.Config["hostname"] = "CT" + strconv.Itoa(vmid)
	}
	g.Config["arch"] = "amd64"
	name := tmpl[strings.LastIndex(tmpl, "/")+1:]
	ostype := "unmanaged"
	for _, d := range []string{"debian", "ubuntu", "alpine", "centos", "fedora", "archlinux", "rockylinux", "almalinux"} {
		if strings.HasPrefix(name, d) {
			ostype = d
		}
	}
	g.Config["ostype"] = ostype
	g.Config["lock"] = "create"
	s.st.guests[vmid] = g
	start, _ := c.boolParam("start")
	ha, _ := c.boolParam("ha-managed")
	user := c.who.authID()
	lines := []taskLine{
		{100 * time.Millisecond, fmt.Sprintf("extracting archive '%s'", tmpl)},
		{900 * time.Millisecond, "Total bytes read: 524288000 (500MiB, 210MiB/s)"},
		{1000 * time.Millisecond, "Detected container architecture: amd64"},
	}
	t := s.startTask(n.Name, "vzcreate", strconv.Itoa(vmid), user, 1500*time.Millisecond, lines, func() string {
		delete(g.Config, "lock")
		if ha {
			g.HA = newHA("ct:"+strconv.Itoa(vmid), haCreateState(start), nil)
		}
		if start {
			s.startTask(n.Name, "vzstart", strconv.Itoa(vmid), user, 800*time.Millisecond, nil, func() string {
				s.doStart(g, s.clock.Now())
				return "OK"
			})
		}
		return "OK"
	})
	return t.UPID, nil
}

// haCreateState is the HA state of a guest added with ha-managed=1 on create or restore: started
// only when the request also starts it (9.3.1).
func haCreateState(start bool) string {
	if start {
		return "started"
	}
	return "stopped"
}
