package mock

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Well-known credentials of every scenario (documented in cmd/pve-mock).
const (
	RootPassword    = "mockpass"
	AlicePassword   = "alicepass"
	AuditorPassword = "auditpass"
	CITokenID       = "root@pam!ci"
	CITokenSecret   = "00000000-0000-0000-0000-000000000000"
	TOTPCode        = mockTOTPCode
	// AliceRecoveryKey is one of alice's two unused recovery keys.
	AliceRecoveryKey = "a1ce-0000-0000-0003"
	// AliceTOTPSecret is the secret of alice's TOTP entry (the fixed code 123456 works too).
	AliceTOTPSecret = "JBSWY3DPEHPK3PXP"
)

// aliceTFA: a TOTP entry and a recovery key set with only two keys left (indices 3 and 8).
func aliceTFA(created int64) []*tfaEntry {
	keys := make([]string, 10)
	for _, i := range []int{3, 8} {
		keys[i] = fmt.Sprintf("a1ce-0000-0000-%04d", i)
	}
	return []*tfaEntry{
		{ID: "totp-1f2e3d4c", Type: "totp", Description: "phone", Created: created, Enable: true, Secret: AliceTOTPSecret},
		{ID: "recovery", Type: "recovery", Created: created, Enable: true, Keys: keys},
	}
}

const (
	gib = int64(1) << 30
	tib = int64(1) << 40
)

type builder struct {
	s   *Server
	st  *state
	now time.Time
}

func buildScenario(s *Server, name string) (*state, error) {
	now := s.clock.Now()
	st := &state{
		nodeByName:   map[string]*node{},
		guests:       map[int]*guest{},
		pools:        map[string]*pool{},
		users:        map[string]*user{},
		groups:       map[string]*group{},
		roles:        builtinRoles(s.major),
		taskByID:     map[string]*task{},
		options:      map[string]any{},
		acmeAccounts: map[string]*acmeAccount{},
		mappings:     map[string][]*hwMapping{},
		subKeys:      map[string]string{},
		sdn:          newSDN(),
		notif:        builtinNotifs(),
		realms:       defaultRealms(),
		webauthnReg:  map[string]*webauthnPending{},
		openidStates: map[string]*openidPending{},
		openidCodes:  map[string]*openidPending{},
		realmSync:    map[string]*realmSyncJob{},
		nextPID:      100000 + s.rnd.Intn(100000),
	}
	s.st = st
	b := &builder{s: s, st: st, now: now}
	b.access()
	switch name {
	case "cluster":
		b.cluster()
	case "single":
		b.single()
	case "fresh":
		b.fresh()
	case "big":
		b.big()
	default:
		return nil, fmt.Errorf("unknown scenario %q (want cluster, single, fresh or big)", name)
	}
	st.standalone = st.clusterName == ""
	b.history()
	if s.opts.ClusterName != "" && !st.standalone {
		st.clusterName = s.opts.ClusterName
	}
	return st, nil
}

// --- access control ---

func (b *builder) access() {
	st := b.st
	created := b.now.Add(-200 * 24 * time.Hour).Unix()
	st.users["root@pam"] = &user{
		ID: "root@pam", Password: RootPassword, Email: "admin@lab.example", Enable: true,
		Tokens: map[string]*token{"ci": {ID: "ci", Secret: CITokenSecret, Privsep: false, Comment: "CI pipeline"}},
	}
	st.users["alice@pve"] = &user{
		ID: "alice@pve", Password: AlicePassword, Email: "alice@lab.example", FirstName: "Alice", LastName: "Example",
		Enable: true, Groups: []string{"ops"}, TFA: aliceTFA(created),
		Tokens: map[string]*token{"monitor": {ID: "monitor", Secret: "11111111-1111-1111-1111-111111111111", Privsep: true, Comment: "Grafana"}},
	}
	st.users["auditor@pve"] = &user{
		ID: "auditor@pve", Password: AuditorPassword, FirstName: "Audit", LastName: "Bot", Comment: "Compliance read-only account",
		Enable: true, Tokens: map[string]*token{},
	}
	st.users["bob@pve"] = &user{
		ID: "bob@pve", Password: "bobpass", FirstName: "Bob", Comment: "left the company", Enable: false,
		Expire: b.now.Add(-30 * 24 * time.Hour).Unix(), Groups: []string{"ops"}, Tokens: map[string]*token{},
	}
	st.groups["ops"] = &group{ID: "ops", Comment: "Operations team"}
	st.groups["admins"] = &group{ID: "admins", Comment: "Cluster administrators"}
	st.roles["Operator"] = &role{ID: "Operator", Privs: []string{"Sys.Audit", "VM.Audit", "VM.Console", "VM.PowerMgmt"}}
	st.acl = []*aclEntry{
		{Path: "/", Type: "user", UGID: "auditor@pve", Role: "PVEAuditor", Propagate: true},
		{Path: "/", Type: "user", UGID: "alice@pve", Role: "PVEAuditor", Propagate: true},
		{Path: "/pool/prod", Type: "group", UGID: "ops", Role: "PVEVMAdmin", Propagate: true},
		{Path: "/storage/nas-backup", Type: "group", UGID: "ops", Role: "PVEDatastoreUser", Propagate: true},
		{Path: "/vms", Type: "token", UGID: "alice@pve!monitor", Role: "PVEAuditor", Propagate: true},
	}
}

// --- nodes and storage ---

func (b *builder) addNode(name string, id int, ip string, cpu string, sockets, cores, threads int, mem int64, boot time.Duration) *node {
	n := &node{
		Name: name, ID: id, IP: ip, Online: true, CPUModel: cpu, Sockets: sockets, Cores: cores, Threads: threads,
		MemTotal: mem, SwapTotal: 8 * gib, RootTotal: 98 * gib, BootTime: b.now.Add(-boot),
		Load: 0.3 + 0.1*float64(id%3),
	}
	last := strings.Split(ip, ".")[3]
	n.Network = []map[string]any{
		{"iface": "eno1", "type": "eth", "method": "manual", "method6": "manual", "active": 1, "exists": 1, "families": []string{"inet"}, "priority": 3},
		{"iface": "eno2", "type": "eth", "method": "manual", "method6": "manual", "active": 1, "exists": 1, "families": []string{"inet"}, "priority": 4},
		{"iface": "enp65s0f0", "type": "eth", "method": "manual", "method6": "manual", "exists": 1, "families": []string{"inet"}, "priority": 6},
		{"iface": "vmbr0", "type": "bridge", "method": "static", "method6": "manual", "address": ip, "netmask": "24",
			"cidr": ip + "/24", "gateway": "10.10.0.1", "bridge_ports": "eno1", "bridge_stp": "off", "bridge_fd": "0",
			"autostart": 1, "active": 1, "families": []string{"inet"}, "priority": 7},
		{"iface": "vmbr1", "type": "bridge", "method": "manual", "method6": "manual", "bridge_ports": "eno2",
			"bridge_stp": "off", "bridge_fd": "0", "bridge_vlan_aware": 1, "bridge_vids": "2-4094", "autostart": 1,
			"active": 1, "families": []string{"inet"}, "priority": 8, "comments": "VM VLAN trunk\n"},
		{"iface": "vmbr1.30", "type": "vlan", "method": "static", "method6": "manual", "address": "10.10.30." + last,
			"netmask": "24", "cidr": "10.10.30." + last + "/24", "vlan-id": 30, "vlan-raw-device": "vmbr1",
			"autostart": 1, "active": 1, "families": []string{"inet"}, "priority": 9, "comments": "corosync / migration\n"},
	}
	n.Config = map[string]string{"wakeonlan": fmt.Sprintf("bc:24:11:00:00:%02x", id)}
	if id == 1 {
		n.Config["location"] = "latitude=50.1109,longitude=8.6821,name=Frankfurt Rack A3"
		n.Config["description"] = "# Lab node 1\n\nHosts the **web** tier. Contact: ops@lab.example\n"
	}
	b.st.nodes = append(b.st.nodes, n)
	b.st.nodeByName[name] = n
	return n
}

func (b *builder) addStorage(st *storage) { b.st.storages = append(b.st.storages, st) }

func (b *builder) standardStorages(shared bool) {
	b.addStorage(&storage{ID: "local", Type: "dir", Content: "iso,vztmpl,backup,import,snippets", Total: 98 * gib, BaseUsed: 9 * gib,
		Extra: map[string]any{"path": "/var/lib/vz"}})
	b.addStorage(&storage{ID: "local-lvm", Type: "lvmthin", Content: "images,rootdir", Total: 1700 * gib,
		Extra: map[string]any{"vgname": "pve", "thinpool": "data"}})
	if shared {
		b.addStorage(&storage{ID: "ceph-vm", Type: "rbd", Content: "images,rootdir", Shared: true, Total: 6 * tib, BaseUsed: 420 * gib,
			Extra: map[string]any{"pool": "vm", "krbd": 0}})
		b.addStorage(&storage{ID: "nas-backup", Type: "nfs", Content: "backup,iso,vztmpl", Shared: true, Total: 16 * tib, BaseUsed: 3 * tib,
			Extra: map[string]any{"server": "10.10.0.5", "export": "/mnt/tank/pve", "path": "/mnt/pve/nas-backup",
				"prune-backups": "keep-daily=7,keep-weekly=4,keep-monthly=3", "options": "vers=4.2"}})
	}
}

func (b *builder) file(storeID, nodeName, volid, content, format string, size int64, age time.Duration, notes string, vmid int) {
	st := b.s.storageByID(storeID)
	v := &volume{VolID: volid, Storage: storeID, Format: format, Size: size, Content: content,
		CTime: b.now.Add(-age).Unix(), Notes: notes, VMID: vmid}
	if !st.Shared {
		v.Node = nodeName
	}
	b.st.volumes = append(b.st.volumes, v)
}

// --- guests ---

type gopt func(g *guest)

func withPool(p string) gopt          { return func(g *guest) { g.Pool = p } }
func withLoad(cpu, mem float64) gopt  { return func(g *guest) { g.Load, g.MemFrac = cpu, mem } }
func withUptime(d time.Duration) gopt { return func(g *guest) { g.StartedAt = g.StartedAt.Add(-d) } }
func ignoringACPI() gopt              { return func(g *guest) { g.IgnoreACPI = true } }
func paused() gopt                    { return func(g *guest) { g.QMPStatus = "paused" } }
func withHA(group string) gopt {
	return func(g *guest) {
		kind := "vm"
		if g.Type == "lxc" {
			kind = "ct"
		}
		state := "started"
		if !g.running() {
			state = "stopped"
		}
		opts := map[string]string{}
		if group != "" {
			opts["group"] = group
		}
		g.HA = newHA(kind+":"+strconv.Itoa(g.VMID), state, opts)
	}
}

func (b *builder) uuid() string {
	r := b.s.rnd
	return fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<12), 0x8000|r.Intn(0x4000), r.Int63n(1<<48))
}

func (b *builder) newGuest(typ string, vmid int, nodeName string, running bool, conf map[string]string, opts ...gopt) *guest {
	g := &guest{
		VMID: vmid, Type: typ, Node: nodeName, Status: "stopped", Config: conf,
		Pending: map[string]string{}, Snapshots: map[string]*snapshot{}, Load: 0.05, MemFrac: 0.5,
	}
	if typ == "qemu" {
		g.QMPStatus = "stopped"
		if _, ok := conf["smbios1"]; !ok {
			conf["smbios1"] = "uuid=" + b.uuid()
		}
		if _, ok := conf["vmgenid"]; !ok {
			conf["vmgenid"] = b.uuid()
		}
		if _, ok := conf["meta"]; !ok {
			qv := "10.1.2"
			if b.s.major < 9 {
				qv = "9.2.0"
			}
			conf["meta"] = fmt.Sprintf("creation-qemu=%s,ctime=%d", qv, b.now.Add(-time.Duration(vmid%97+20)*24*time.Hour).Unix())
		}
	}
	if running {
		g.Status = "running"
		if typ == "qemu" {
			g.QMPStatus = "running"
		}
		n := b.st.nodeByName[nodeName]
		up := time.Duration(1+b.s.rnd.Intn(int(now0(n, b.now).Hours())-1)) * time.Hour
		g.StartedAt = b.now.Add(-up)
	}
	for _, o := range opts {
		o(g)
	}
	if running && g.StartedAt.Before(b.st.nodeByName[nodeName].BootTime) {
		g.StartedAt = b.st.nodeByName[nodeName].BootTime.Add(90 * time.Second)
	}
	b.st.guests[vmid] = g
	return g
}

func now0(n *node, now time.Time) time.Duration {
	d := now.Sub(n.BootTime)
	if d < 3*time.Hour {
		return 3 * time.Hour
	}
	return d
}

// disk allocates a volume and sets key to its property string.
func (b *builder) disk(g *guest, key, storeID string, sizeGiB float64, opts string) {
	val := fmt.Sprintf("%s:%g", storeID, sizeGiB)
	if opts != "" {
		val += "," + opts
	}
	v, err := b.s.processDiskValue(g, key, val, b.now.Add(-30*24*time.Hour).Unix())
	if err != nil {
		panic(fmt.Sprintf("scenario: %s %d %s: %v", storeID, g.VMID, key, err.Message))
	}
	if g.isTemplate() {
		vol := diskVolume(v)
		if fv := b.s.findVolume(vol); fv != nil {
			nv := strings.Replace(vol, "vm-", "base-", 1)
			fv.VolID = nv
			v = strings.Replace(v, vol, nv, 1)
		}
	}
	g.Config[key] = v
}

func (b *builder) nic(model, bridge string, extra string) string {
	v := model + "=" + b.s.randomMAC() + ",bridge=" + bridge
	if extra != "" {
		v += "," + extra
	}
	return v
}

func (b *builder) ctNIC(extra string) string {
	return "name=eth0,bridge=vmbr0,firewall=1," + "hwaddr=" + b.s.randomMAC() + "," + extra + ",type=veth"
}

func (b *builder) snapshot(g *guest, name, parent, desc string, age time.Duration, vmstate bool) {
	conf := copyMap(g.Config)
	delete(conf, "parent")
	if vmstate {
		conf["vmstate"] = fmt.Sprintf("%s:vm-%d-state-%s,size=%dG", strings.SplitN(diskVolume(g.Config["scsi0"]), ":", 2)[0], g.VMID, name, guestMemBytes(g)/gib*2+1)
	}
	g.Snapshots[name] = &snapshot{Name: name, Parent: parent, Description: desc, SnapTime: b.now.Add(-age).Unix(), VMState: vmstate, Config: conf}
	g.Config["parent"] = name
}

const sshKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForPveMockOnlyNotARealKeyAtAll0123 ci@lab"

// --- scenarios ---

func (b *builder) cluster() {
	st := b.st
	st.clusterName = "lab"
	st.clusterID = "5f8e2c1a-9b7d-4e3f-a6c5-1d2b3e4f5a6b"
	st.configVer = 7
	cpu := "AMD EPYC 9124 16-Core Processor"
	b.addNode("pve1", 1, "10.10.0.11", cpu, 1, 16, 32, 256*gib, 19*24*time.Hour+3*time.Hour)
	b.addNode("pve2", 2, "10.10.0.12", cpu, 1, 16, 32, 256*gib, 19*24*time.Hour+40*time.Minute)
	b.addNode("pve3", 3, "10.10.0.13", "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz", 2, 16, 64, 384*gib, 6*24*time.Hour)
	b.standardStorages(true)
	// local ZFS on every node: the proxy container replicates between them
	b.addStorage(&storage{ID: "local-zfs", Type: "zfspool", Content: "images,rootdir", Total: 900 * gib, BaseUsed: 30 * gib,
		Extra: map[string]any{"pool": "rpool/data", "sparse": 1}})
	b.seedSDN()
	b.seedFabrics()
	st.pools["prod"] = &pool{ID: "prod", Comment: "Production services", Storages: []string{"ceph-vm"}}
	st.pools["lab"] = &pool{ID: "lab", Comment: "Experiments, may be wiped"}
	b.seedFirewall()
	st.options = map[string]any{
		"keyboard": "en-us", "mac_prefix": "BC:24:11", "migration": "secure,network=10.10.30.0/24",
		"ha": "shutdown_policy=conditional", "tag-style": "shape=circle,ordering=config",
		"description": "Lab cluster managed by the infra team.\n", "location": "latitude=50.11,longitude=8.68,name=Frankfurt",
	}
	st.mappings["pci"] = []*hwMapping{{ID: "gpu", Description: "GTX 1050 Ti", Props: map[string]string{},
		Map: []string{"node=pve1,path=0000:01:00,id=10de:1c82,iommugroup=2", "node=pve2,path=0000:01:00,id=10de:1c82,iommugroup=2"}}}
	st.mappings["usb"] = []*hwMapping{{ID: "zigbee", Description: "Zigbee stick", Props: map[string]string{},
		Map: []string{"node=pve1,id=10c4:ea60"}}}
	st.mappings["dir"] = []*hwMapping{{ID: "shared", Description: "Shared folder", Props: map[string]string{},
		Map: []string{"node=pve1,path=/srv/shared", "node=pve2,path=/srv/shared"}}}
	st.metrics = []*metricServer{
		{ID: "graphite", Type: "graphite", Props: map[string]string{"server": "10.10.0.20", "port": "2003", "path": "proxmox.lab"}},
		{ID: "influx", Type: "influxdb", Props: map[string]string{"server": "influx.lab.example", "port": "8086",
			"influxdbproto": "https", "organization": "lab", "bucket": "pve", "token": "s3cr3t-token", "disable": "1"}},
	}
	st.acmeAccounts["default"] = &acmeAccount{Name: "default", Directory: leProd, Contact: []string{"admin@lab.example"},
		TOS: acmeCAs[leProd].tos, Location: "https://acme-v02.api.letsencrypt.org/acme/acct/123456789",
		Created: b.s.clock.Now().Add(-90 * 24 * time.Hour)}
	st.acmePlugins = []*acmePlugin{{ID: "cloudflare", Type: "dns", Props: map[string]string{"api": "cf", "validation-delay": "60"},
		Data: "CF_Token=lab-token\nCF_Account_ID=abc123"}}
	st.cpuModels = []*cpuModel{{Name: "epyc-safe", Props: map[string]string{"reported-model": "EPYC", "flags": "+aes;-pcid", "phys-bits": "host"}}}
	b.seedNotifications()

	haGrp := ""
	if b.s.major < 9 {
		haGrp = "prod-nodes"
		st.haGroups = []*haGroup{{Group: "prod-nodes", Nodes: "pve1:2,pve2:2,pve3:1", Comment: "Prefer the EPYC nodes"}}
	} else {
		st.haRules = []*haRule{
			{Rule: "ha-group-prod-nodes", Type: "node-affinity", Props: map[string]string{"nodes": "pve1:2,pve2:2,pve3:1", "resources": "ct:200,vm:101,vm:102,vm:103", "comment": "Generated from HA group 'prod-nodes'."}},
			{Rule: "web-apart", Type: "resource-affinity", Props: map[string]string{"resources": "vm:101,vm:102", "affinity": "negative", "comment": "Keep the web frontends on different nodes"}},
		}
	}

	// 100: cloud-init template
	g := b.newGuest("qemu", 100, "pve1", false, map[string]string{
		"name": "tmpl-debian13", "template": "1", "ostype": "l26", "cores": "2", "sockets": "1", "memory": "2048",
		"scsihw": "virtio-scsi-single", "boot": "order=scsi0", "agent": "1", "serial0": "socket", "vga": "serial0",
		"ide2": "local-lvm:vm-100-cloudinit,media=cdrom", "ciuser": "debian", "ipconfig0": "ip=dhcp",
		"sshkeys": strings.ReplaceAll(url.QueryEscape(sshKey), "+", "%20"), "tags": "template", "description": "Debian 13 generic cloud image, cloud-init ready.",
	})
	g.Config["net0"] = b.nic("virtio", "vmbr0", "firewall=1")
	b.disk(g, "scsi0", "local-lvm", 3, "discard=on,iothread=1,ssd=1")

	// 101: web01, HA, snapshots
	g = b.newGuest("qemu", 101, "pve1", true, map[string]string{
		"name": "web01", "ostype": "l26", "bios": "ovmf", "machine": "q35", "cores": "4", "sockets": "1",
		"memory": "8192", "balloon": "2048", "cpu": "x86-64-v2-AES", "scsihw": "virtio-scsi-single",
		"boot": "order=scsi0;ide2;net0", "ide2": "none,media=cdrom", "agent": "1,fstrim_cloned_disks=1",
		"onboot": "1", "numa": "0", "tags": "prod;web", "description": "Public web frontend.\n\nManaged by Ansible.",
		"startup": "order=2,up=30",
	}, withPool("prod"), withLoad(0.25, 0.62), withHA(haGrp))
	g.Config["net0"] = b.nic("virtio", "vmbr0", "firewall=1")
	b.disk(g, "efidisk0", "ceph-vm", 1, "efitype=4m,pre-enrolled-keys=1")
	b.disk(g, "scsi0", "ceph-vm", 32, "discard=on,iothread=1,ssd=1")
	b.snapshot(g, "pre-upgrade", "", "Before Debian 13 upgrade", 10*24*time.Hour, false)
	b.snapshot(g, "after-upgrade", "pre-upgrade", "Upgrade done, services verified", 9*24*time.Hour, true)

	g = b.newGuest("qemu", 102, "pve2", true, map[string]string{
		"name": "web02", "ostype": "l26", "bios": "ovmf", "machine": "q35", "cores": "4", "sockets": "1",
		"memory": "8192", "balloon": "2048", "cpu": "x86-64-v2-AES", "scsihw": "virtio-scsi-single",
		"boot": "order=scsi0;net0", "agent": "1", "onboot": "1", "tags": "prod;web", "startup": "order=2,up=30",
	}, withPool("prod"), withLoad(0.22, 0.58), withHA(haGrp))
	g.Config["net0"] = b.nic("virtio", "vmbr0", "firewall=1")
	b.disk(g, "efidisk0", "ceph-vm", 1, "efitype=4m,pre-enrolled-keys=1")
	b.disk(g, "scsi0", "ceph-vm", 32, "discard=on,iothread=1,ssd=1")

	g = b.newGuest("qemu", 103, "pve2", true, map[string]string{
		"name": "db01", "ostype": "l26", "cores": "8", "sockets": "1", "memory": "16384", "cpu": "host",
		"scsihw": "virtio-scsi-single", "boot": "order=scsi0", "agent": "1", "onboot": "1", "protection": "1",
		"tags": "db;prod", "startup": "order=1,up=60", "description": "PostgreSQL 17 primary.",
	}, withPool("prod"), withLoad(0.4, 0.85), withHA(haGrp))
	g.Config["net0"] = b.nic("virtio", "vmbr0", "firewall=1")
	b.disk(g, "scsi0", "ceph-vm", 32, "discard=on,iothread=1,ssd=1")
	b.disk(g, "scsi1", "ceph-vm", 200, "backup=1,discard=on,iothread=1,ssd=1")
	g.Pending["memory"] = "24576"

	g = b.newGuest("qemu", 104, "pve3", true, map[string]string{
		"name": "win-ad01", "ostype": "win11", "bios": "ovmf", "machine": "pc-q35-9.2+pve1", "cores": "4",
		"sockets": "1", "memory": "8192", "cpu": "x86-64-v2-AES", "scsihw": "virtio-scsi-single",
		"boot": "order=scsi0;ide2", "agent": "1", "onboot": "1", "tags": "infra;windows", "vga": "qxl",
		"ide2": "local:iso/virtio-win-0.1.271.iso,media=cdrom,size=709474K",
	}, withLoad(0.08, 0.7))
	g.Config["net0"] = b.nic("virtio", "vmbr0", "")
	// created before the 2023 certificates: PVE warns at start until they are enrolled
	b.disk(g, "efidisk0", "local-lvm", 1, "efitype=4m,ms-cert=2011,pre-enrolled-keys=1")
	b.disk(g, "tpmstate0", "local-lvm", 1, "version=v2.0")
	b.disk(g, "scsi0", "local-lvm", 64, "cache=writeback,discard=on,iothread=1")

	g = b.newGuest("qemu", 105, "pve1", false, map[string]string{
		"name": "ci-runner", "ostype": "l26", "cores": "4", "sockets": "1", "memory": "4096",
		"scsihw": "virtio-scsi-single", "boot": "order=scsi0", "agent": "1", "tags": "ci",
		"ide2": "local-lvm:vm-105-cloudinit,media=cdrom", "ciuser": "ci",
		"cipassword": "$5$mockSalt$Q0x1bS5kR3VtbXlIYXNoRm9yVGhlTW9jaw", "sshkeys": strings.ReplaceAll(url.QueryEscape(sshKey), "+", "%20"),
		"ipconfig0": "ip=10.10.20.15/24,gw=10.10.20.1", "nameserver": "10.10.0.53", "searchdomain": "lab.example",
		"serial0": "socket",
	}, withPool("lab"))
	g.Config["net0"] = b.nic("virtio", "vmbr1", "tag=20")
	b.disk(g, "scsi0", "local-lvm", 20, "discard=on,iothread=1")

	g = b.newGuest("qemu", 106, "pve3", true, map[string]string{
		"name": "legacy-erp", "ostype": "l26", "cores": "2", "sockets": "1", "memory": "4096",
		"boot": "order=ide0", "tags": "legacy", "description": "Ignores ACPI shutdown. Do not reboot during business hours.",
	}, withLoad(0.15, 0.9), ignoringACPI())
	g.Config["net0"] = b.nic("e1000", "vmbr0", "")
	b.disk(g, "ide0", "local-lvm", 40, "")

	g = b.newGuest("qemu", 107, "pve3", true, map[string]string{
		"name": "k8s-node1", "ostype": "l26", "cores": "4", "sockets": "1", "memory": "8192", "cpu": "host",
		"scsihw": "virtio-scsi-single", "boot": "order=scsi0", "agent": "1", "tags": "k8s;lab",
	}, withPool("lab"), paused(), withLoad(0.3, 0.6))
	g.Config["net0"] = b.nic("virtio", "vmbr1", "tag=40")
	b.disk(g, "scsi0", "local-lvm", 50, "discard=on,iothread=1")
	// a passed-through physical disk: shown read-only, and it rules out snapshots
	g.Config["scsi1"] = "/dev/disk/by-id/ata-ST4000NM0035-1V4107_ZC18E2AB,backup=0,size=3726G"

	g = b.newGuest("lxc", 200, "pve1", true, map[string]string{
		"hostname": "dns01", "arch": "amd64", "ostype": "debian", "cores": "1", "memory": "512", "swap": "512",
		"unprivileged": "1", "features": "nesting=1", "onboot": "1", "tags": "dns;infra",
		"nameserver": "1.1.1.1", "searchdomain": "lab.example", "startup": "order=1",
	}, withPool("prod"), withLoad(0.02, 0.35), withHA(haGrp))
	g.Config["net0"] = b.ctNIC("gw=10.10.0.1,ip=10.10.0.53/24")
	b.disk(g, "rootfs", "ceph-vm", 8, "")
	b.snapshot(g, "before-bind-update", "", "", 3*24*time.Hour, false)

	g = b.newGuest("lxc", 201, "pve2", true, map[string]string{
		"hostname": "proxy", "arch": "amd64", "ostype": "debian", "cores": "2", "memory": "1024", "swap": "512",
		"unprivileged": "1", "features": "nesting=1", "onboot": "1", "tags": "infra;web",
	}, withLoad(0.05, 0.4))
	g.Config["net0"] = b.ctNIC("ip=dhcp")
	b.disk(g, "rootfs", "local-zfs", 8, "")
	b.disk(g, "mp0", "local-zfs", 32, "backup=1,mp=/var/cache/nginx")

	g = b.newGuest("lxc", 202, "pve3", true, map[string]string{
		"hostname": "monitoring", "arch": "amd64", "ostype": "ubuntu", "cores": "2", "memory": "2048", "swap": "0",
		"unprivileged": "1", "features": "keyctl=1,nesting=1", "onboot": "1", "tags": "infra;monitoring",
	}, withLoad(0.12, 0.55))
	g.Config["net0"] = b.ctNIC("ip=dhcp,ip6=auto")
	b.disk(g, "rootfs", "local-lvm", 16, "")
	// a bind mount of a host path (set by root on the CLI): no volume actions
	g.Config["mp0"] = "/srv/prometheus,mp=/var/lib/prometheus,backup=0"

	g = b.newGuest("lxc", 203, "pve1", false, map[string]string{
		"hostname": "sandbox", "arch": "amd64", "ostype": "alpine", "cores": "1", "memory": "256", "swap": "256",
		"unprivileged": "1", "tags": "lab",
	}, withPool("lab"))
	g.Config["net0"] = b.ctNIC("ip=dhcp")
	b.disk(g, "rootfs", "local-lvm", 4, "")

	g = b.newGuest("lxc", 299, "pve2", false, map[string]string{
		"hostname": "ct-debian13-tmpl", "arch": "amd64", "ostype": "debian", "cores": "1", "memory": "512",
		"swap": "512", "unprivileged": "1", "template": "1", "tags": "template",
	})
	g.Config["net0"] = b.ctNIC("ip=dhcp")
	b.disk(g, "rootfs", "local-lvm", 4, "")

	b.file("local", "pve1", "local:iso/debian-13.2.0-amd64-netinst.iso", "iso", "iso", 784334848, 20*24*time.Hour, "", 0)
	b.file("local", "pve3", "local:iso/virtio-win-0.1.271.iso", "iso", "iso", 726499328, 60*24*time.Hour, "", 0)
	b.file("local", "pve1", "local:import/debian-13-genericcloud-amd64.qcow2", "import", "qcow2", 3*gib, 10*24*time.Hour, "", 0)
	b.file("local", "pve1", "local:import/appliance.ova", "import", "ova", 2*gib, 5*24*time.Hour, "", 0)
	b.importSources()
	b.sanScenario()
	b.file("local", "pve1", "local:snippets/userdata.yaml", "snippets", "snippet", 412, 30*24*time.Hour, "", 0)
	// a disk whose guest no longer exists (left behind after a failed restore)
	b.file("local-lvm", "pve1", "local-lvm:vm-999-disk-0", "images", "raw", 8*gib, 70*24*time.Hour, "", 999)
	for _, n := range []string{"pve1", "pve2"} {
		b.file("local", n, "local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst", "vztmpl", "tzst", 129761280, 40*24*time.Hour, "", 0)
	}
	b.file("nas-backup", "", "nas-backup:iso/ubuntu-24.04.3-live-server-amd64.iso", "iso", "iso", 3213064192, 90*24*time.Hour, "", 0)
	b.file("nas-backup", "", "nas-backup:vztmpl/alpine-3.22-default_20250617_amd64.tar.xz", "vztmpl", "txz", 3204512, 120*24*time.Hour, "", 0)
	b.backups([]int{101, 102, 103, 200}, "nas-backup", 3)
	// a Proxmox Backup Server datastore: encrypted backups of 200, one failed verification
	b.addStorage(&storage{ID: "pbs-store", Type: "pbs", Content: "backup", Shared: true, Total: 20 * tib, BaseUsed: 2 * tib,
		Extra: map[string]any{"server": "10.10.0.8", "datastore": "main", "username": "pve@pbs",
			"fingerprint":   "6f:3a:9c:21:b4:7e:d0:58:13:aa:42:c9:8e:05:f7:61:2b:d4:90:3c:7a:e6:11:58:c2:0f:9d:84:36:b1:e5:2a",
			"prune-backups": "keep-last=3,keep-daily=7"}})
	b.backups([]int{102, 200}, "pbs-store", 4)
	for _, v := range b.st.volumes {
		if v.Storage != "pbs-store" {
			continue
		}
		v.Verified = "ok"
		if v.VMID == 200 {
			v.Encrypted = "e4:9b:11:62:0c:af:73:d8:25:90:4e:b6:3f:a1:58:c7:02:6d:e9:84:17:5b:c3:2a:f0:98:41:dd:6e:3c:b7:05"
		}
	}
	b.st.volumes[len(b.st.volumes)-1].Verified = "failed"
	b.jobs()
}

// importSources gives the lab's OVA its metadata and adds an OVF, an NFS storage for VM images
// (a place to extract OVAs to) and an ESXi host with three guests.
func (b *builder) importSources() {
	last := func() *volume { return b.st.volumes[len(b.st.volumes)-1] }
	b.st.volumes[len(b.st.volumes)-1].Import = &importMeta{
		Disks: []importDisk{{Key: "scsi0", File: "appliance-disk1.vmdk", Size: 16 * gib}, {Key: "scsi1", File: "appliance-disk2.vmdk", Size: 4 * gib}},
		EFI:   true,
		Net:   []importNIC{{Key: "net0", Model: "vmxnet3"}, {Key: "net1", Model: "e1000"}},
		Args: map[string]string{"name": "appliance", "memory": "2048", "cores": "2", "ostype": "l26",
			"bios": "ovmf", "boot": "order=scsi0;scsi1"},
		Warnings: []importWarn{{Type: "ova-needs-extracting"}, {Type: "efi-state-lost", Key: "bios", Value: "ovmf"}},
	}
	b.file("local", "pve1", "local:import/router.ovf", "import", "ovf", 9*1024, 3*24*time.Hour, "", 0)
	last().Import = &importMeta{
		Disks: []importDisk{{Key: "sata0", File: "router-disk1.vmdk", Size: 2 * gib}},
		Net:   []importNIC{{Key: "net0", Model: "e1000"}, {Key: "net1", Model: "e1000"}, {Key: "net2", Model: "e1000"}},
		Args:  map[string]string{"name": "router", "memory": "512", "cores": "1", "ostype": "other", "boot": "order=sata0"},
	}
	b.file("local", "pve1", "local:import/router-disk1.vmdk", "import", "vmdk", 310*1024*1024, 3*24*time.Hour, "", 0)
	b.addStorage(&storage{ID: "nas-vm", Type: "nfs", Content: "images", Shared: true, Total: 8 * tib, BaseUsed: 1 * tib,
		Extra: map[string]any{"server": "10.10.0.5", "export": "/mnt/tank/vm", "path": "/mnt/pve/nas-vm", "options": "vers=4.2"}})
	b.addStorage(&storage{ID: "esxi-lab", Type: "esxi", Content: "import", Shared: true,
		Extra: map[string]any{"server": "10.10.0.50", "username": "root"}})
	vmx := func(dir, name string, m *importMeta) {
		b.file("esxi-lab", "", "esxi-lab:ha-datacenter/"+dir+"/"+name+"/"+name+".vmx", "import", "vmx", 0, 0, "", 0)
		last().Import = m
	}
	vmx("datastore1", "web01", &importMeta{
		Disks: []importDisk{{Key: "scsi0", File: "web01.vmdk", Size: 40 * gib}, {Key: "scsi1", File: "web01_1.vmdk", Size: 100 * gib}},
		Net:   []importNIC{{Key: "net0", Model: "vmxnet3", MAC: "00:50:56:a1:12:01"}},
		Args: map[string]string{"name": "web01", "memory": "4096", "sockets": "2", "cores": "2", "ostype": "l26",
			"scsihw": "pvscsi", "boot": "order=scsi0", "ide0": "none,media=cdrom"},
		Warnings: []importWarn{{Type: "guest-is-running"}, {Type: "cdrom-image-ignored", Key: "ide0", Value: "[datastore1] iso/debian-12.iso"}},
	})
	vmx("datastore1", "win-app", &importMeta{
		Disks: []importDisk{{Key: "sata0", File: "win-app.vmdk", Size: 80 * gib}},
		EFI:   true,
		Net:   []importNIC{{Key: "net0", Model: "e1000e", MAC: "00:50:56:a1:12:02"}},
		Args: map[string]string{"name": "win-app", "memory": "8192", "sockets": "1", "cores": "4", "ostype": "win11",
			"bios": "ovmf", "boot": "order=sata0"},
		Warnings: []importWarn{{Type: "efi-state-lost", Key: "bios", Value: "ovmf"}},
	})
	vmx("datastore2", "legacy-db", &importMeta{
		Disks: []importDisk{{Key: "scsi0", File: "legacy-db.vmdk", Size: 20 * gib}},
		Net:   []importNIC{{Key: "net0", Model: "vmxnet3", MAC: "00:50:56:a1:12:03"}, {Key: "net1", Model: "e1000", MAC: "00:50:56:a1:12:04"}},
		Args: map[string]string{"name": "legacy-db", "memory": "2048", "sockets": "1", "cores": "2", "ostype": "l26",
			"scsihw": "lsi", "boot": "order=scsi0"},
		Warnings: []importWarn{{Type: "nvme-unsupported", Key: "nvme0"}, {Type: "serial-port-socket-only", Key: "serial0"}},
	})
}

// jobs adds the lab's backup and replication jobs. Every guest but 107 is covered by a backup job.
func (b *builder) jobs() {
	st := b.st
	st.backupJobs = []*backupJob{
		{ID: "backup-" + b.uuid()[:13], Conf: map[string]string{
			"schedule": "21:00", "storage": "nas-backup", "all": "1", "exclude": "107", "mode": "snapshot",
			"compress": "zstd", "notes-template": "{{guestname}}", "enabled": "1", "notification-mode": "auto",
			"comment": "Nightly backup of all guests"}},
		{ID: "backup-" + b.uuid()[:13], Conf: map[string]string{
			"schedule": "sat 02:00", "storage": "pbs-store", "pool": "prod", "mode": "snapshot", "enabled": "1",
			"prune-backups": "keep-last=4,keep-weekly=8", "fleecing": "enabled=1,storage=local-lvm",
			"repeat-missed": "1", "notes-template": "{{guestname}} ({{node}})", "comment": "Weekly prod to PBS"}},
		{ID: "backup-" + b.uuid()[:13], Conf: map[string]string{
			"schedule": "mon..fri 12:30", "storage": "local", "vmid": "104", "node": "pve3", "mode": "stop",
			"compress": "lzo", "enabled": "0", "script": "/usr/local/bin/vzdump-hook.pl", "lockwait": "60",
			"comment": "Windows AD before patch day"}},
	}
	now := b.now
	healthy := &replJob{ID: "201-0", Guest: 201, JobNum: 0, Target: "pve1", Source: "pve2",
		Conf:     map[string]string{"schedule": "*/15", "rate": "50", "comment": "Fast failover to pve1"},
		LastSync: now.Add(-6 * time.Minute).Unix(), LastTry: now.Add(-6 * time.Minute).Unix(), Duration: 3.21}
	healthy.NextSync = nextReplSync(healthy, now)
	ts := now.Add(-6 * time.Minute).UTC().Format("2006-01-02 15:04:05")
	healthy.Log = []string{
		ts + " 201-0: start replication job",
		ts + " 201-0: guest => CT 201, running => 1",
		ts + " 201-0: volumes => local-zfs:subvol-201-disk-0,local-zfs:subvol-201-disk-1",
		ts + " 201-0: freeze guest filesystem",
		ts + " 201-0: create snapshot '__replicate_201-0_" + fmt.Sprint(healthy.LastSync) + "__' on local-zfs:subvol-201-disk-0",
		ts + " 201-0: thaw guest filesystem",
		ts + " 201-0: using secure transmission, rate limit: 50 MByte/s",
		ts + " 201-0: incremental sync 'local-zfs:subvol-201-disk-0'",
		ts + " 201-0: end replication job",
	}
	failMsg := "No common base snapshot on volume(s) local-zfs:subvol-201-disk-0\nPlease remove the problematic volume(s) from the replication target or delete and re-create the whole job 201-1"
	broken := &replJob{ID: "201-1", Guest: 201, JobNum: 1, Target: "pve3", Source: "pve2",
		Conf:     map[string]string{"schedule": "22:30", "comment": "Nightly copy to pve3"},
		LastSync: now.Add(-74 * time.Hour).Unix(), LastTry: now.Add(-50 * time.Minute).Unix(), Duration: 2.03,
		FailCount: 3, Error: failMsg, failWith: failMsg}
	broken.NextSync = broken.LastTry + 3600
	tf := now.Add(-50 * time.Minute).UTC().Format("2006-01-02 15:04:05")
	broken.Log = []string{
		tf + " 201-1: start replication job",
		tf + " 201-1: guest => CT 201, running => 1",
		tf + " 201-1: volumes => local-zfs:subvol-201-disk-0,local-zfs:subvol-201-disk-1",
		tf + " 201-1: end replication job with error: No common base snapshot on volume(s) local-zfs:subvol-201-disk-0",
		"Please remove the problematic volume(s) from the replication target or delete and re-create the whole job 201-1",
	}
	st.replJobs = []*replJob{healthy, broken}
}

func (b *builder) single() {
	st := b.st
	st.clusterID = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	b.addNode("edge1", 1, "10.0.10.2", "Intel(R) N305", 1, 8, 8, 32*gib, 41*24*time.Hour)
	b.addStorage(&storage{ID: "local", Type: "dir", Content: "iso,vztmpl,backup,snippets", Total: 98 * gib, BaseUsed: 14 * gib,
		Extra: map[string]any{"path": "/var/lib/vz"}})
	b.addStorage(&storage{ID: "local-zfs", Type: "zfspool", Content: "images,rootdir", Total: 1800 * gib, BaseUsed: 20 * gib,
		Extra: map[string]any{"pool": "rpool/data", "sparse": 1}})
	st.pools["home"] = &pool{ID: "home", Comment: "Home automation"}
	st.options = map[string]any{"keyboard": "de", "mac_prefix": "BC:24:11"}

	g := b.newGuest("qemu", 100, "edge1", true, map[string]string{
		"name": "router", "ostype": "other", "cores": "2", "sockets": "1", "memory": "2048", "boot": "order=scsi0",
		"scsihw": "virtio-scsi-single", "onboot": "1", "startup": "order=1", "tags": "network",
		"hostpci0": "0000:02:00,pcie=0",
	}, withLoad(0.06, 0.4))
	g.Config["machine"] = "q35"
	g.Config["net0"] = b.nic("virtio", "vmbr0", "")
	g.Config["net1"] = b.nic("virtio", "vmbr1", "")
	b.disk(g, "scsi0", "local-zfs", 16, "iothread=1")

	g = b.newGuest("qemu", 101, "edge1", true, map[string]string{
		"name": "homeassistant", "ostype": "l26", "bios": "ovmf", "machine": "q35", "cores": "2", "sockets": "1",
		"memory": "4096", "agent": "1", "boot": "order=scsi0", "scsihw": "virtio-scsi-single", "onboot": "1",
		"tags": "home", "usb0": "host=10c4:ea60",
	}, withPool("home"), withLoad(0.1, 0.6))
	g.Config["net0"] = b.nic("virtio", "vmbr0", "")
	b.disk(g, "efidisk0", "local-zfs", 1, "efitype=4m")
	b.disk(g, "scsi0", "local-zfs", 32, "discard=on,iothread=1,ssd=1")

	g = b.newGuest("qemu", 102, "edge1", false, map[string]string{
		"name": "nas", "ostype": "l26", "cores": "2", "sockets": "1", "memory": "8192", "boot": "order=scsi0",
		"scsihw": "virtio-scsi-single", "tags": "storage",
	})
	g.Config["net0"] = b.nic("virtio", "vmbr0", "")
	b.disk(g, "scsi0", "local-zfs", 16, "iothread=1")
	b.disk(g, "scsi1", "local-zfs", 500, "backup=0,iothread=1")

	g = b.newGuest("qemu", 9000, "edge1", false, map[string]string{
		"name": "debian13-cloud", "template": "1", "ostype": "l26", "cores": "1", "memory": "1024",
		"scsihw": "virtio-scsi-single", "boot": "order=scsi0", "ide2": "local-zfs:vm-9000-cloudinit,media=cdrom",
		"ciuser": "debian", "ipconfig0": "ip=dhcp", "serial0": "socket", "vga": "serial0",
	})
	g.Config["net0"] = b.nic("virtio", "vmbr0", "")
	b.disk(g, "scsi0", "local-zfs", 3, "")

	g = b.newGuest("lxc", 200, "edge1", true, map[string]string{
		"hostname": "pihole", "arch": "amd64", "ostype": "debian", "cores": "1", "memory": "512", "swap": "512",
		"unprivileged": "1", "features": "nesting=1", "onboot": "1", "tags": "dns;network",
	}, withLoad(0.02, 0.3))
	g.Config["net0"] = b.ctNIC("gw=10.0.10.1,ip=10.0.10.53/24")
	b.disk(g, "rootfs", "local-zfs", 4, "")

	g = b.newGuest("lxc", 201, "edge1", true, map[string]string{
		"hostname": "jellyfin", "arch": "amd64", "ostype": "ubuntu", "cores": "4", "memory": "4096", "swap": "1024",
		"unprivileged": "0", "features": "nesting=1", "onboot": "1", "tags": "media",
		"dev0": "/dev/dri/renderD128,gid=104",
	}, withPool("home"), withLoad(0.2, 0.5))
	g.Config["net0"] = b.ctNIC("ip=dhcp")
	b.disk(g, "rootfs", "local-zfs", 16, "")
	g.Config["mp0"] = "/tank/media,mp=/media,ro=1"

	g = b.newGuest("lxc", 202, "edge1", false, map[string]string{
		"hostname": "test", "arch": "amd64", "ostype": "alpine", "cores": "1", "memory": "256", "swap": "0",
		"unprivileged": "1",
	})
	g.Config["net0"] = b.ctNIC("ip=dhcp")
	b.disk(g, "rootfs", "local-zfs", 2, "")

	b.file("local", "edge1", "local:iso/debian-13.2.0-amd64-netinst.iso", "iso", "iso", 784334848, 20*24*time.Hour, "", 0)
	b.file("local", "edge1", "local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst", "vztmpl", "tzst", 129761280, 40*24*time.Hour, "", 0)
	b.file("local", "edge1", "local:snippets/user-data.yaml", "snippets", "snippets", 1342, 15*24*time.Hour, "", 0)
	b.backups([]int{101, 200, 201}, "local", 2)
}

// fresh: a node just installed, no guests and no cluster (cluster create and join tests).
func (b *builder) fresh() {
	st := b.st
	st.clusterID = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
	b.addNode("pve-new", 1, "10.10.0.21", "AMD EPYC 4244P 6-Core Processor", 1, 6, 12, 64*gib, 2*time.Hour)
	b.addStorage(&storage{ID: "local", Type: "dir", Content: "iso,vztmpl,backup,import", Total: 98 * gib, BaseUsed: 4 * gib,
		Extra: map[string]any{"path": "/var/lib/vz"}})
	b.addStorage(&storage{ID: "local-lvm", Type: "lvmthin", Content: "images,rootdir", Total: 800 * gib, BaseUsed: 0,
		Extra: map[string]any{"vgname": "pve", "thinpool": "data"}})
	st.options = map[string]any{}
}

func (b *builder) big() {
	st := b.st
	st.clusterName = "perf"
	st.clusterID = "0f9e8d7c-6b5a-4f3e-9d2c-1b0a9f8e7d6c"
	st.configVer = 42
	cpu := "AMD EPYC 9654 96-Core Processor"
	for i := 1; i <= 3; i++ {
		b.addNode(fmt.Sprintf("pve%d", i), i, fmt.Sprintf("10.10.0.%d", 10+i), cpu, 2, 96, 384, 1536*gib, time.Duration(30+i)*24*time.Hour)
	}
	b.standardStorages(true)
	b.s.storageByID("ceph-vm").Total = 400 * tib
	st.options = map[string]any{"keyboard": "en-us", "mac_prefix": "BC:24:11"}
	envs := []string{"prod", "stage", "dev", "qa"}
	apps := []string{"web", "api", "db", "cache", "queue", "worker", "ci", "build", "k8s", "mon", "log", "proxy", "vpn", "mail", "dns", "git", "wiki", "search"}
	for _, e := range envs {
		st.pools[e] = &pool{ID: e, Comment: strings.ToUpper(e[:1]) + e[1:] + " environment"}
	}
	r := b.s.rnd
	for i := 0; i < 1500; i++ {
		vmid := 1000 + i
		nodeName := fmt.Sprintf("pve%d", i%3+1)
		env := envs[r.Intn(len(envs))]
		app := apps[r.Intn(len(apps))]
		name := fmt.Sprintf("%s-%s-%03d", app, env, i)
		typ := "qemu"
		if i%5 >= 3 {
			typ = "lxc"
		}
		template := i%150 == 0
		running := !template && r.Intn(4) != 0
		tags := env + ";" + app
		cores := []string{"1", "2", "4", "8"}[r.Intn(4)]
		mem := []string{"1024", "2048", "4096", "8192", "16384"}[r.Intn(5)]
		opts := []gopt{withPool(env), withLoad(0.02+0.4*r.Float64(), 0.3+0.6*r.Float64())}
		if env == "prod" && running && r.Intn(10) == 0 {
			opts = append(opts, withHA(""))
		}
		var g *guest
		if typ == "qemu" {
			conf := map[string]string{
				"name": name, "ostype": "l26", "cores": cores, "sockets": "1", "memory": mem,
				"scsihw": "virtio-scsi-single", "boot": "order=scsi0", "agent": "1", "tags": tags,
			}
			if template {
				conf["template"] = "1"
			}
			g = b.newGuest("qemu", vmid, nodeName, running, conf, opts...)
			g.Config["net0"] = b.nic("virtio", "vmbr0", "firewall=1")
			b.disk(g, "scsi0", "ceph-vm", 32, "discard=on,iothread=1")
		} else {
			conf := map[string]string{
				"hostname": name, "arch": "amd64", "ostype": "debian", "cores": cores, "memory": mem, "swap": "512",
				"unprivileged": "1", "features": "nesting=1", "tags": tags,
			}
			if template {
				conf["template"] = "1"
			}
			g = b.newGuest("lxc", vmid, nodeName, running, conf, opts...)
			g.Config["net0"] = b.ctNIC("ip=dhcp")
			b.disk(g, "rootfs", "ceph-vm", 8, "")
		}
	}
}

// backups adds nightly vzdump archives for the last n days.
func (b *builder) backups(vmids []int, storeID string, days int) {
	for d := days; d >= 1; d-- {
		day := b.now.Add(-time.Duration(d) * 24 * time.Hour)
		at := time.Date(day.Year(), day.Month(), day.Day(), 2, 0, 0, 0, time.UTC)
		for i, id := range vmids {
			g := b.st.guests[id]
			ts := at.Add(time.Duration(i*3) * time.Minute)
			kind, ext := "qemu", "vma.zst"
			if g.Type == "lxc" {
				kind, ext = "lxc", "tar.zst"
			}
			name := fmt.Sprintf("%s:backup/vzdump-%s-%d-%s.%s", storeID, kind, id, ts.Format("2006_01_02-15_04_05"), ext)
			if isPBS(b.s.storageByID(storeID)) {
				ext = "pbs-vm"
				pk := "vm"
				if g.Type == "lxc" {
					ext, pk = "pbs-ct", "ct"
				}
				name = fmt.Sprintf("%s:backup/%s/%d/%s", storeID, pk, id, ts.Format("2006-01-02T15:04:05Z"))
			}
			size := guestDiskSize(g) / 5
			b.file(storeID, g.Node, name, "backup", ext, size, b.now.Sub(ts), g.name(), id)
			v := b.st.volumes[len(b.st.volumes)-1]
			v.Conf = copyMap(g.Config)
			delete(v.Conf, "lock")
		}
	}
}

// history seeds finished tasks and cluster log entries from the past days.
func (b *builder) history() {
	type spec struct {
		node, typ, id, user string
		start               time.Time
		dur                 time.Duration
		status              string
		lines               []string
	}
	var specs []spec
	for d := 3; d >= 1; d-- {
		day := b.now.Add(-time.Duration(d) * 24 * time.Hour)
		at := time.Date(day.Year(), day.Month(), day.Day(), 2, 0, 0, 0, time.UTC)
		for _, n := range b.st.nodes {
			var ids []string
			for _, id := range b.s.sortedVMIDs() {
				g := b.st.guests[id]
				if g.Node == n.Name && !g.isTemplate() && len(ids) < 4 {
					ids = append(ids, strconv.Itoa(id))
				}
			}
			if len(ids) == 0 {
				continue
			}
			lines := []string{"INFO: starting new backup job: vzdump " + strings.Join(ids, " ") + " --mode snapshot --compress zstd --notes-template '{{guestname}}' --quiet 1"}
			for _, id := range ids {
				lines = append(lines,
					"INFO: Starting Backup of VM "+id+" (qemu)",
					"INFO: Backup started at "+at.Format("2006-01-02 15:04:05"),
					"INFO: status = running",
					"INFO: creating vzdump archive",
					"INFO: transferred 32.00 GiB in 94 seconds (348.6 MiB/s)",
					"INFO: Finished Backup of VM "+id+" (00:01:36)")
			}
			lines = append(lines, "INFO: Backup job finished successfully")
			status := "OK"
			if d == 2 && n == b.st.nodes[len(b.st.nodes)-1] {
				status = "job errors"
				lines[len(lines)-1] = "INFO: Backup job finished with errors"
			}
			specs = append(specs, spec{n.Name, "vzdump", "", "root@pam", at, time.Duration(len(ids)*100) * time.Second, status, lines})
			specs = append(specs, spec{n.Name, "aptupdate", "", "root@pam", at.Add(3 * time.Hour), 9 * time.Second, "OK",
				[]string{"starting apt-get update", "Hit:1 http://deb.debian.org/debian trixie InRelease", "Reading package lists...", "Building dependency tree..."}})
		}
	}
	for _, id := range b.s.sortedVMIDs() {
		g := b.st.guests[id]
		if !g.running() || len(specs) > 60 {
			continue
		}
		typ := "qmstart"
		if g.Type == "lxc" {
			typ = "vzstart"
		}
		specs = append(specs, spec{g.Node, typ, strconv.Itoa(id), "root@pam", g.StartedAt.Add(-2 * time.Second), 2 * time.Second, "OK", nil})
	}
	if g := b.st.guests[105]; g != nil && b.st.clusterName == "lab" {
		specs = append(specs, spec{"pve1", "qmstart", "105", "alice@pve", b.now.Add(-26 * time.Hour), 3 * time.Second,
			"start failed: QEMU exited with code 1", []string{"generating cloud-init ISO", "kvm: -drive file=/dev/pve/vm-105-disk-0: Could not open '/dev/pve/vm-105-disk-0': No such file or directory"}})
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].start.Before(specs[j].start) })
	s := b.s
	for _, sp := range specs {
		n := b.st.nodeByName[sp.node]
		if sp.start.Before(n.BootTime) {
			continue
		}
		b.st.nextPID += 1 + s.rnd.Intn(500)
		pstart := int64(sp.start.Sub(n.BootTime) / (10 * time.Millisecond))
		t := &task{
			Node: sp.node, PID: b.st.nextPID, PStart: pstart, Start: sp.start, Type: sp.typ, ID: sp.id, User: sp.user,
			End: sp.start.Add(sp.dur), Done: true, ExitStatus: sp.status,
		}
		for i, l := range sp.lines {
			t.lines = append(t.lines, taskLine{at: time.Duration(i) * time.Second, text: l})
		}
		t.UPID = formatUPID(sp.node, t.PID, pstart, sp.start, sp.typ, sp.id, sp.user)
		b.st.tasks = append(b.st.tasks, t)
		b.st.taskByID[t.UPID] = t
		s.addLogAt(sp.start, sp.node, sp.user, 6, "pvedaemon", fmt.Sprintf("<%s> starting task %s", sp.user, t.UPID))
		s.addLogAt(t.End, sp.node, sp.user, 6, "pvedaemon", fmt.Sprintf("<%s> end task %s %s", sp.user, t.UPID, sp.status))
	}
	// Keep the log in time order.
	sort.SliceStable(b.st.clusterLog, func(i, j int) bool { return b.st.clusterLog[i].Time < b.st.clusterLog[j].Time })
	for i, e := range b.st.clusterLog {
		e.UID = i + 1
	}
	b.st.logUID = len(b.st.clusterLog)
	s.addLog(b.st.nodes[0].Name, "root@pam", 6, "pvedaemon", "successful auth for user 'root@pam'")
}
