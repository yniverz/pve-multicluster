package mock

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Read-only node information used by the summaries: node config (location, notes), subscription,
// APT repositories and package versions, the system report, Ceph status and guest OS info. Shapes
// follow PVE 9.3.

var nodeConfigKeys = map[string]bool{
	"description": true, "location": true, "wakeonlan": true, "startall-onboot-delay": true,
	"ballooning-target": true, "acme": true, "acmedomain0": true, "acmedomain1": true, "acmedomain2": true,
	"acmedomain3": true, "acmedomain4": true, "acmedomain5": true,
}

func nodeConfigDigest(cfg map[string]string) string {
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha1.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s: %s\n", k, cfg[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func handleNodeConfigGet(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Audit"); err != nil {
		return nil, err
	}
	out := map[string]any{}
	if p := c.str("property"); p != "" {
		if v, ok := n.Config[p]; ok {
			out[p] = v
		}
		return out, nil
	}
	for k, v := range n.Config {
		out[k] = v
	}
	if len(n.Config) > 0 {
		out["digest"] = nodeConfigDigest(n.Config)
	}
	return out, nil
}

func handleNodeConfigPut(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	if d := c.str("digest"); d != "" && d != nodeConfigDigest(n.Config) {
		return nil, internalErr("detected modified configuration - file changed by other user? Try again.")
	}
	if n.Config == nil {
		n.Config = map[string]string{}
	}
	next := map[string]string{}
	for k, v := range n.Config {
		next[k] = v
	}
	for _, k := range splitList(c.str("delete")) {
		delete(next, k)
	}
	changed := map[string]bool{}
	for k, v := range c.params {
		if k == "delete" || k == "digest" {
			continue
		}
		if !nodeConfigKeys[k] {
			return nil, paramErr1(k, "property is not defined in schema and the schema does not allow additional properties")
		}
		if k == "location" {
			if msgs := checkFormat(dcOptionFormats["location"], v); len(msgs) > 0 {
				return nil, paramErr1(k, formatErr(k, msgs))
			}
		}
		next[k] = v
		changed[k] = true
	}
	if err := c.s.checkAcmeDomains(next, changed); err != nil {
		return nil, err
	}
	n.Config = next
	return nil, nil
}

// Subscriptions: the first node of a cluster has a community subscription, the others none. Keys
// set through the API: pve<sockets><level>-<10 hex>; the mock's server accepts keys whose hex part
// starts with 0 and calls others invalid.
var subKeyRe = regexp.MustCompile(`^\s*pve([1248])([cbsp])-(arm-)?[0-9a-f]{10}\s*$`)

var subLevels = map[string]string{"c": "Community", "b": "Basic", "s": "Standard", "p": "Premium"}

func (s *Server) subscription(n *node) map[string]any {
	key, set := s.st.subKeys[n.Name]
	if !set && n.ID == 1 && s.st.clusterName != "" {
		key = "pve2c-0123456789"
	}
	if key == "" {
		return map[string]any{
			"status": "notfound", "message": "There is no subscription key", "serverid": serverID(n),
			"url": "https://www.proxmox.com/en/proxmox-virtual-environment/pricing",
		}
	}
	m := subKeyRe.FindStringSubmatch(key)
	sockets, level := m[1], m[2]
	hex := key[strings.LastIndex(key, "-")+1:]
	if !strings.HasPrefix(hex, "0") {
		return map[string]any{"status": "invalid", "key": key, "message": "Invalid subscription key", "serverid": serverID(n),
			"checktime": s.clock.Now().Unix(), "url": "https://www.proxmox.com/en/proxmox-virtual-environment/pricing"}
	}
	n2, _ := strconv.Atoi(sockets)
	return map[string]any{
		"status": "active", "level": level, "key": key, "serverid": serverID(n),
		"productname": fmt.Sprintf("Proxmox VE %s Subscription %s CPUs/year", subLevels[level], sockets),
		"regdate":     "2026-01-15 00:00:00", "nextduedate": "2027-01-15", "sockets": n2,
		"checktime": s.clock.Now().Add(-6 * time.Hour).Unix(),
	}
}

func serverID(n *node) string {
	return strings.ToUpper(fmt.Sprintf("%032x", sha(n.Name))[:32])
}

func handleNodeSubscription(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	out := c.s.subscription(n)
	// The key is shown only to users with Sys.Audit on the node.
	if c.require("/nodes/"+n.Name, "Sys.Audit") != nil {
		delete(out, "key")
		delete(out, "serverid")
	}
	return out, nil
}

func handleNodeSubscriptionSet(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	key := c.str("key")
	if key == "" {
		return nil, paramErr1("key", "property is missing and it is not optional")
	}
	if !subKeyRe.MatchString(key) || len(key) > 32 {
		return nil, paramErr1("key", "value does not match the regex pattern")
	}
	c.s.st.subKeys[n.Name] = strings.TrimSpace(key)
	if st := c.s.subscription(n); st["status"] != "active" {
		return nil, internalErr("%s\n", st["message"])
	}
	return nil, nil
}

func handleNodeSubscriptionCheck(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	return nil, nil
}

func handleNodeSubscriptionDelete(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Modify"); err != nil {
		return nil, err
	}
	c.s.st.subKeys[n.Name] = ""
	return nil, nil
}

func (c *ctx) pveSuite() string {
	if c.s.major >= 9 {
		return "trixie"
	}
	return "bookworm"
}

func handleAptVersions(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Audit"); err != nil {
		return nil, err
	}
	mgr := c.s.ver.version
	pkgs := [][2]string{
		{"proxmox-ve", mgr}, {"pve-manager", mgr}, {"proxmox-kernel-helper", "9.2.2"}, {"pve-qemu-kvm", "10.1.2-4"},
		{"qemu-server", "9.1.3"}, {"pve-container", "6.0.18"}, {"lxc-pve", "6.0.5-3"}, {"proxmox-backup-client", "4.1.2-1"},
		{"zfsutils-linux", "2.4.1-pve1"}, {"ceph-common", "20.2.0-pve1"},
	}
	out := make([]map[string]any, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, map[string]any{"Package": p[0], "Version": p[1], "OldVersion": p[1], "CurrentState": "Installed",
			"Title": p[0], "Description": p[0], "Arch": "amd64", "Origin": "Proxmox", "Priority": "optional", "Section": "admin"})
	}
	return out, nil
}

func handleNodeReport(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Audit"); err != nil {
		return nil, err
	}
	return fmt.Sprintf("\n==== general system info ====\n\n# hostname\n%s\n\n# pveversion --verbose\nproxmox-ve: %s (running kernel: 6.17.2-1-pve)\n\n==== storage ====\n\n# pvesm status\nName  Type  Status\nlocal dir   active\n",
		n.Name, c.s.ver.version), nil
}

func handleAgentOSInfo(c *ctx) (any, *apiError) {
	g, err := c.guest("qemu", "VM.GuestAgent.Audit", "VM.Monitor", "VM.Audit")
	if err != nil {
		return nil, err
	}
	if g.Status != "running" {
		return nil, internalErr("VM %d is not running", g.VMID)
	}
	if a := g.Config["agent"]; !(a == "1" || strings.HasPrefix(a, "1,") || strings.Contains(a, "enabled=1")) {
		return nil, internalErr("No QEMU guest agent configured")
	}
	if strings.HasPrefix(g.Config["ostype"], "win") {
		return map[string]any{"result": map[string]any{"id": "mswindows", "name": "Microsoft Windows", "pretty-name": "Windows Server 2025 Standard",
			"version": "Microsoft Windows Server 2025", "version-id": "2025", "kernel-release": "26100", "kernel-version": "10.0", "machine": "x86_64"}}, nil
	}
	return map[string]any{"result": map[string]any{"id": "debian", "name": "Debian GNU/Linux", "pretty-name": "Debian GNU/Linux 13 (trixie)",
		"version": "13 (trixie)", "version-id": "13", "kernel-release": "6.12.48+deb13-amd64", "kernel-version": "#1 SMP PREEMPT_DYNAMIC", "machine": "x86_64"}}, nil
}

// handleWakeOnLAN sends the magic packet for a node (from the node handling the call) and returns
// the MAC address. It needs a `wakeonlan` entry in the node's config.
func handleWakeOnLAN(c *ctx) (any, *apiError) {
	n, err := c.anyNode()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.PowerMgmt"); err != nil {
		return nil, err
	}
	raw := n.Config["wakeonlan"]
	mac := ""
	for _, part := range strings.Split(raw, ",") {
		if k, v, ok := strings.Cut(part, "="); ok {
			if k == "mac" {
				mac = v
			}
		} else if part != "" {
			mac = part
		}
	}
	if mac == "" {
		return nil, internalErr("No wake on LAN MAC address defined for '%s'!", n.Name)
	}
	c.s.addLog(n.Name, c.who.authID(), 6, "pvedaemon", fmt.Sprintf("wake on LAN packet sent for '%s'", n.Name))
	if !n.Online && !n.Waking {
		n.Waking = true
		c.s.after(5*time.Second, func() { c.s.powerOn(n) })
	}
	return mac, nil
}

// handleNodePower is POST /nodes/{node}/status: the node shuts down (its guests stop) or reboots
// (back after 15 s, starting guests with onboot set).
func handleNodePower(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	cmd := c.str("command")
	if cmd == "" {
		return nil, paramErr1("command", "property is missing and it is not optional")
	}
	if cmd != "reboot" && cmd != "shutdown" {
		return nil, paramErr1("command", fmt.Sprintf("value '%s' does not have a value in the enumeration 'reboot, shutdown'", cmd))
	}
	if err := c.require("/nodes/"+n.Name, "Sys.PowerMgmt"); err != nil {
		return nil, err
	}
	s := c.s
	s.addLog(n.Name, c.who.authID(), 6, "pvedaemon", fmt.Sprintf("node %s requested by %s", cmd, c.who.authID()))
	s.after(2*time.Second, func() { s.powerOff(n) })
	if cmd == "reboot" {
		n.Waking = true
		s.after(15*time.Second, func() { s.powerOn(n) })
	}
	return nil, nil
}

// handleNodeMaintenance is PUT /nodes/{node}/maintenance (9.3+): requests HA node maintenance. HA
// guests leave the node for another online one while it is set.
func handleNodeMaintenance(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	mode := c.str("maintenance-mode")
	if mode != "enable" && mode != "disable" {
		return nil, paramErr1("maintenance-mode", fmt.Sprintf("value '%s' does not have a value in the enumeration 'enable, disable'", mode))
	}
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	n.Maintenance = mode == "enable"
	n.MaintQueued = n.Maintenance
	s := c.s
	if n.Maintenance {
		// like 9.3.1: queued first, applied by the HA manager a few seconds later
		s.after(3*time.Second, func() { n.MaintQueued = false })
		for _, g := range s.st.guests {
			if g.Node != n.Name || g.HA == nil {
				continue
			}
			for _, o := range s.st.nodes {
				if o.Online && !o.Maintenance && o.Name != n.Name {
					g.Node = o.Name
					break
				}
			}
		}
	}
	s.addLog(n.Name, c.who.authID(), 6, "pve-ha-crm", fmt.Sprintf("node '%s': maintenance mode %sd", n.Name, mode))
	return nil, nil
}

func (s *Server) powerOff(n *node) {
	for _, g := range s.st.guests {
		if g.Node == n.Name && g.Status == "running" {
			s.doStop(g)
		}
	}
	n.Online = false
}

func (s *Server) powerOn(n *node) {
	now := s.clock.Now()
	n.Online = true
	n.Waking = false
	n.BootTime = now
	for _, g := range s.st.guests {
		if g.Node == n.Name && !g.isTemplate() && g.Status != "running" && strings.HasPrefix(g.Config["onboot"], "1") {
			s.doStart(g, now)
		}
	}
}
