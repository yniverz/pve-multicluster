package mock

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type keyRange struct {
	prefix string
	max    int
}

// Config keys accepted by PUT/POST .../config, taken from the API schema's
// parameter names. Indexed keys ("net[n]") are given with their index range.
var qemuKeys = map[string]bool{}
var qemuIndexed = []keyRange{
	{"hostpci", 15}, {"ide", 3}, {"ipconfig", 31}, {"net", 31}, {"numa", 7}, {"parallel", 2},
	{"sata", 5}, {"scsi", 30}, {"serial", 3}, {"unused", 255}, {"usb", 13}, {"virtio", 15}, {"virtiofs", 9},
}
var lxcKeys = map[string]bool{}
var lxcIndexed = []keyRange{{"dev", 255}, {"mp", 255}, {"net", 31}, {"unused", 255}}

func init() {
	for _, k := range strings.Fields(`acpi affinity agent allow-ksm amd-sev arch args audio0 autostart balloon bios boot
		bootdisk cdrom cicustom cipassword citype ciupgrade ciuser cores cpu cpulimit cpuunits description efidisk0
		freeze hookscript hotplug hugepages intel-tdx ivshmem keephugepages keyboard kvm localtime lock machine memory
		migrate_downtime migrate_speed name nameserver numa onboot ostype protection reboot rng0 scsihw searchdomain
		shares smbios1 smp sockets spice_enhancements sshkeys startdate startup tablet tags tdf template tpmstate0
		vcpus vga vmgenid vmstatestorage watchdog`) {
		qemuKeys[k] = true
	}
	for _, k := range strings.Fields(`arch cmode console cores cpulimit cpuunits debug description entrypoint env
		features hookscript hostname lock memory nameserver onboot ostype protection rootfs searchdomain startup swap
		tags template timezone tty unprivileged`) {
		lxcKeys[k] = true
	}
}

var idxRe = regexp.MustCompile(`^([a-z]+)(\d+)$`)

// dnsNameRe follows the documented dns-name format: dot-separated labels of letters, digits and
// inner hyphens.
var dnsNameRe = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$`)

func validConfigKey(typ, key string) bool {
	keys, ranges := qemuKeys, qemuIndexed
	if typ == "lxc" {
		keys, ranges = lxcKeys, lxcIndexed
	}
	if keys[key] {
		return true
	}
	m := idxRe.FindStringSubmatch(key)
	if m == nil {
		return false
	}
	n, _ := strconv.Atoi(m[2])
	if len(m[2]) > 1 && m[2][0] == '0' {
		return false
	}
	for _, r := range ranges {
		if r.prefix == m[1] && n <= r.max {
			return true
		}
	}
	return false
}

var (
	qemuIntKeys  = privSet(strings.Fields("cores sockets vcpus balloon cpuunits shares migrate_speed snaptime"))
	qemuBoolKeys = privSet(strings.Fields("acpi autostart freeze kvm localtime numa onboot protection reboot tablet template tdf ciupgrade keephugepages allow-ksm"))
	lxcIntKeys   = privSet(strings.Fields("cores memory swap cpuunits tty snaptime"))
	lxcBoolKeys  = privSet(strings.Fields("onboot protection console debug template unprivileged"))
	numberKeys   = privSet(strings.Fields("cpulimit migrate_downtime"))
	readOnlyLXC  = privSet(strings.Fields("unprivileged"))
)

func isDiskKey(typ, key string) bool {
	if typ == "lxc" {
		return key == "rootfs" || strings.HasPrefix(key, "mp") && idxRe.MatchString(key) || strings.HasPrefix(key, "unused")
	}
	if key == "efidisk0" || key == "tpmstate0" {
		return true
	}
	m := idxRe.FindStringSubmatch(key)
	if m == nil {
		return false
	}
	switch m[1] {
	case "ide", "sata", "scsi", "virtio", "unused":
		return true
	}
	return false
}

// typedValue converts a stored config string into the JSON type PVE returns.
func typedValue(typ, key, val string) any {
	if typ == "qemu" && key == "cipassword" {
		return ciShown(key, val)
	}
	ints, bools := qemuIntKeys, qemuBoolKeys
	if typ == "lxc" {
		ints, bools = lxcIntKeys, lxcBoolKeys
	}
	if ints[key] || bools[key] {
		if n, err := strconv.Atoi(val); err == nil {
			return n
		}
	}
	if numberKeys[key] {
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			return f
		}
	}
	return val
}

func typedConfig(typ string, m map[string]string) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = typedValue(typ, k, v)
	}
	return out
}

// validateValue checks and normalizes a config value.
func validateValue(typ, key, val string) (string, string) {
	ints, bools := qemuIntKeys, qemuBoolKeys
	if typ == "lxc" {
		ints, bools = lxcIntKeys, lxcBoolKeys
	}
	switch {
	case ints[key]:
		if _, err := strconv.Atoi(val); err != nil {
			return "", fmt.Sprintf("type check ('integer') failed - got '%s'", val)
		}
	case bools[key]:
		switch strings.ToLower(val) {
		case "1", "true", "yes", "on":
			return "1", ""
		case "0", "false", "no", "off":
			return "0", ""
		}
		return "", fmt.Sprintf("type check ('boolean') failed - got '%s'", val)
	case numberKeys[key]:
		if _, err := strconv.ParseFloat(val, 64); err != nil {
			return "", fmt.Sprintf("type check ('number') failed - got '%s'", val)
		}
	case key == "memory" && typ == "qemu":
		first, _, _ := strings.Cut(val, ",")
		first = strings.TrimPrefix(first, "current=")
		if n, err := strconv.Atoi(first); err != nil || n < 16 {
			return "", fmt.Sprintf("value '%s' does not match the format of 'memory'", val)
		}
	case key == "ostype" && typ == "qemu":
		allowed := []string{"other", "wxp", "w2k", "w2k3", "w2k8", "wvista", "win7", "win8", "win10", "win11", "l24", "l26", "solaris"}
		for _, a := range allowed {
			if a == val {
				return val, ""
			}
		}
		return "", fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", val, strings.Join(allowed, ", "))
	case key == "name" && typ == "qemu", key == "hostname" && typ == "lxc":
		if !dnsNameRe.MatchString(val) {
			return "", "invalid format - value does not look like a valid DNS name"
		}
	case key == "tags":
		// PVE normalizes tags to a ';' separated list.
		return strings.Join(splitList(val), ";"), ""
	}
	return val, ""
}

// --- property strings ---

type propString struct {
	first string // value of the default key (e.g. the volume)
	keys  []string
	vals  map[string]string
}

func parseProp(s string) *propString {
	p := &propString{vals: map[string]string{}}
	for i, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			if i == 0 {
				p.first = part
			}
			continue
		}
		if _, dup := p.vals[k]; !dup {
			p.keys = append(p.keys, k)
		}
		p.vals[k] = v
	}
	return p
}

func (p *propString) get(k string) string { return p.vals[k] }

func (p *propString) set(k, v string) {
	if _, ok := p.vals[k]; !ok {
		p.keys = append(p.keys, k)
	}
	p.vals[k] = v
}

func (p *propString) String() string {
	var parts []string
	if p.first != "" {
		parts = append(parts, p.first)
	}
	for _, k := range p.keys {
		parts = append(parts, k+"="+p.vals[k])
	}
	return strings.Join(parts, ",")
}

// parseSize parses PVE disk sizes like "32G", "512M", "4M", "1T".
func parseSize(s string) int64 {
	if s == "" {
		return 0
	}
	mult := int64(1)
	switch s[len(s)-1] {
	case 'K', 'k':
		mult = 1 << 10
	case 'M', 'm':
		mult = 1 << 20
	case 'G', 'g':
		mult = 1 << 30
	case 'T', 't':
		mult = 1 << 40
	}
	if mult != 1 {
		s = s[:len(s)-1]
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return int64(f * float64(mult))
}

func formatSize(b int64) string {
	switch {
	case b%(1<<40) == 0 && b >= 1<<40:
		return fmt.Sprintf("%dT", b>>40)
	case b%(1<<30) == 0 && b >= 1<<30:
		return fmt.Sprintf("%dG", b>>30)
	case b%(1<<20) == 0 && b >= 1<<20:
		return fmt.Sprintf("%dM", b>>20)
	default:
		return fmt.Sprintf("%dK", b>>10)
	}
}

// diskVolume returns the volume id a disk config value refers to, or "" for
// cdroms without media, "none" and similar.
func diskVolume(val string) string {
	p := parseProp(val)
	v := p.first
	if v == "" {
		v = p.get("volume")
	}
	if v == "" || v == "none" || v == "cdrom" || !strings.Contains(v, ":") {
		return ""
	}
	if p.get("media") == "cdrom" || strings.Contains(v, ":iso/") || strings.HasSuffix(v, ":cloudinit") ||
		strings.Contains(v, "-cloudinit") {
		return ""
	}
	return v
}

// guestDiskSize returns the size of the boot disk (qemu) or rootfs (lxc).
func guestDiskSize(g *guest) int64 {
	if g.Type == "lxc" {
		return parseSize(parseProp(g.Config["rootfs"]).get("size"))
	}
	if boot := g.Config["boot"]; strings.HasPrefix(boot, "order=") {
		for _, k := range strings.Split(strings.TrimPrefix(boot, "order="), ";") {
			if v, ok := g.Config[k]; ok && diskVolume(v) != "" {
				return parseSize(parseProp(v).get("size"))
			}
		}
	}
	for _, k := range []string{"scsi0", "virtio0", "sata0", "ide0"} {
		if v, ok := g.Config[k]; ok && diskVolume(v) != "" {
			return parseSize(parseProp(v).get("size"))
		}
	}
	return 0
}

// guestMemBytes returns configured memory in bytes.
func guestMemBytes(g *guest) int64 {
	m := g.Config["memory"]
	first, _, _ := strings.Cut(m, ",")
	first = strings.TrimPrefix(first, "current=")
	n, err := strconv.ParseInt(first, 10, 64)
	if err != nil || n == 0 {
		n = 512
		if g.Type == "qemu" {
			n = 2048
		}
	}
	return n << 20
}

func guestCPUs(g *guest) int {
	cores, _ := strconv.Atoi(g.Config["cores"])
	if cores == 0 {
		cores = 1
	}
	if g.Type == "lxc" {
		return cores
	}
	sockets, _ := strconv.Atoi(g.Config["sockets"])
	if sockets == 0 {
		sockets = 1
	}
	if v, _ := strconv.Atoi(g.Config["vcpus"]); v > 0 {
		return v
	}
	return cores * sockets
}

// --- pending handling ---

var alwaysImmediate = privSet(strings.Fields("name description tags onboot protection startup hookscript lock cpulimit cpuunits balloon"))
var lxcPendingKeys = privSet(strings.Fields("arch ostype features rootfs cmode console tty entrypoint env timezone"))

// hotpluggable reports whether changing key on a running guest takes effect
// immediately, or is queued as a pending change until the next start.
func hotpluggable(g *guest, key string) bool {
	if alwaysImmediate[key] || (g.Type == "qemu" && isCloudInitKey(key)) {
		return true
	}
	if g.Type == "lxc" {
		if lxcPendingKeys[key] || strings.HasPrefix(key, "dev") {
			return false
		}
		return true
	}
	hp := g.Config["hotplug"]
	if hp == "" {
		hp = "network,disk,usb"
	}
	if hp == "0" {
		return false
	}
	if hp == "1" {
		hp = "network,disk,usb,memory,cpu"
	}
	opts := privSet(splitList(hp))
	m := idxRe.FindStringSubmatch(key)
	prefix := key
	if m != nil {
		prefix = m[1]
	}
	switch prefix {
	case "net":
		return opts["network"]
	case "scsi", "virtio", "sata", "unused":
		return opts["disk"]
	case "ide":
		return opts["disk"]
	case "usb":
		return opts["usb"]
	case "memory":
		return opts["memory"]
	case "vcpus":
		return opts["cpu"]
	}
	return false
}

// effectiveConfig returns the config with pending changes applied.
func (g *guest) effectiveConfig() map[string]string {
	out := copyMap(g.Config)
	for k, v := range g.Pending {
		out[k] = v
	}
	for _, k := range g.PendDel {
		delete(out, k)
	}
	return out
}

// applyPending commits pending changes, as a guest (re)start does.
func (s *Server) applyPending(g *guest) {
	for _, k := range g.PendDel {
		s.removeConfigKey(g, k)
	}
	keys := sortedKeys(g.Pending)
	for _, k := range keys {
		s.setConfigKey(g, k, g.Pending[k])
	}
	g.Pending = map[string]string{}
	g.PendDel = nil
}

// setConfigKey sets key immediately; a disk volume it replaces becomes unused.
func (s *Server) setConfigKey(g *guest, key, val string) {
	if old, ok := g.Config[key]; ok && isDiskKey(g.Type, key) && !strings.HasPrefix(key, "unused") {
		if ov := diskVolume(old); ov != "" && ov != diskVolume(val) {
			g.Config[nextUnused(g)] = ov
		}
	}
	g.Config[key] = val
}

// removeConfigKey deletes key immediately. A detached disk becomes unusedN; an
// unusedN entry is destroyed together with its volume.
func (s *Server) removeConfigKey(g *guest, key string) {
	old, ok := g.Config[key]
	if !ok {
		return
	}
	delete(g.Config, key)
	if !isDiskKey(g.Type, key) {
		return
	}
	vol := diskVolume(old)
	if vol == "" {
		return
	}
	if strings.HasPrefix(key, "unused") {
		s.deleteVolume(vol)
		return
	}
	if g.Type == "lxc" && parseProp(old).get("mp") != "" && !strings.Contains(vol, ":") {
		return // bind mount
	}
	g.Config[nextUnused(g)] = vol
}

func nextUnused(g *guest) string {
	for i := 0; ; i++ {
		k := "unused" + strconv.Itoa(i)
		if _, ok := g.Config[k]; !ok {
			if _, ok := g.Pending[k]; !ok {
				return k
			}
		}
	}
}

func pendingList(g *guest) []map[string]any {
	keys := map[string]bool{}
	for k := range g.Config {
		keys[k] = true
	}
	for k := range g.Pending {
		keys[k] = true
	}
	del := privSet(g.PendDel)
	for k := range del {
		keys[k] = true
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, k := range names {
		e := map[string]any{"key": k}
		if v, ok := g.Config[k]; ok {
			e["value"] = typedValue(g.Type, k, v)
		}
		if v, ok := g.Pending[k]; ok {
			e["pending"] = typedValue(g.Type, k, v)
		}
		if del[k] {
			e["delete"] = 1
		}
		out = append(out, e)
	}
	return out
}
