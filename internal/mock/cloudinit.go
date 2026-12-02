package mock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Cloud-Init: config keys apply at once (also on running VMs); the drive image is generated at
// start or on request. GET .../cloudinit compares the config with the values the current image was
// built from: a key whose value changed since carries "pending" (or "delete").

// ciListed are the keys GET .../cloudinit reports (as observed on PVE 9.3).
var ciListed = []string{"ciuser", "cipassword", "sshkeys", "nameserver", "searchdomain"}

const maskedPassword = "**********"

func isCloudInitKey(k string) bool {
	switch k {
	case "ciuser", "cipassword", "citype", "cicustom", "ciupgrade", "sshkeys", "nameserver", "searchdomain":
		return true
	}
	return strings.HasPrefix(k, "ipconfig")
}

// hashCIPassword stores a password the way PVE does: hashed (values already hashed stay).
func hashCIPassword(v string) string {
	if v == "" || strings.HasPrefix(v, "$") {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	return "$5$mock$" + hex.EncodeToString(sum[:16])
}

// noteCloudInitChange remembers the values the image was built from before the first change to a
// running VM's Cloud-Init keys.
func noteCloudInitChange(g *guest, keys []string) {
	if g.Type != "qemu" || !g.running() || g.CIImage != nil || !hasCloudInit(g) {
		return
	}
	for _, k := range keys {
		if isCloudInitKey(k) {
			g.CIImage = map[string]string{}
			for _, ck := range ciListed {
				if v, ok := g.Config[ck]; ok {
					g.CIImage[ck] = v
				}
			}
			return
		}
	}
}

func ciShown(k, v string) string {
	if k == "cipassword" && v != "" {
		return maskedPassword
	}
	return v
}

func handleCloudInitGet(c *ctx) (any, *apiError) {
	g, err := c.guest("qemu", "VM.Audit")
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	if !hasCloudInit(g) {
		return out, nil
	}
	for _, k := range ciListed {
		cur := g.Config[k]
		img := cur
		if g.CIImage != nil {
			img = g.CIImage[k]
		}
		if cur == "" && img == "" {
			continue
		}
		e := map[string]any{"key": k}
		if img != "" {
			e["value"] = ciShown(k, img)
		}
		if cur != img {
			if cur == "" {
				e["delete"] = 1
			} else {
				e["pending"] = ciShown(k, cur)
			}
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i]["key"].(string) < out[j]["key"].(string) })
	return out, nil
}

func handleCloudInitRegenerate(c *ctx) (any, *apiError) {
	g, err := c.guest("qemu", "VM.Config.Cloudinit")
	if err != nil {
		return nil, err
	}
	if err := c.checkLock(g); err != nil {
		return nil, err
	}
	if !hasCloudInit(g) {
		return nil, internalErr("no cloudinit disk found")
	}
	g.CIImage = nil
	return nil, nil
}

// --- monitor (HMP) ---

var monitorInfo = map[string]func(g *guest) string{
	"version": func(*guest) string { return "10.1.2 (pve-qemu-kvm mock)" },
	"status": func(g *guest) string {
		return "VM status: " + g.QMPStatus
	},
	"name": func(g *guest) string { return g.Config["name"] },
	"uuid": func(g *guest) string {
		return parseProp(g.Config["smbios1"]).get("uuid")
	},
	"kvm": func(*guest) string { return "kvm support: enabled" },
	"cpus": func(g *guest) string {
		n := 1
		fmt.Sscan(g.Config["cores"], &n)
		var b strings.Builder
		for i := 0; i < n; i++ {
			mark := " "
			if i == 0 {
				mark = "*"
			}
			fmt.Fprintf(&b, "%sCPU #%d: thread_id=%d\r\n", mark, i, 4200+i)
		}
		return strings.TrimSuffix(b.String(), "\r\n")
	},
	"block": func(g *guest) string {
		var lines []string
		for _, k := range guestDisks(g, g.Config) {
			lines = append(lines, fmt.Sprintf("drive-%s (#block%d): %s (raw)", k, len(lines)+100, diskVolume(g.Config[k])))
		}
		return strings.Join(lines, "\r\n")
	},
}

// monitorModify are commands that need Sys.Modify; monitorRoot only root@pam may run.
var monitorModify = privSet(strings.Fields("stop cont c system_reset system_powerdown sendkey balloon eject set_link"))
var monitorRoot = privSet(strings.Fields("device_add device_del drive_add drive_del migrate netdev_add netdev_del nmi quit q screendump"))

func monitorHelp() string {
	keys := make([]string, 0, len(monitorInfo))
	for k := range monitorInfo {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := []string{
		"help|? [cmd] -- show the help",
		"info [subcommand] -- show information about the VM (" + strings.Join(keys, ", ") + ")",
		"stop -- pause emulation",
		"cont|c -- resume emulation",
		"system_reset -- reset the system",
		"system_powerdown -- send a power down event",
	}
	return strings.Join(lines, "\r\n")
}

func handleMonitor(c *ctx) (any, *apiError) {
	g, err := c.guest("qemu", "Sys.Audit", "Sys.Modify")
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(c.str("command"))
	if len(fields) == 0 {
		return nil, paramErr1("command", "property is missing and it is not optional")
	}
	cmd := fields[0]
	denied := internalErr("command '%s' non-existent or not assigned a required permission yet, limiting to root user", strings.Join(fields, " "))
	switch {
	case cmd == "help" || cmd == "?" || cmd == "info":
	case monitorModify[cmd]:
		if err := c.require(fmt.Sprintf("/vms/%d", g.VMID), "Sys.Modify"); err != nil {
			return nil, err
		}
	case monitorRoot[cmd]:
		if c.who.authID() != "root@pam" {
			return nil, denied
		}
	default:
		return nil, denied
	}
	if !g.running() {
		return nil, internalErr("VM %d not running", g.VMID)
	}
	out := ""
	switch cmd {
	case "help", "?":
		out = monitorHelp()
	case "info":
		if len(fields) < 2 {
			out = monitorHelp()
			break
		}
		f, ok := monitorInfo[fields[1]]
		if !ok {
			out = fmt.Sprintf("info: unknown subcommand '%s'", fields[1])
			break
		}
		out = f(g)
	case "stop":
		g.QMPStatus = "paused"
	case "cont", "c":
		g.QMPStatus = "running"
	case "system_reset":
		g.StartedAt = c.s.clock.Now().Add(-time.Second)
	default:
		out = ""
	}
	if out != "" {
		out += "\r\n"
	}
	return out, nil
}
