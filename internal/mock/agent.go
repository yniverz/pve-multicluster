package mock

import (
	"fmt"
	"regexp"
	"strings"
)

var macRe = regexp.MustCompile(`(?i)(?:hwaddr|virtio|e1000e?|vmxnet3|rtl8139)=([0-9a-f:]{17})`)

// guestIP is a stable fake address per guest, so tests can assert on it.
func guestIP(vmid int) string { return fmt.Sprintf("10.0.10.%d", 20+vmid%200) }

func guestMAC(g *guest) string {
	if m := macRe.FindStringSubmatch(g.Config["net0"]); m != nil {
		return strings.ToLower(m[1])
	}
	return "bc:24:11:00:00:01"
}

// GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces
func handleAgentNetwork(c *ctx) (any, *apiError) {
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
	ip := guestIP(g.VMID)
	return map[string]any{"result": []any{
		map[string]any{"name": "lo", "hardware-address": "00:00:00:00:00:00", "ip-addresses": []any{
			map[string]any{"ip-address": "127.0.0.1", "ip-address-type": "ipv4", "prefix": 8},
			map[string]any{"ip-address": "::1", "ip-address-type": "ipv6", "prefix": 128},
		}},
		map[string]any{"name": "eth0", "hardware-address": guestMAC(g), "ip-addresses": []any{
			map[string]any{"ip-address": ip, "ip-address-type": "ipv4", "prefix": 24},
			map[string]any{"ip-address": "fe80::be24:11ff:fe00:1", "ip-address-type": "ipv6", "prefix": 64},
		}},
	}}, nil
}

// GET /nodes/{node}/lxc/{vmid}/interfaces
func handleCTInterfaces(c *ctx) (any, *apiError) {
	g, err := c.guest("lxc", "VM.Audit")
	if err != nil {
		return nil, err
	}
	if g.Status != "running" {
		return nil, nil // PVE 9.3.1 answers a stopped container with null
	}
	return []any{
		map[string]any{"name": "lo", "hwaddr": "00:00:00:00:00:00", "inet": "127.0.0.1/8", "inet6": "::1/128"},
		map[string]any{"name": "eth0", "hwaddr": guestMAC(g), "inet": guestIP(g.VMID) + "/24", "inet6": "fe80::be24:11ff:fe00:2/64"},
	}, nil
}
