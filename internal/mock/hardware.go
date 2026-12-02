package mock

import "strings"

// Host hardware lists and cluster resource mappings, as PVE 9.3 returns them (shortened).

func handleNodeUSB(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	return []map[string]any{
		{"busnum": 1, "devnum": 1, "port": 0, "level": 0, "class": 9, "vendid": "1d6b", "prodid": "0002", "speed": "480", "product": "EHCI Host Controller", "manufacturer": "Linux xhci-hcd"},
		{"busnum": 1, "devnum": 3, "port": 2, "level": 1, "class": 0, "vendid": "10c4", "prodid": "ea60", "speed": "12", "usbpath": "2", "product": "CP2102 USB to UART Bridge Controller", "manufacturer": "Silicon Labs", "serial": "0001"},
		{"busnum": 2, "devnum": 2, "port": 1, "level": 1, "class": 0, "vendid": "0781", "prodid": "5583", "speed": "5000", "usbpath": "1", "product": "Ultra Fit", "manufacturer": "SanDisk"},
	}, nil
}

func handleNodePCI(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	dev := func(id, class, vendor, device, vname, dname string, group int, mdev bool) map[string]any {
		m := map[string]any{"id": id, "class": class, "vendor": vendor, "device": device, "vendor_name": vname,
			"device_name": dname, "iommugroup": group, "subsystem_vendor": vendor, "subsystem_device": "0x0000"}
		if mdev {
			m["mdev"] = 1
		}
		return m
	}
	return []map[string]any{
		dev("0000:00:02.0", "0x030000", "0x8086", "0x3e92", "Intel Corporation", "CoffeeLake-S GT2 [UHD Graphics 630]", 1, true),
		dev("0000:01:00.0", "0x030000", "0x10de", "0x1c82", "NVIDIA Corporation", "GP107 [GeForce GTX 1050 Ti]", 2, false),
		dev("0000:01:00.1", "0x040300", "0x10de", "0x0fb9", "NVIDIA Corporation", "GP107GL High Definition Audio Controller", 2, false),
		dev("0000:02:00.0", "0x020000", "0x8086", "0x1533", "Intel Corporation", "I210 Gigabit Network Connection", 3, false),
	}, nil
}

// handleNodePCIMdev: GET /nodes/{node}/hardware/pci/{pci-id-or-mapping}/mdev. Only the Intel GPU
// (GVT-g) offers mediated device types here.
func handleNodePCIMdev(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	id := strings.TrimPrefix(c.vars["pci-id-or-mapping"], "0000:")
	if id != "00:02.0" {
		return []map[string]any{}, nil
	}
	used := 0
	for _, g := range c.s.st.guests {
		for k, v := range g.Config {
			if strings.HasPrefix(k, "hostpci") && strings.Contains(v, "mdev=") && strings.Contains(v, "00:02") {
				used++
			}
		}
	}
	return []map[string]any{
		{"type": "i915-GVTg_V5_4", "name": "GVTg_V5_4", "available": max(2-used, 0), "description": "low_gm_size: 128MB\nhigh_gm_size: 512MB\nfence: 4\nresolution: 1920x1200\nweight: 4"},
		{"type": "i915-GVTg_V5_8", "name": "GVTg_V5_8", "available": max(1-used, 0), "description": "low_gm_size: 64MB\nhigh_gm_size: 384MB\nfence: 4\nresolution: 1024x768\nweight: 2"},
	}, nil
}

// cpuFlagSupport: which lab nodes support a flag (pve1/pve2 are AMD EPYC, pve3 is an Intel Xeon).
func (s *Server) cpuFlagSupport(flag string) []string {
	out := []string{}
	for _, name := range s.sortedNodeNames() {
		n := s.st.nodeByName[name]
		intel := strings.Contains(n.CPUModel, "Intel")
		switch {
		case strings.HasPrefix(flag, "amd-") || flag == "virt-ssbd" || flag == "svm":
			if intel {
				continue
			}
		case flag == "md-clear" || flag == "flush-l1d" || flag == "vmx" || flag == "hv-evmcs":
			if !intel {
				continue
			}
		case flag == "3dnow" || flag == "3dnowext":
			continue
		}
		out = append(out, name)
	}
	return out
}

// The node's short list of commonly used flags (9.3 lists these 13).
var commonCPUFlags = []string{"nested-virt", "aes", "md-clear", "pcid", "spec-ctrl", "ssbd", "ibpb", "virt-ssbd", "amd-ssbd", "amd-no-ssb", "pdpe1gb", "hv-tlbflush", "hv-evmcs"}

// More flags QEMU knows (the cluster endpoint lists several hundred; a sample here).
var moreCPUFlags = []string{"3dnow", "3dnowext", "apic", "avx", "avx2", "avx512f", "clflush", "cmov", "cx16", "flush-l1d", "fma", "hypervisor", "invtsc", "lahf_lm", "movbe", "popcnt", "rdrand", "rdseed", "sha-ni", "smep", "smap", "sse4.1", "sse4.2", "svm", "vmx", "x2apic", "xsave"}

func handleCPUFlags(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	if c.str("arch") == "aarch64" {
		return []map[string]any{{"name": "pauth", "description": "Pointer authentication.", "supported-on": []string{}}}, nil
	}
	out := []map[string]any{}
	for _, f := range commonCPUFlags {
		out = append(out, map[string]any{"name": f, "supported-on": c.s.cpuFlagSupport(f)})
	}
	return out, nil
}

// handleClusterCPUFlags: GET /cluster/qemu/cpu-flags (9.2+), every flag with per-node support.
func handleClusterCPUFlags(c *ctx) (any, *apiError) {
	if c.str("arch") == "aarch64" {
		return []map[string]any{{"name": "pauth", "supported-on": []string{}}, {"name": "sve", "supported-on": []string{}}}, nil
	}
	out := []map[string]any{}
	for _, f := range append(append([]string{}, commonCPUFlags...), moreCPUFlags...) {
		out = append(out, map[string]any{"name": f, "supported-on": c.s.cpuFlagSupport(f)})
	}
	return out, nil
}
