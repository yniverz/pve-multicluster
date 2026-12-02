package mock

import (
	"fmt"
	"time"
)

func handleNodes(c *ctx) (any, *apiError) {
	now := c.s.clock.Now()
	out := []map[string]any{}
	for _, n := range c.s.st.nodes {
		e := c.s.nodeResource(n, now)
		delete(e, "cgroup-mode")
		delete(e, "host-arch")
		e["ssl_fingerprint"] = n.SSLFP
		if !c.s.canAll(c.who, "/nodes/"+n.Name, "Sys.Audit") {
			// Without Sys.Audit, PVE lists the node but not its usage.
			for _, k := range []string{"cpu", "mem", "disk", "maxcpu", "maxmem", "maxdisk", "uptime"} {
				delete(e, k)
			}
		}
		out = append(out, e)
	}
	return out, nil
}

func handleNodeIndex(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	names := []string{"apt", "capabilities", "ceph", "certificates", "config", "disks", "dns", "firewall", "hardware",
		"hosts", "journal", "lxc", "migrateall", "netstat", "network", "qemu", "query-url-metadata", "replication",
		"report", "rrd", "rrddata", "scan", "sdn", "services", "spiceshell", "startall", "status", "stopall",
		"storage", "subscription", "syslog", "tasks", "termproxy", "time", "version", "vncshell", "vzdump",
		"wakeonlan", "aplinfo"}
	return index("name", names...), nil
}

func handleNodeStatus(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Audit"); err != nil {
		return nil, err
	}
	s := c.s
	now := s.clock.Now()
	cpu := s.nodeCPU(n, now)
	used := s.nodeMemUsed(n, now)
	root := s.nodeRootUsed(n)
	load := func(k string) string {
		return fmt.Sprintf("%.2f", cpu*float64(n.Threads)*(0.9+0.2*s.noise("node/"+n.Name+"/load"+k, float64(now.Unix()))))
	}
	swapUsed := n.SwapTotal / 50
	return map[string]any{
		"cpu":  cpu,
		"wait": 0.002 + 0.01*s.noise("node/"+n.Name+"/io", float64(now.Unix())),
		"cpuinfo": map[string]any{
			"model": n.CPUModel, "sockets": n.Sockets, "cores": n.Cores, "cpus": n.Threads,
			"mhz": "3700.000", "hvm": "1", "user_hz": 100, "flags": "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 hw_pstate ssbd mba ibrs ibpb stibp vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a rdseed adx smap clflushopt clwb sha_ni xsaveopt xsavec xgetbv1 xsaves cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local clzero irperf xsaveerptr rdpru wbnoinvd arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists pausefilter pfthreshold avic v_vmsave_vmload vgif v_spec_ctrl umip pku ospke vaes vpclmulqdq rdpid overflow_recov succor smca fsrm",
		},
		"current-kernel": map[string]any{
			"sysname": "Linux", "release": s.ver.kernel, "machine": "x86_64",
			"version": "#1 SMP PREEMPT_DYNAMIC PMX " + s.ver.kernel + " (2026-10-14T09:12Z)",
		},
		"kversion":   "Linux " + s.ver.kernel + " #1 SMP PREEMPT_DYNAMIC PMX " + s.ver.kernel + " (2026-10-14T09:12Z)",
		"boot-info":  map[string]any{"mode": "efi", "secureboot": 0},
		"idle":       0,
		"loadavg":    []string{load("1"), load("5"), load("15")},
		"memory":     map[string]any{"total": n.MemTotal, "used": used, "free": n.MemTotal - used, "available": n.MemTotal - used*9/10},
		"swap":       map[string]any{"total": n.SwapTotal, "used": swapUsed, "free": n.SwapTotal - swapUsed},
		"rootfs":     map[string]any{"total": n.RootTotal, "used": root, "free": n.RootTotal - root, "avail": n.RootTotal - root},
		"ksm":        map[string]any{"shared": 0},
		"pveversion": "pve-manager/" + s.ver.version + "/" + s.ver.repoid,
		"uptime":     int64(now.Sub(n.BootTime) / time.Second),
	}, nil
}

func handleNodeVersion(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	return handleVersion(c)
}

func handleNodeRRD(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.Audit"); err != nil {
		return nil, err
	}
	return c.s.nodeRRD(c, n)
}

func handleNodeDisksIndex(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	return index("name", "directory", "initgpt", "list", "lvm", "lvmthin", "smart", "wipedisk", "zfs"), nil
}
