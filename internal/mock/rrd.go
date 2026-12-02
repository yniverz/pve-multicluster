package mock

import (
	"hash/fnv"
	"math"
	"strconv"
	"strings"
	"time"
)

var rrdResolution = map[string]int64{
	"hour":   60,
	"day":    1800,
	"week":   10800,
	"month":  43200,
	"year":   604800,
	"decade": 4838400,
}

const rrdPoints = 70

// rrdParams reads timeframe and cf. Only node graphs offer "decade" (PVE 9).
func rrdParams(c *ctx) (string, string, *apiError) {
	tfs := []string{"hour", "day", "week", "month", "year"}
	if c.s.major >= 9 && strings.HasSuffix(c.path, "/nodes/"+c.vars["node"]+"/rrddata") {
		tfs = append(tfs, "decade")
	}
	tf, err := c.enumParam("timeframe", "", tfs...)
	if err != nil {
		return "", "", err
	}
	cf, err := c.enumParam("cf", "AVERAGE", "AVERAGE", "MAX")
	if err != nil {
		return "", "", err
	}
	return tf, cf, nil
}

func hash64(parts ...string) uint64 {
	h := fnv.New64a()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// noise is a smooth, deterministic signal in [0,1] for key at unix time t.
func (s *Server) noise(key string, t float64) float64 {
	h := hash64(key, s.seedStr)
	ph1 := float64(h%6283) / 1000
	ph2 := float64((h>>16)%6283) / 1000
	p1 := 3600.0 * (1 + float64((h>>32)%12))   // 1..12 h
	p2 := 86400.0 * (1 + float64((h>>40)%3)/2) // 1..2 days
	bucket := int64(t) / 300
	j := float64(hash64(key, s.seedStr, strconv.FormatInt(bucket, 10))%1000) / 1000
	v := 0.5 + 0.22*math.Sin(t/p1*2*math.Pi+ph1) + 0.18*math.Sin(t/p2*2*math.Pi+ph2) + 0.1*(j-0.5)
	return math.Max(0, math.Min(1, v))
}

// rrdSeries generates rrdPoints rows ending at the current aligned time.
// gen receives the row timestamp and w(sub) (a noise sample for this row and
// sub-key, the bucket maximum for cf=MAX) and returns the row's values, or nil
// for a row without data.
func (s *Server) rrdSeries(tf, cf, key string, gen func(t int64, w func(sub string) float64) map[string]any) []map[string]any {
	res := rrdResolution[tf]
	now := s.clock.Now().Unix()
	end := now - now%res
	out := make([]map[string]any, 0, rrdPoints)
	for i := rrdPoints - 1; i >= 0; i-- {
		t := end - int64(i)*res
		w := func(sub string) float64 {
			k := key + "/" + sub
			if cf == "MAX" {
				m := 0.0
				for j := 0; j < 4; j++ {
					m = math.Max(m, s.noise(k, float64(t-res*int64(j)/4)))
				}
				return m
			}
			return s.noise(k, float64(t))
		}
		row := gen(t, w)
		if row == nil {
			row = map[string]any{}
		}
		row["time"] = t
		out = append(out, row)
	}
	return out
}

// --- live metrics ---

func (s *Server) nodeCPU(n *node, t time.Time) float64 {
	return 0.02 + n.Load*0.6*s.noise("node/"+n.Name+"/cpu", float64(t.Unix()))
}

func (s *Server) nodeMemUsed(n *node, t time.Time) int64 {
	var guestMem int64
	for _, g := range s.st.guests {
		if g.Node == n.Name && g.running() {
			guestMem += s.guestMem(g, t)
		}
	}
	base := int64(float64(n.MemTotal) * (0.06 + 0.02*s.noise("node/"+n.Name+"/mem", float64(t.Unix()))))
	used := base + guestMem
	if used > n.MemTotal*95/100 {
		used = n.MemTotal * 95 / 100
	}
	return used
}

func (s *Server) nodeRootUsed(n *node) int64 { return n.RootTotal * 18 / 100 }

func (s *Server) guestCPU(g *guest, t time.Time) float64 {
	if !g.running() || g.QMPStatus == "paused" {
		return 0
	}
	return 0.003 + g.Load*s.noise("guest/"+itoa(g.VMID)+"/cpu", float64(t.Unix()))
}

func (s *Server) guestMem(g *guest, t time.Time) int64 {
	if !g.running() {
		return 0
	}
	max := guestMemBytes(g)
	f := g.MemFrac * (0.9 + 0.1*s.noise("guest/"+itoa(g.VMID)+"/mem", float64(t.Unix())))
	return int64(float64(max) * f)
}

func (s *Server) guestUptime(g *guest, t time.Time) int64 {
	if !g.running() || g.StartedAt.IsZero() {
		return 0
	}
	up := int64(t.Sub(g.StartedAt).Seconds())
	if up < 0 {
		return 0
	}
	return up
}

// guestCounters returns cumulative netin, netout, diskread, diskwrite.
func (s *Server) guestCounters(g *guest, t time.Time) (int64, int64, int64, int64) {
	up := s.guestUptime(g, t)
	h := hash64("rate", itoa(g.VMID))
	rate := int64(2000 + h%60000)
	return up * rate, up * rate / 3, up * rate * 2, up * rate
}

func (s *Server) nodeRRD(c *ctx, n *node) (any, *apiError) {
	tf, cf, err := rrdParams(c)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now()
	memUsed := float64(s.nodeMemUsed(n, now))
	nine := s.major >= 9
	return s.rrdSeries(tf, cf, "node/"+n.Name, func(t int64, w func(string) float64) map[string]any {
		if time.Unix(t, 0).Before(n.BootTime) {
			return nil
		}
		cpu := 0.02 + n.Load*0.6*w("cpu")
		row := map[string]any{
			"cpu":       cpu,
			"maxcpu":    n.Threads,
			"iowait":    0.002 + 0.03*w("io"),
			"loadavg":   cpu * float64(n.Threads) * 1.1,
			"memtotal":  n.MemTotal,
			"memused":   memUsed * (0.92 + 0.08*w("mem")),
			"swaptotal": n.SwapTotal,
			"swapused":  float64(n.SwapTotal) * 0.02 * w("swap"),
			"roottotal": n.RootTotal,
			"rootused":  float64(s.nodeRootUsed(n)) * (0.99 + 0.01*w("root")),
			"netin":     2e5 + 4e6*w("netin"),
			"netout":    1e5 + 3e6*w("netout"),
		}
		if nine {
			row["memavailable"] = float64(n.MemTotal) - row["memused"].(float64)
			row["arcsize"] = float64(n.MemTotal) * 0.05 * (0.8 + 0.2*w("arc"))
			row["pressurecpusome"] = 0.5 * w("pcpu")
			row["pressureiosome"] = 0.8 * w("pio")
			row["pressureiofull"] = 0.4 * w("pio")
			row["pressurememorysome"] = 0.05 * w("pmem")
			row["pressurememoryfull"] = 0.01 * w("pmem")
		}
		return row
	}), nil
}

func (s *Server) guestRRD(c *ctx, g *guest) (any, *apiError) {
	tf, cf, err := rrdParams(c)
	if err != nil {
		return nil, err
	}
	maxmem := float64(guestMemBytes(g))
	maxdisk := guestDiskSize(g)
	cpus := guestCPUs(g)
	id := itoa(g.VMID)
	nine := s.major >= 9
	return s.rrdSeries(tf, cf, "guest/"+id, func(t int64, w func(string) float64) map[string]any {
		if !g.running() || time.Unix(t, 0).Before(g.StartedAt) {
			return nil
		}
		row := map[string]any{
			"cpu":       0.003 + g.Load*w("cpu"),
			"maxcpu":    cpus,
			"mem":       maxmem * g.MemFrac * (0.9 + 0.1*w("mem")),
			"maxmem":    maxmem,
			"disk":      0,
			"maxdisk":   maxdisk,
			"netin":     500 + 2e5*w("netin"),
			"netout":    300 + 1e5*w("netout"),
			"diskread":  1e3 + 5e5*w("dr"),
			"diskwrite": 1e3 + 3e5*w("dw"),
		}
		if g.Type == "lxc" {
			row["disk"] = float64(maxdisk) * 0.3 * (0.95 + 0.05*w("disk"))
		}
		if nine {
			if g.Type == "qemu" {
				row["memhost"] = row["mem"].(float64) * 1.05
			}
			row["pressurecpusome"] = 0.3 * w("pcpu")
			row["pressureiosome"] = 0.2 * w("pio")
			row["pressurememorysome"] = 0.01 * w("pmem")
		}
		return row
	}), nil
}

func itoa(n int) string { return strconv.Itoa(n) }
