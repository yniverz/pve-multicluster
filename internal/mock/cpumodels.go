package mock

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Custom CPU models (9.2+) as PVE 9.3.1 answers them (probed 2026-11-29). Names are stored without
// the "custom-" prefix and listed with it; GET/PUT/DELETE take either form. One digest for the file.
// `reported-model` is required on create; unknown flags are accepted. Permissions live under
// /mapping/cpu.

type cpuModel struct {
	Name  string // without "custom-"
	Props map[string]string
}

var cpuModelKeys = map[string]string{
	"reported-model": "str", "flags": "flags", "hidden": "bool", "hv-vendor-id": "hv", "phys-bits": "phys",
	"guest-phys-bits": "int", "level": "int",
}

var (
	cpuFlagsRe = regexp.MustCompile(`^[+-][a-zA-Z0-9\-_.]+(;[+-][a-zA-Z0-9\-_.]+)*$`)
	hvVendorRe = regexp.MustCompile(`^[a-zA-Z0-9]{1,12}$`)
	physBitsRe = regexp.MustCompile(`^(host|\d+)$`)
)

func (s *Server) cpuModelDigest() string { return sha(s.st.cpuModels) }

func (s *Server) cpuModel(name string) *cpuModel {
	name = strings.TrimPrefix(name, "custom-")
	for _, m := range s.st.cpuModels {
		if m.Name == name {
			return m
		}
	}
	return nil
}

func cpuModelOut(m *cpuModel, digest string) map[string]any {
	out := map[string]any{"cputype": "custom-" + m.Name, "digest": digest}
	for k, v := range m.Props {
		switch cpuModelKeys[k] {
		case "int", "bool":
			n, _ := strconv.Atoi(v)
			out[k] = n
		default:
			out[k] = v
		}
	}
	return out
}

func handleCPUModelList(c *ctx) (any, *apiError) {
	d := c.s.cpuModelDigest()
	out := []map[string]any{}
	for _, m := range c.s.st.cpuModels {
		if c.requireAny("/mapping/cpu/"+m.Name, "Mapping.Audit", "Mapping.Use", "Mapping.Modify") != nil {
			continue
		}
		out = append(out, cpuModelOut(m, d))
	}
	return out, nil
}

func (c *ctx) cpuModelVar() (*cpuModel, *apiError) {
	m := c.s.cpuModel(c.vars["cputype"])
	if m == nil {
		return nil, internalErr("custom CPU model '%s' does not exist\n", strings.TrimPrefix(c.vars["cputype"], "custom-"))
	}
	return m, nil
}

func handleCPUModelGet(c *ctx) (any, *apiError) {
	name := strings.TrimPrefix(c.vars["cputype"], "custom-")
	if err := c.requireAny("/mapping/cpu/"+name, "Mapping.Audit", "Mapping.Use", "Mapping.Modify"); err != nil {
		return nil, err
	}
	m, err := c.cpuModelVar()
	if err != nil {
		return nil, err
	}
	return cpuModelOut(m, c.s.cpuModelDigest()), nil
}

func (c *ctx) cpuModelFields() *apiError {
	errs := map[string]string{}
	for k, v := range c.params {
		if k == "cputype" || k == "delete" || k == "digest" {
			continue
		}
		kind, ok := cpuModelKeys[k]
		switch {
		case !ok:
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
		case kind == "flags" && !cpuFlagsRe.MatchString(v):
			errs[k] = "value does not match the regex pattern"
		case kind == "hv" && !hvVendorRe.MatchString(v):
			errs[k] = "value does not match the regex pattern"
		case kind == "phys" && !physBitsRe.MatchString(v):
			errs[k] = "invalid format - value must be 'host' or a number\n"
		case kind == "bool" && v != "0" && v != "1":
			errs[k] = fmt.Sprintf("type check ('boolean') failed - got '%s'", v)
		case kind == "int":
			n, err := strconv.Atoi(v)
			if err != nil {
				errs[k] = fmt.Sprintf("type check ('integer') failed - got '%s'", v)
			} else if k == "guest-phys-bits" && (n < 32 || n > 64) {
				errs[k] = "value must have a minimum value of 32"
			}
		case k == "reported-model" && !knownCPUModel(v):
			errs[k] = fmt.Sprintf("value '%s' does not have a value in the enumeration", v)
		}
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	return nil
}

func knownCPUModel(v string) bool {
	for _, m := range []string{"486", "athlon", "Broadwell", "Cascadelake-Server", "EPYC", "EPYC-Milan", "EPYC-Genoa",
		"Haswell", "host", "IvyBridge", "kvm32", "kvm64", "max", "qemu32", "qemu64", "SandyBridge", "Skylake-Client",
		"Skylake-Server", "x86-64-v2", "x86-64-v2-AES", "x86-64-v3", "x86-64-v4"} {
		if m == v {
			return true
		}
	}
	return false
}

func handleCPUModelCreate(c *ctx) (any, *apiError) {
	if err := c.require("/mapping/cpu", "Mapping.Modify"); err != nil {
		return nil, err
	}
	raw := c.str("cputype")
	name := strings.TrimPrefix(raw, "custom-")
	errs := map[string]string{}
	if raw == "" {
		errs["cputype"] = "property is missing and it is not optional"
	} else if !validConfigID(raw) || len(raw) > 40 || name == "" {
		errs["cputype"] = fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", raw)
	}
	if c.str("reported-model") == "" {
		errs["reported-model"] = "property is missing and it is not optional"
	}
	if len(errs) > 0 {
		if err := c.cpuModelFields(); err != nil {
			for k, v := range err.Errors {
				errs[k] = v
			}
		}
		return nil, paramErr(errs)
	}
	if err := c.cpuModelFields(); err != nil {
		return nil, err
	}
	if c.s.cpuModel(name) != nil {
		return nil, internalErr("custom CPU model '%s' already exists\n", name)
	}
	m := &cpuModel{Name: name, Props: map[string]string{}}
	for k := range cpuModelKeys {
		if v, ok := c.params[k]; ok {
			m.Props[k] = v
		}
	}
	c.s.st.cpuModels = append(c.s.st.cpuModels, m)
	return nil, nil
}

func handleCPUModelUpdate(c *ctx) (any, *apiError) {
	name := strings.TrimPrefix(c.vars["cputype"], "custom-")
	if err := c.require("/mapping/cpu/"+name, "Mapping.Modify"); err != nil {
		return nil, err
	}
	if err := c.cpuModelFields(); err != nil {
		return nil, err
	}
	m, err := c.cpuModelVar()
	if err != nil {
		return nil, err
	}
	if d := c.str("digest"); d != "" && d != c.s.cpuModelDigest() {
		return nil, internalErr("detected modified configuration - file changed by other user? Try again.\n")
	}
	for _, k := range splitList(c.str("delete")) {
		if k == "reported-model" {
			return nil, internalErr("cannot delete required option 'reported-model'\n")
		}
		delete(m.Props, k)
	}
	for k := range cpuModelKeys {
		if v, ok := c.params[k]; ok {
			m.Props[k] = v
		}
	}
	return nil, nil
}

func handleCPUModelDelete(c *ctx) (any, *apiError) {
	name := strings.TrimPrefix(c.vars["cputype"], "custom-")
	if err := c.require("/mapping/cpu/"+name, "Mapping.Modify"); err != nil {
		return nil, err
	}
	for i, m := range c.s.st.cpuModels {
		if m.Name == name {
			c.s.st.cpuModels = append(c.s.st.cpuModels[:i:i], c.s.st.cpuModels[i+1:]...)
			return nil, nil
		}
	}
	return nil, internalErr("custom CPU model '%s' does not exist\n", name)
}

func (s *Server) cpuModelRoutes(r *router) {
	for _, rt := range []*route{
		r.add("GET", "/cluster/qemu", func(c *ctx) (any, *apiError) {
			return index("name", "cpu-flags", "custom-cpu-models"), nil
		}),
		r.add("GET", "/cluster/qemu/custom-cpu-models", since92("GET", handleCPUModelList)),
		r.add("POST", "/cluster/qemu/custom-cpu-models", since92("POST", handleCPUModelCreate)),
		r.add("GET", "/cluster/qemu/custom-cpu-models/{cputype}", since92("GET", handleCPUModelGet)),
		r.add("PUT", "/cluster/qemu/custom-cpu-models/{cputype}", since92("PUT", handleCPUModelUpdate)),
		r.add("DELETE", "/cluster/qemu/custom-cpu-models/{cputype}", since92("DELETE", handleCPUModelDelete)),
	} {
		rt.minVer = 9
	}
}

// since92: the custom CPU model API exists from 9.2 on.
func since92(method string, h handlerFunc) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if !c.s.atLeast("9.2") {
			return nil, errf(http.StatusNotImplemented, "Method '%s %s' not implemented", method, c.path)
		}
		return h(c)
	}
}

// customCPUNames lists the custom models for the node's CPU model capability list.
func (s *Server) customCPUNames() []string {
	out := []string{}
	for _, m := range s.st.cpuModels {
		out = append(out, "custom-"+m.Name)
	}
	return out
}
