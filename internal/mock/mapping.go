package mock

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Cluster resource mappings (PCI, USB, directory) as PVE 9.3.1 answers them (probed 2026-11-29).
// One digest per kind. A PUT must always carry the whole `map` list (it replaces it). Lists with
// `check-node` add diagnostics per mapping: PCI and directory under `checks`, USB under `errors`
// (an empty list when fine). Unknown nodes and several entries for one node are accepted. Creating a
// directory mapping checks the paths of the entries for the node that handles the call.

type hwMapping struct {
	ID          string
	Description string
	Map         []string
	Props       map[string]string // mdev, live-migration-capable (PCI)
}

var (
	pciPathRe  = regexp.MustCompile(`^(?:[a-f0-9]{4,}:[a-f0-9]{2}:[a-f0-9]{2}(?:\.[a-f0-9])?;)*[a-f0-9]{4,}:[a-f0-9]{2}:[a-f0-9]{2}(?:\.[a-f0-9])?$`)
	hwIDRe     = regexp.MustCompile(`^[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}$`)
	usbPathRe  = regexp.MustCompile(`^(\d+)-(\d+(\.\d+)*)$`)
	nodeNameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?$`)
)

// Directories that exist on the mock nodes (pve3 lacks /srv/shared).
func dirExists(node, path string) bool {
	switch path {
	case "/tmp", "/srv", "/mnt", "/var/lib/vz", "/mnt/data":
		return true
	case "/srv/shared":
		return node != "pve3"
	}
	return false
}

func (s *Server) mappingDigest(kind string) string { return sha(s.st.mappings[kind]) }

func (s *Server) mapping(kind, id string) *hwMapping {
	for _, m := range s.st.mappings[kind] {
		if m.ID == id {
			return m
		}
	}
	return nil
}

func (c *ctx) mayMapping(kind, id string) bool {
	return c.requireAny("/mapping/"+kind+"/"+id, "Mapping.Audit", "Mapping.Use", "Mapping.Modify") == nil
}

func mappingOut(kind string, m *hwMapping, digest string) map[string]any {
	out := map[string]any{"id": m.ID, "type": kind, "digest": digest, "map": append([]string{}, m.Map...)}
	if m.Description != "" {
		out["description"] = m.Description
	}
	for k, v := range m.Props {
		n, _ := strconv.Atoi(v)
		out[k] = n
	}
	return out
}

func handleMappingIndex(c *ctx) (any, *apiError) {
	return index("name", "dir", "pci", "usb"), nil
}

func handleMappingList(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		check := c.str("check-node")
		if check != "" && c.s.st.nodeByName[check] == nil {
			return nil, paramErr1("check-node", "no such cluster node '"+check+"'")
		}
		d := c.s.mappingDigest(kind)
		out := []map[string]any{}
		for _, m := range c.s.st.mappings[kind] {
			if !c.mayMapping(kind, m.ID) {
				continue
			}
			e := mappingOut(kind, m, d)
			if check != "" {
				key := "checks"
				if kind == "usb" {
					key = "errors"
				}
				e[key] = mappingChecks(kind, m, check)
			}
			out = append(out, e)
		}
		return out, nil
	}
}

type mapCheck = map[string]string

func mappingChecks(kind string, m *hwMapping, node string) []mapCheck {
	out := []mapCheck{}
	errf := func(f string, a ...any) {
		out = append(out, mapCheck{"severity": "error", "message": "Invalid configuration: " + fmt.Sprintf(f, a...) + "\n"})
	}
	found := false
	for _, entry := range m.Map {
		p := parseProp(entry).vals
		if p["node"] != node {
			continue
		}
		found = true
		switch kind {
		case "pci":
			path := strings.Split(p["path"], ";")[0]
			dev := mockPCIDevice(path)
			if dev == nil {
				errf("PCI device '%s' not found", path)
				continue
			}
			if hw := dev.vendor + ":" + dev.device; !strings.EqualFold(hw, p["id"]) {
				errf("'id' does not match for '%s' (%s != %s)", m.ID, hw, p["id"])
			}
			if _, ok := p["subsystem-id"]; ok {
				errf("unexpected property 'subsystem-id' configured for device '%s'", path)
			}
			if g, ok := p["iommugroup"]; !ok {
				errf("missing expected property 'iommugroup' for device '%s'", path)
			} else if g != strconv.Itoa(dev.group) {
				errf("'iommugroup' does not match for '%s' (%d != %s)", m.ID, dev.group, g)
			}
			if m.Props["mdev"] == "1" && !dev.mdev {
				errf("'mdev' does not match for '%s' (0 != 1)", m.ID)
			}
		case "usb":
			if !mockUSBHas(p["id"], p["path"]) {
				what := p["id"]
				if p["path"] != "" {
					what = p["path"]
				}
				errf("USB device '%s' not found", what)
			}
		case "dir":
			if !dirExists(node, p["path"]) {
				errf("Path %s does not exist", p["path"])
			}
		}
	}
	if !found {
		out = append(out, mapCheck{"severity": "warning", "message": "No mapping for node " + node + "."})
	}
	return out
}

type mockPCI struct {
	path, vendor, device string
	group                int
	mdev                 bool
}

var mockPCIDevices = []mockPCI{
	{"0000:00:02.0", "8086", "3e92", 1, true},
	{"0000:01:00.0", "10de", "1c82", 2, false},
	{"0000:01:00.1", "10de", "0fb9", 2, false},
	{"0000:02:00.0", "8086", "1533", 3, false},
}

// mockPCIDevice finds a device by path; a path without function means its first function.
func mockPCIDevice(path string) *mockPCI {
	if !strings.Contains(path, ".") {
		path += ".0"
	}
	for i := range mockPCIDevices {
		if mockPCIDevices[i].path == path {
			return &mockPCIDevices[i]
		}
	}
	return nil
}

func mockUSBHas(id, path string) bool {
	devs := map[string]string{"1d6b:0002": "", "10c4:ea60": "1-2", "0781:5583": "2-1"}
	if path != "" {
		for _, p := range devs {
			if p == path {
				return true
			}
		}
		return false
	}
	_, ok := devs[strings.ToLower(id)]
	return ok
}

// checkMapEntries validates the `map` items; errors are keyed "map[i]" like PVE's.
func checkMapEntries(kind string, items []string) map[string]string {
	errs := map[string]string{}
	allowed := map[string]map[string]bool{
		"pci": {"node": true, "path": true, "id": true, "iommugroup": true, "subsystem-id": true, "description": true},
		"usb": {"node": true, "path": true, "id": true, "description": true},
		"dir": {"node": true, "path": true},
	}[kind]
	required := map[string][]string{"pci": {"id", "node", "path"}, "usb": {"id", "node"}, "dir": {"node", "path"}}[kind]
	for i, it := range items {
		key := fmt.Sprintf("map[%d]", i)
		p := parseProp(it)
		var msgs []string
		for _, k := range p.keys {
			v := p.vals[k]
			switch {
			case !allowed[k]:
				msgs = append(msgs, k+": property is not defined in schema and the schema does not allow additional properties")
			case k == "node" && !nodeNameRe.MatchString(v):
				msgs = append(msgs, k+": invalid format - value does not look like a valid node name")
			case k == "id" && !hwIDRe.MatchString(v), k == "subsystem-id" && !hwIDRe.MatchString(v):
				msgs = append(msgs, k+": value does not match the regex pattern")
			case k == "path" && kind == "pci" && !pciPathRe.MatchString(v):
				msgs = append(msgs, k+": value does not match the regex pattern")
			case k == "path" && kind == "usb" && !usbPathRe.MatchString(v):
				msgs = append(msgs, k+": value does not match the regex pattern")
			case k == "path" && kind == "dir" && (!strings.HasPrefix(v, "/") || strings.ContainsAny(v, ";,=()")):
				msgs = append(msgs, k+": invalid format - Value does not look like a valid absolute path. These symbols are currently not allowed in path: ;,=()\n")
			case k == "iommugroup":
				if _, err := strconv.Atoi(v); err != nil {
					msgs = append(msgs, fmt.Sprintf("%s: type check ('integer') failed - got '%s'", k, v))
				}
			}
		}
		if p.first != "" {
			msgs = append(msgs, "value without key, but schema does not define a default key")
		}
		for _, k := range required {
			if _, ok := p.vals[k]; !ok {
				msgs = append(msgs, k+": property is missing and it is not optional")
			}
		}
		if len(msgs) > 0 {
			errs[key] = formatErr(key, msgs)
		}
	}
	return errs
}

var mappingFlags = map[string]bool{"mdev": true, "live-migration-capable": true}

func mappingFail(kind, op string) string {
	if kind == "dir" {
		return op + " directory mapping failed: "
	}
	return op + " hardware mapping failed: "
}

// mappingFields checks description, flags and map; it returns the parsed map list (nil if absent).
func (c *ctx) mappingFields(kind string, create bool) ([]string, *apiError) {
	errs := map[string]string{}
	for k := range c.params {
		switch {
		case k == "id" || k == "map" || k == "description" || k == "delete" || k == "digest":
		case kind == "pci" && mappingFlags[k]:
			if v := c.str(k); v != "0" && v != "1" {
				errs[k] = fmt.Sprintf("type check ('boolean') failed - got '%s'", v)
			}
		default:
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
		}
	}
	items := c.list("map")
	if len(items) > 0 {
		for k, v := range checkMapEntries(kind, items) {
			errs[k] = v
		}
	} else if create || kind == "usb" {
		errs["map"] = "property is missing and it is not optional"
	}
	if len(c.str("description")) > 4096 {
		errs["description"] = "value may only be 4096 characters long"
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	return items, nil
}

func (c *ctx) checkLocalDirs(kind string, items []string, prefix string) *apiError {
	if kind != "dir" {
		return nil
	}
	local := c.s.apiNode()
	for _, it := range items {
		p := parseProp(it).vals
		if p["node"] == local && !dirExists(local, p["path"]) {
			return internalErr("%sPath %s does not exist\n", prefix, p["path"])
		}
	}
	return nil
}

func handleMappingCreate(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if err := c.require("/mapping/"+kind, "Mapping.Modify"); err != nil {
			return nil, err
		}
		id := c.str("id")
		if id == "" {
			return nil, paramErr1("id", "property is missing and it is not optional")
		}
		if !validConfigID(id) {
			return nil, configIDErr("id", id)
		}
		items, err := c.mappingFields(kind, true)
		if err != nil {
			return nil, err
		}
		if c.s.mapping(kind, id) != nil {
			return nil, internalErr("%s%s ID '%s' already defined\n", mappingFail(kind, "create"), kind, id)
		}
		if err := c.checkLocalDirs(kind, items, ""); err != nil {
			return nil, err
		}
		m := &hwMapping{ID: id, Description: c.str("description"), Map: items, Props: map[string]string{}}
		for k := range mappingFlags {
			if v := c.str(k); kind == "pci" && v == "1" {
				m.Props[k] = v
			}
		}
		c.s.st.mappings[kind] = append(c.s.st.mappings[kind], m)
		return nil, nil
	}
}

func handleMappingGet(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		id := c.vars["id"]
		if err := c.requireAny("/mapping/"+kind+"/"+id, "Mapping.Audit", "Mapping.Use", "Mapping.Modify"); err != nil {
			return nil, err
		}
		m := c.s.mapping(kind, id)
		if m == nil {
			return nil, internalErr("mapping '%s' not found\n", id)
		}
		out := mappingOut(kind, m, c.s.mappingDigest(kind))
		delete(out, "id")
		return out, nil
	}
}

func handleMappingUpdate(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		id := c.vars["id"]
		if err := c.require("/mapping/"+kind+"/"+id, "Mapping.Modify"); err != nil {
			return nil, err
		}
		items, err := c.mappingFields(kind, false)
		if err != nil {
			return nil, err
		}
		fail := mappingFail(kind, "update")
		m := c.s.mapping(kind, id)
		if m == nil {
			return nil, internalErr("%s%s ID '%s' does not exist\n", fail, kind, id)
		}
		if d := c.str("digest"); d != "" && d != c.s.mappingDigest(kind) {
			return nil, internalErr("%sdetected modified configuration - file changed by other user? Try again.\n", fail)
		}
		dels := splitList(c.str("delete"))
		if len(items) == 0 {
			return nil, internalErr("%smissing value for required option 'map'\n", fail)
		}
		if err := c.checkLocalDirs(kind, items, fail); err != nil {
			return nil, err
		}
		for _, k := range dels {
			if k == "description" {
				m.Description = ""
			}
			delete(m.Props, k)
		}
		if c.has("description") {
			m.Description = c.str("description")
		}
		for k := range mappingFlags {
			if v, ok := c.params[k]; ok && kind == "pci" {
				if v == "1" {
					m.Props[k] = v
				} else {
					delete(m.Props, k)
				}
			}
		}
		m.Map = items
		return nil, nil
	}
}

func handleMappingDelete(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		id := c.vars["id"]
		if err := c.require("/mapping/"+kind+"/"+id, "Mapping.Modify"); err != nil {
			return nil, err
		}
		list := c.s.st.mappings[kind]
		for i, m := range list {
			if m.ID == id {
				c.s.st.mappings[kind] = append(list[:i:i], list[i+1:]...)
				break
			}
		}
		return nil, nil
	}
}

func (s *Server) mappingRoutes(r *router) {
	r.add("GET", "/cluster/mapping", handleMappingIndex)
	for _, kind := range []string{"pci", "usb", "dir"} {
		base := "/cluster/mapping/" + kind
		r.add("GET", base, handleMappingList(kind))
		r.add("POST", base, handleMappingCreate(kind))
		r.add("GET", base+"/{id}", handleMappingGet(kind))
		r.add("PUT", base+"/{id}", handleMappingUpdate(kind))
		r.add("DELETE", base+"/{id}", handleMappingDelete(kind))
	}
}
