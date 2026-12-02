package mock

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// High availability as PVE 9.3.1 answers it (probed 2026-11-29): resources, rules (9.x) or groups
// (8.4), the status view, arm/disarm (9.2+). Each config file (resources.cfg, rules.cfg, groups.cfg)
// has one digest. Resource and rule lists only carry the keys that are set; the status view shows
// the effective values.

type haResource struct {
	SID   string
	State string            // started | stopped | enabled | disabled | ignored
	Opts  map[string]string // max_restart, max_relocate, failback, auto-rebalance, group, comment: only set keys
}

func newHA(sid, state string, opts map[string]string) *haResource {
	if opts == nil {
		opts = map[string]string{}
	}
	return &haResource{SID: sid, State: state, Opts: opts}
}

func (h *haResource) group() string { return h.Opts["group"] }

type haGroup struct {
	Group      string
	Nodes      string
	Restricted bool
	NoFailback bool
	Comment    string
}

type haRule struct {
	Rule  string
	Type  string            // node-affinity | resource-affinity
	Props map[string]string // resources, nodes, strict, affinity, disable, comment
}

func (r *haRule) resources() []string { return splitList(r.Props["resources"]) }
func (r *haRule) enabled() bool       { return r.Props["disable"] != "1" }

// haArm is the fencing state of the HA stack (9.2+).
type haArm struct {
	State string // armed | disarming | disarmed
	Mode  string // freeze | ignore, while disarmed
}

// atLeast reports whether the mocked release is rel ("9.2") or newer.
func (s *Server) atLeast(rel string) bool {
	parse := func(v string) (int, int) {
		a, b, _ := strings.Cut(v, ".")
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return x, y
	}
	m, n := parse(s.ver.release)
	wm, wn := parse(rel)
	return m > wm || m == wm && n >= wn
}

func sha(v any) string {
	sum := sha1.Sum(marshal(v))
	return hex.EncodeToString(sum[:])
}

func (s *Server) haResDigest() string {
	var all []any
	for _, g := range s.haGuests() {
		all = append(all, g.HA)
	}
	return sha(all)
}

func (s *Server) haRuleDigest() string  { return sha(s.st.haRules) }
func (s *Server) haGroupDigest() string { return sha(s.st.haGroups) }

func (s *Server) haGuests() []*guest {
	var out []*guest
	for _, id := range s.sortedVMIDs() {
		if g := s.st.guests[id]; g.HA != nil {
			out = append(out, g)
		}
	}
	return out
}

func (s *Server) haGuest(sid string) *guest {
	for _, g := range s.haGuests() {
		if g.HA.SID == sid {
			return g
		}
	}
	return nil
}

func haKind(g *guest) string {
	if g.Type == "lxc" {
		return "ct"
	}
	return "vm"
}

// haSID resolves a resource ID ("vm:100", "ct:101" or a bare VMID) to its canonical form.
func (s *Server) haSID(raw string) (string, *guest, *apiError) {
	if id, err := strconv.Atoi(raw); err == nil {
		g := s.st.guests[id]
		if g == nil {
			return "", nil, internalErr("unable to find VM/CT %d\n", id)
		}
		return haKind(g) + ":" + raw, g, nil
	}
	typ, name, ok := strings.Cut(raw, ":")
	if !ok || typ != "vm" && typ != "ct" {
		return "", nil, internalErr("unknown section type '%s'\n", typ)
	}
	id, err := strconv.Atoi(name)
	if err != nil {
		return "", nil, paramErr1("sid", fmt.Sprintf("invalid format - value does not look like a valid VM ID '%s'\n", name))
	}
	g := s.st.guests[id]
	if g == nil || haKind(g) != typ {
		return "", nil, internalErr("resource '%s' does not exist in cluster\n", raw)
	}
	return raw, g, nil
}

func haIndex(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	return index("id", "status", "resources", "groups", "rules"), nil
}

// --- resources ---

func (s *Server) haResOut(g *guest, digest string) map[string]any {
	e := map[string]any{"sid": g.HA.SID, "type": haKind(g), "state": g.HA.State, "digest": digest}
	for k, v := range g.HA.Opts {
		switch k {
		case "max_restart", "max_relocate", "failback", "auto-rebalance":
			n, _ := strconv.Atoi(v)
			e[k] = n
		default:
			e[k] = v
		}
	}
	return e
}

func haResList(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	typ, err := c.enumParamOpt("type", "ct", "vm")
	if err != nil {
		return nil, err
	}
	d := c.s.haResDigest()
	out := []map[string]any{}
	for _, g := range c.s.haGuests() {
		if typ == "" || haKind(g) == typ {
			out = append(out, c.s.haResOut(g, d))
		}
	}
	return out, nil
}

func (c *ctx) haRes() (*guest, *apiError) {
	sid, _, err := c.s.haSID(c.vars["sid"])
	if err != nil {
		return nil, internalErr("no such resource '%s'\n", c.vars["sid"])
	}
	g := c.s.haGuest(sid)
	if g == nil {
		return nil, internalErr("no such resource '%s'\n", sid)
	}
	return g, nil
}

func haResGet(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	g, err := c.haRes()
	if err != nil {
		return nil, err
	}
	return c.s.haResOut(g, c.s.haResDigest()), nil
}

var haStates = []string{"started", "stopped", "enabled", "disabled", "ignored"}

// haResOpts reads the optional resource settings of a create or update.
func (c *ctx) haResOpts() (map[string]string, *apiError) {
	set := map[string]string{}
	errs := map[string]string{}
	for _, k := range []string{"max_restart", "max_relocate"} {
		if !c.has(k) {
			continue
		}
		n, err := strconv.Atoi(c.str(k))
		switch {
		case err != nil:
			errs[k] = fmt.Sprintf("type check ('integer') failed - got '%s'", c.str(k))
		case n < 0:
			errs[k] = "value must have a minimum value of 0"
		default:
			set[k] = strconv.Itoa(n)
		}
	}
	bools := []string{}
	if c.s.major >= 9 {
		bools = append(bools, "failback")
	}
	if c.s.atLeast("9.2") {
		bools = append(bools, "auto-rebalance")
	}
	for _, k := range bools {
		if c.has(k) {
			b, err := c.boolParam(k)
			if err != nil {
				errs[k] = err.Errors[k]
				continue
			}
			set[k] = strconv.Itoa(boolInt(b))
		}
	}
	if c.has("state") {
		v := c.str("state")
		if !contains(haStates, v) {
			errs["state"] = fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", v, strings.Join(haStates, ", "))
		} else {
			set["state"] = v
		}
	}
	if c.has("group") {
		v := c.str("group")
		if !configIDRe.MatchString(v) {
			errs["group"] = fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", v)
		} else {
			set["group"] = v
		}
	}
	if c.has("comment") {
		set["comment"] = c.str("comment")
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	if g, ok := set["group"]; ok {
		if c.s.major >= 9 {
			return nil, internalErr("ha groups have been migrated to rules\n")
		}
		if c.s.haGroup(g) == nil {
			return nil, internalErr("HA group '%s' does not exist\n", g)
		}
	}
	return set, nil
}

func haResCreate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	s := c.s
	sid, g, err := s.haSID(c.str("sid"))
	if err != nil {
		return nil, err
	}
	set, err := c.haResOpts()
	if err != nil {
		return nil, err
	}
	if g.HA != nil {
		return nil, internalErr("create resource failed: resource ID '%s' already defined\n", sid)
	}
	state := "started"
	if v, ok := set["state"]; ok {
		state = v
		delete(set, "state")
	}
	g.HA = newHA(sid, state, set)
	s.haApplyState(g)
	return nil, nil
}

func haResUpdate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	g, err := c.haRes()
	if err != nil {
		return nil, err
	}
	set, err := c.haResOpts()
	if err != nil {
		return nil, err
	}
	if d := c.str("digest"); d != "" && d != c.s.haResDigest() {
		return nil, internalErr("update resources config failed: detected modified configuration - file changed by other user? Try again.\n")
	}
	for _, k := range splitList(c.str("delete")) {
		if k == "state" {
			g.HA.State = "started"
		}
		delete(g.HA.Opts, k)
	}
	if v, ok := set["state"]; ok {
		g.HA.State = v
		delete(set, "state")
	}
	for k, v := range set {
		g.HA.Opts[k] = v
	}
	c.s.haApplyState(g)
	return nil, nil
}

// haApplyState lets the CRM carry out the requested state a moment later.
func (s *Server) haApplyState(g *guest) {
	want := g.HA.State
	s.after(2*time.Second, func() {
		if s.st.guests[g.VMID] != g || g.HA == nil || g.HA.State != want || s.haFrozen() {
			return
		}
		prefix := map[string]string{"qemu": "qm", "lxc": "vz"}[g.Type]
		id := strconv.Itoa(g.VMID)
		switch {
		case (want == "started" || want == "enabled") && !g.running():
			s.startTask(g.Node, prefix+"start", id, "root@pam", time.Second, nil, func() string {
				if !g.running() {
					s.doStart(g, s.clock.Now())
				}
				return "OK"
			})
		case (want == "stopped" || want == "disabled") && g.running():
			s.startTask(g.Node, prefix+"shutdown", id, "root@pam", time.Second, nil, func() string {
				s.doStop(g)
				return "OK"
			})
		}
	})
}

func haResDelete(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	g, err := c.haRes()
	if err != nil {
		return nil, err
	}
	purge := true
	if c.has("purge") {
		b, err := c.boolParam("purge")
		if err != nil {
			return nil, err
		}
		purge = b
	}
	if purge {
		c.s.haPurgeRules(g.HA.SID)
	}
	g.HA = nil
	return nil, nil
}

// haPurgeRules removes a resource from every rule; rules left without resources are deleted.
func (s *Server) haPurgeRules(sid string) {
	var keep []*haRule
	for _, r := range s.st.haRules {
		var rest []string
		for _, x := range r.resources() {
			if x != sid {
				rest = append(rest, x)
			}
		}
		if len(rest) == 0 {
			continue
		}
		r.Props["resources"] = strings.Join(rest, ",")
		keep = append(keep, r)
	}
	s.st.haRules = keep
}

// haMove serves migrate and relocate: PVE queues the request and answers at once.
func haMove(relocate bool) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if err := c.require("/", "Sys.Console"); err != nil {
			return nil, err
		}
		g, err := c.haRes()
		if err != nil {
			return nil, err
		}
		target := c.str("node")
		if target == "" {
			return nil, paramErr1("node", "property is missing and it is not optional")
		}
		s := c.s
		if n := s.st.nodeByName[target]; n != nil && n.Online && target != g.Node && !s.haFrozen() {
			typ := map[string]string{"qemu": "qmigrate", "lxc": "vzmigrate"}[g.Type]
			running := g.running()
			s.startTaskAt(s.clock.Now().Add(time.Second), g.Node, typ, strconv.Itoa(g.VMID), "root@pam", 3*time.Second,
				[]taskLine{{0, fmt.Sprintf("starting migration of %s %d to node '%s'", strings.ToUpper(haKind(g)), g.VMID, target)}},
				func() string {
					if relocate || g.Type == "lxc" {
						s.doStop(g)
					}
					g.Node = target
					if running && !g.running() {
						s.doStart(g, s.clock.Now())
					}
					return "OK"
				})
		}
		if s.major < 9 {
			return nil, nil
		}
		return map[string]any{"sid": g.HA.SID, "requested-node": target}, nil
	}
}

// --- groups (8.4) ---

func (s *Server) haGroup(id string) *haGroup {
	for _, g := range s.st.haGroups {
		if g.Group == id {
			return g
		}
	}
	return nil
}

func (s *Server) haGroupsGone(verb string) *apiError {
	if s.major >= 9 {
		return internalErr("cannot %s: ha groups have been migrated to rules\n", verb)
	}
	return nil
}

func haGroupOut(g *haGroup, d string) map[string]any {
	e := map[string]any{"group": g.Group, "type": "group", "nodes": g.Nodes, "digest": d}
	if g.Restricted {
		e["restricted"] = 1
	}
	if g.NoFailback {
		e["nofailback"] = 1
	}
	if g.Comment != "" {
		e["comment"] = g.Comment
	}
	return e
}

func haGroupList(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	if err := c.s.haGroupsGone("index groups"); err != nil {
		return nil, err
	}
	d := c.s.haGroupDigest()
	out := []map[string]any{}
	for _, g := range c.s.st.haGroups {
		out = append(out, haGroupOut(g, d))
	}
	return out, nil
}

func (c *ctx) haNodeList(field string, required bool) (string, *apiError) {
	v := c.str(field)
	if v == "" {
		if required {
			return "", paramErr1(field, "property is missing and it is not optional")
		}
		return "", nil
	}
	type np struct {
		name string
		prio string
	}
	var list []np
	var missing []string
	for _, p := range splitList(v) {
		name, prio, hasPrio := strings.Cut(p, ":")
		if hasPrio {
			if n, err := strconv.Atoi(prio); err != nil || n < 0 {
				return "", paramErr1(field, fmt.Sprintf("invalid format - invalid priority '%s'\n", prio))
			}
		}
		if c.s.st.nodeByName[name] == nil {
			missing = append(missing, name)
		}
		list = append(list, np{name, prio})
	}
	if len(missing) > 0 {
		return "", internalErr("cannot use non-existent node(s) %s.\n", strings.Join(missing, ", "))
	}
	sort.Slice(list, func(i, j int) bool { return list[i].name < list[j].name })
	parts := make([]string, len(list))
	for i, x := range list {
		parts[i] = x.name
		if x.prio != "" {
			parts[i] += ":" + x.prio
		}
	}
	return strings.Join(parts, ","), nil
}

func (c *ctx) haGroupFields(g *haGroup, create bool) *apiError {
	nodes, err := c.haNodeList("nodes", create)
	if err != nil {
		return err
	}
	if nodes != "" {
		g.Nodes = nodes
	}
	for _, k := range splitList(c.str("delete")) {
		switch k {
		case "restricted":
			g.Restricted = false
		case "nofailback":
			g.NoFailback = false
		case "comment":
			g.Comment = ""
		}
	}
	if c.has("restricted") {
		b, err := c.boolParam("restricted")
		if err != nil {
			return err
		}
		g.Restricted = b
	}
	if c.has("nofailback") {
		b, err := c.boolParam("nofailback")
		if err != nil {
			return err
		}
		g.NoFailback = b
	}
	if c.has("comment") {
		g.Comment = c.str("comment")
	}
	return nil
}

func haGroupCreate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	if err := c.s.haGroupsGone("create group"); err != nil {
		return nil, err
	}
	id := c.str("group")
	if !configIDRe.MatchString(id) {
		return nil, paramErr1("group", fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", id))
	}
	g := &haGroup{Group: id}
	if err := c.haGroupFields(g, true); err != nil {
		return nil, err
	}
	if c.s.haGroup(id) != nil {
		return nil, internalErr("create group failed: group ID '%s' already defined\n", id)
	}
	c.s.st.haGroups = append(c.s.st.haGroups, g)
	return nil, nil
}

func (c *ctx) haGroupVar() (*haGroup, *apiError) {
	g := c.s.haGroup(c.vars["group"])
	if g == nil {
		return nil, internalErr("no such ha group '%s'\n", c.vars["group"])
	}
	return g, nil
}

func haGroupGet(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	if err := c.s.haGroupsGone("read group"); err != nil {
		return nil, err
	}
	g, err := c.haGroupVar()
	if err != nil {
		return nil, err
	}
	return haGroupOut(g, c.s.haGroupDigest()), nil
}

func haGroupUpdate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	if err := c.s.haGroupsGone("update group"); err != nil {
		return nil, err
	}
	g, err := c.haGroupVar()
	if err != nil {
		return nil, err
	}
	if d := c.str("digest"); d != "" && d != c.s.haGroupDigest() {
		return nil, internalErr("update group failed: detected modified configuration - file changed by other user? Try again.\n")
	}
	tmp := *g
	if err := c.haGroupFields(&tmp, false); err != nil {
		return nil, err
	}
	*g = tmp
	return nil, nil
}

func haGroupDelete(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	if err := c.s.haGroupsGone("delete group"); err != nil {
		return nil, err
	}
	g, err := c.haGroupVar()
	if err != nil {
		return nil, err
	}
	for _, x := range c.s.haGuests() {
		if x.HA.group() == g.Group {
			return nil, internalErr("ha group '%s' is used by %s\n", g.Group, x.HA.SID)
		}
	}
	var keep []*haGroup
	for _, x := range c.s.st.haGroups {
		if x != g {
			keep = append(keep, x)
		}
	}
	c.s.st.haGroups = keep
	return nil, nil
}

// --- rules (9.x) ---

func (s *Server) haRule(id string) *haRule {
	for _, r := range s.st.haRules {
		if r.Rule == id {
			return r
		}
	}
	return nil
}

func (s *Server) haRuleOut(r *haRule, order int, d string) map[string]any {
	e := map[string]any{"rule": r.Rule, "type": r.Type, "order": order, "digest": d}
	for k, v := range r.Props {
		switch k {
		case "strict", "disable":
			n, _ := strconv.Atoi(v)
			e[k] = n
		default:
			e[k] = v
		}
	}
	if r.Type == "node-affinity" && e["affinity"] == nil && s.atLeast("9.3") {
		e["affinity"] = "positive"
	}
	return e
}

func haRuleList(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	typ, err := c.enumParamOpt("type", "node-affinity", "resource-affinity")
	if err != nil {
		return nil, err
	}
	res := c.str("resource")
	d := c.s.haRuleDigest()
	out := []map[string]any{}
	for i, r := range c.s.st.haRules {
		if typ != "" && r.Type != typ || res != "" && !contains(r.resources(), res) {
			continue
		}
		out = append(out, c.s.haRuleOut(r, i+1, d))
	}
	return out, nil
}

var haRuleProps = map[string][]string{
	"node-affinity":     {"resources", "nodes", "strict", "affinity", "disable", "comment"},
	"resource-affinity": {"resources", "affinity", "disable", "comment"},
}

// haRuleFields applies a create or update to r.Props; fail is the error prefix of the call.
func (c *ctx) haRuleFields(r *haRule, create bool, fail string) *apiError {
	allowed := haRuleProps[r.Type]
	errs := map[string]string{}
	for _, k := range []string{"resources", "nodes", "strict", "affinity", "disable", "comment"} {
		if c.has(k) && !contains(allowed, k) {
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
		}
	}
	if r.Type == "node-affinity" && !c.s.atLeast("9.3") && c.has("affinity") {
		errs["affinity"] = "property is not defined in schema and the schema does not allow additional properties"
	}
	if create {
		need := []string{"resources"}
		if r.Type == "node-affinity" {
			need = append(need, "nodes")
		} else {
			need = append(need, "affinity")
		}
		for _, k := range need {
			if c.str(k) == "" {
				errs[k] = "property is missing and it is not optional"
			}
		}
	}
	if c.has("affinity") && c.str("affinity") != "" && c.str("affinity") != "positive" && c.str("affinity") != "negative" {
		errs["affinity"] = fmt.Sprintf("value '%s' does not have a value in the enumeration 'positive, negative'", c.str("affinity"))
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	props := map[string]string{}
	for k, v := range r.Props {
		props[k] = v
	}
	for _, k := range splitList(c.str("delete")) {
		delete(props, k)
	}
	if v := c.str("resources"); v != "" {
		var list, unmanaged []string
		for _, x := range splitList(v) {
			sid, _, err := c.s.haSID(x)
			if err != nil {
				return paramErr1("resources", fmt.Sprintf("invalid format - invalid HA resource ID '%s'\n", x))
			}
			if c.s.haGuest(sid) == nil {
				unmanaged = append(unmanaged, sid)
			}
			list = append(list, sid)
		}
		if len(unmanaged) > 0 {
			return internalErr("%scannot use unmanaged resource(s) %s.\n", fail, strings.Join(unmanaged, ", "))
		}
		sort.Strings(list)
		props["resources"] = strings.Join(list, ",")
	}
	if c.has("nodes") && c.str("nodes") != "" {
		nodes, err := c.haNodeList("nodes", false)
		if err != nil {
			if err.Status == http.StatusInternalServerError {
				return internalErr("%s%s", fail, err.Message)
			}
			return err
		}
		props["nodes"] = nodes
	}
	for _, k := range []string{"strict", "disable"} {
		if c.has(k) {
			b, err := c.boolParam(k)
			if err != nil {
				return err
			}
			props[k] = strconv.Itoa(boolInt(b))
		}
	}
	for _, k := range []string{"affinity", "comment"} {
		if c.has(k) {
			props[k] = c.str(k)
		}
	}
	next := &haRule{Rule: r.Rule, Type: r.Type, Props: props}
	if msg := c.s.haRuleProblem(next); msg != "" {
		return internalErr("%s400 Rule '%s' is invalid.\nresources: %s\n", fail, r.Rule, msg)
	}
	r.Props = props
	return nil
}

// haRuleProblem is the part of PVE's rule check the mock knows: enabled rules only.
func (s *Server) haRuleProblem(r *haRule) string {
	if !r.enabled() {
		return ""
	}
	res := r.resources()
	if r.Type == "resource-affinity" && len(res) < 2 {
		return "rule is ineffective as there are less than two resources"
	}
	if r.Type == "node-affinity" {
		for _, o := range s.st.haRules {
			if o.Rule == r.Rule || o.Type != "node-affinity" || !o.enabled() {
				continue
			}
			for _, x := range res {
				if contains(o.resources(), x) {
					return fmt.Sprintf("resource '%s' is already used in another node affinity rule", x)
				}
			}
		}
	}
	return ""
}

var haRuleIDRe = regexp.MustCompile(`(?i)^[a-z][a-z0-9_-]+$`)

func haRuleCreate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	id := c.str("rule")
	errs := map[string]string{}
	if id == "" {
		errs["rule"] = "property is missing and it is not optional"
	} else if !haRuleIDRe.MatchString(id) {
		errs["rule"] = fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", id)
	}
	typ := c.str("type")
	if typ == "" {
		errs["type"] = "property is missing and it is not optional"
	} else if haRuleProps[typ] == nil {
		errs["type"] = fmt.Sprintf("value '%s' does not have a value in the enumeration 'node-affinity, resource-affinity'", typ)
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	const fail = "create ha rule failed: "
	r := &haRule{Rule: id, Type: typ, Props: map[string]string{}}
	if err := c.haRuleFields(r, true, fail); err != nil {
		return nil, err
	}
	if c.s.haRule(id) != nil {
		return nil, internalErr("%sHA rule '%s' already defined\n", fail, id)
	}
	c.s.st.haRules = append(c.s.st.haRules, r)
	return nil, nil
}

func (c *ctx) haRuleVar() (*haRule, *apiError) {
	r := c.s.haRule(c.vars["rule"])
	if r == nil {
		return nil, internalErr("no such ha rule '%s'\n", c.vars["rule"])
	}
	return r, nil
}

func haRuleGet(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	r, err := c.haRuleVar()
	if err != nil {
		return nil, err
	}
	for i, x := range c.s.st.haRules {
		if x == r {
			return c.s.haRuleOut(r, i+1, c.s.haRuleDigest()), nil
		}
	}
	return nil, nil
}

func haRuleUpdate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	if c.str("type") == "" {
		return nil, paramErr1("type", "property is missing and it is not optional")
	}
	r, err := c.haRuleVar()
	if err != nil {
		return nil, err
	}
	const fail = "update HA rules failed: "
	if c.str("type") != r.Type {
		return nil, internalErr("%sunexpected property 'type'\n", fail)
	}
	if d := c.str("digest"); d != "" && d != c.s.haRuleDigest() {
		return nil, internalErr("%sdetected modified configuration - file changed by other user? Try again.\n", fail)
	}
	return nil, c.haRuleFields(r, false, fail)
}

func haRuleDelete(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	r, err := c.haRuleVar()
	if err != nil {
		return nil, err
	}
	var keep []*haRule
	for _, x := range c.s.st.haRules {
		if x != r {
			keep = append(keep, x)
		}
	}
	c.s.st.haRules = keep
	return nil, nil
}

// --- status ---

func (s *Server) haFrozen() bool {
	a := s.st.haArm
	return a != nil && a.State != "armed" && a.Mode == "freeze"
}

func (s *Server) haArmState() *haArm {
	if s.st.haArm == nil {
		return &haArm{State: "armed"}
	}
	return s.st.haArm
}

func haStatusIndex(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	return index("name", "current", "manager_status"), nil
}

// haServiceState is the verbose state the CRM reports for a resource.
func (s *Server) haServiceState(g *guest) string {
	want := g.HA.State
	switch {
	case want == "ignored":
		return "ignored"
	case s.haFrozen():
		return "freeze"
	case (want == "started" || want == "enabled") && g.running():
		return "started"
	case want == "started" || want == "enabled":
		return "starting"
	case g.running():
		return "request_stop"
	case want == "disabled":
		return "disabled"
	}
	return "stopped"
}

func haStatusCurrent(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	s := c.s
	now := s.clock.Now()
	ts := now.Unix() - 3
	stamp := now.Add(-3 * time.Second).Format("Mon Jan _2 15:04:05 2006")
	guests := s.haGuests()
	if s.st.clusterName == "" {
		return []map[string]any{{"id": "quorum", "type": "quorum", "node": s.st.nodes[0].Name, "status": "OK", "quorate": 1}}, nil
	}
	master := s.st.nodes[0].Name
	arm := s.haArmState()
	fencing := s.atLeast("9.2")
	disarmed := fencing && arm.State != "armed"
	out := []map[string]any{
		{"id": "quorum", "type": "quorum", "node": master, "status": "OK", "quorate": 1},
	}
	mstate := "idle"
	if len(guests) > 0 {
		mstate = "active"
	}
	mstatus := fmt.Sprintf("%s (%s, %s)", master, mstate, stamp)
	if disarmed && arm.State == "disarmed" {
		mstatus += " - disarmed, resource mode: " + arm.Mode
	}
	out = append(out, map[string]any{"id": "master", "type": "master", "node": master, "status": mstatus, "timestamp": ts})
	if fencing {
		f := map[string]any{"id": "fencing", "type": "fencing", "node": master, "armed-state": arm.State}
		switch arm.State {
		case "armed":
			f["status"] = "armed (CRM watchdog active)"
		case "disarming":
			f["status"] = "disarming, resource mode: " + arm.Mode + " (CRM watchdog active)"
			f["resource_mode"] = arm.Mode
		default:
			f["status"] = "disarmed, resource mode: " + arm.Mode + " (CRM watchdog released)"
			f["resource_mode"] = arm.Mode
		}
		out = append(out, f)
	}
	for _, n := range s.st.nodes {
		state := "idle"
		for _, g := range guests {
			if g.Node == n.Name {
				state = "active"
			}
		}
		if n.Maintenance && !n.MaintQueued {
			state = "maintenance mode"
		}
		detail := state
		if s.major >= 9 {
			switch {
			case arm.State == "disarmed" && fencing:
				detail = "disarm mode, watchdog released"
			case state == "active":
				detail = "active, watchdog active"
			default:
				detail += ", watchdog standby"
			}
		}
		if !n.Online {
			detail = "old timestamp - dead?"
		}
		lrm := map[string]any{
			"id": "lrm:" + n.Name, "type": "lrm", "node": n.Name, "status": fmt.Sprintf("%s (%s, %s)", n.Name, detail, stamp), "timestamp": ts,
		}
		if s.major >= 9 {
			// PVE 9.3 reports the node maintenance request on the LRM entry (checked on 9.3.1)
			lrm["maintenance-requested"] = boolInt(n.Maintenance && !n.MaintQueued)
			lrm["maintenance-request-queued"] = boolInt(n.Maintenance && n.MaintQueued)
		}
		out = append(out, lrm)
	}
	for _, g := range guests {
		cur := s.haServiceState(g)
		e := map[string]any{
			"id": "service:" + g.HA.SID, "sid": g.HA.SID, "type": "service", "node": g.Node,
			"state": cur, "crm_state": cur, "request_state": g.HA.State,
			"status":      fmt.Sprintf("%s (%s, %s)", g.HA.SID, g.Node, cur),
			"max_restart": haInt(g.HA.Opts, "max_restart", 1), "max_relocate": haInt(g.HA.Opts, "max_relocate", 1),
		}
		if s.major >= 9 {
			e["failback"] = haInt(g.HA.Opts, "failback", 1)
			if s.atLeast("9.2") {
				e["auto-rebalance"] = haInt(g.HA.Opts, "auto-rebalance", 1)
			}
		} else if grp := g.HA.group(); grp != "" {
			e["group"] = grp
		}
		if cm := g.HA.Opts["comment"]; cm != "" {
			e["comment"] = cm
		}
		out = append(out, e)
	}
	return out, nil
}

func haInt(m map[string]string, k string, def int) int {
	if v, ok := m[k]; ok {
		n, _ := strconv.Atoi(v)
		return n
	}
	return def
}

func haManagerStatus(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	s := c.s
	if s.st.clusterName == "" {
		return map[string]any{"quorum": map[string]any{"node": s.st.nodes[0].Name, "quorate": "1"}}, nil
	}
	ts := s.clock.Now().Unix() - 3
	nodes := map[string]any{}
	lrms := map[string]any{}
	for _, n := range s.st.nodes {
		st := "online"
		if n.Maintenance && !n.MaintQueued {
			st = "maintenance"
		}
		if !n.Online {
			st = "unknown"
		}
		nodes[n.Name] = st
		lrms[n.Name] = map[string]any{"mode": "active", "state": "wait_for_agent_lock", "timestamp": ts, "results": map[string]any{}}
	}
	svc := map[string]any{}
	for _, g := range s.haGuests() {
		svc[g.HA.SID] = map[string]any{"node": g.Node, "state": s.haServiceState(g), "running": boolInt(g.running())}
		lrms[g.Node].(map[string]any)["state"] = "active"
	}
	return map[string]any{
		"quorum": map[string]any{"node": s.st.nodes[0].Name, "quorate": "1"},
		"manager_status": map[string]any{
			"master_node": s.st.nodes[0].Name, "timestamp": ts, "node_status": nodes, "service_status": svc,
		},
		"lrm_status": lrms,
	}, nil
}

func haDisarm(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	if !c.s.atLeast("9.2") {
		return nil, errf(http.StatusNotImplemented, "Method 'POST /cluster/ha/status/disarm-ha' not implemented")
	}
	mode, err := c.enumParam("resource-mode", "", "freeze", "ignore")
	if err != nil {
		return nil, err
	}
	s := c.s
	if a := s.st.haArm; a != nil && a.State != "armed" {
		return nil, nil // already disarmed or on the way: PVE answers 200
	}
	a := &haArm{State: "disarming", Mode: mode}
	s.st.haArm = a
	s.after(3*time.Second, func() {
		if s.st.haArm == a {
			a.State = "disarmed"
		}
	})
	s.addLog(s.st.nodes[0].Name, c.who.authID(), 6, "pve-ha-crm", "disarm HA, resource mode: "+mode)
	return nil, nil
}

func haArmCall(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Console"); err != nil {
		return nil, err
	}
	if !c.s.atLeast("9.2") {
		return nil, errf(http.StatusNotImplemented, "Method 'POST /cluster/ha/status/arm-ha' not implemented")
	}
	if c.s.st.haArm != nil {
		c.s.st.haArm = nil
		c.s.addLog(c.s.st.nodes[0].Name, c.who.authID(), 6, "pve-ha-crm", "arm HA")
		for _, g := range c.s.haGuests() {
			c.s.haApplyState(g)
		}
	}
	return nil, nil
}

func (s *Server) haRoutes(r *router) {
	r.add("GET", "/cluster/ha", haIndex)
	r.add("GET", "/cluster/ha/resources", haResList)
	r.add("POST", "/cluster/ha/resources", haResCreate)
	r.add("GET", "/cluster/ha/resources/{sid}", haResGet)
	r.add("PUT", "/cluster/ha/resources/{sid}", haResUpdate)
	r.add("DELETE", "/cluster/ha/resources/{sid}", haResDelete)
	r.add("POST", "/cluster/ha/resources/{sid}/migrate", haMove(false))
	r.add("POST", "/cluster/ha/resources/{sid}/relocate", haMove(true))
	r.add("GET", "/cluster/ha/groups", haGroupList)
	r.add("POST", "/cluster/ha/groups", haGroupCreate)
	r.add("GET", "/cluster/ha/groups/{group}", haGroupGet)
	r.add("PUT", "/cluster/ha/groups/{group}", haGroupUpdate)
	r.add("DELETE", "/cluster/ha/groups/{group}", haGroupDelete)
	r.add("GET", "/cluster/ha/rules", haRuleList).minVer = 9
	r.add("POST", "/cluster/ha/rules", haRuleCreate).minVer = 9
	r.add("GET", "/cluster/ha/rules/{rule}", haRuleGet).minVer = 9
	r.add("PUT", "/cluster/ha/rules/{rule}", haRuleUpdate).minVer = 9
	r.add("DELETE", "/cluster/ha/rules/{rule}", haRuleDelete).minVer = 9
	r.add("GET", "/cluster/ha/status", haStatusIndex)
	r.add("GET", "/cluster/ha/status/current", haStatusCurrent)
	r.add("GET", "/cluster/ha/status/manager_status", haManagerStatus)
	r.add("POST", "/cluster/ha/status/disarm-ha", haDisarm).minVer = 9
	r.add("POST", "/cluster/ha/status/arm-ha", haArmCall).minVer = 9
}
