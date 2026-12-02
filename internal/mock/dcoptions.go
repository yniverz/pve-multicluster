package mock

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Datacenter options (datacenter.cfg) as PVE 9.3.1 answers them (probed 2026-11-29). GET returns
// most property strings parsed into objects, with booleans as 1/0 and every other sub-value as a
// string; `bwlimit` and `location` stay strings; `registered-tags` and `user-allow-list` come back
// as arrays. `allowed-tags` is computed: every tag in use plus the user and registered tag lists.

// subSpec describes one key of a property-string option.
type subSpec struct {
	kind     string // bool | int | num | enum | str
	enum     []string
	required bool
	min, max float64 // for int/num when max > min
}

type optFormat struct {
	keys       map[string]subSpec
	defaultKey string // key of the bare value ("secure" in migration)
	asObject   bool   // GET returns it parsed
	lists      map[string]bool
}

var boolSpec = subSpec{kind: "bool"}

var dcOptionFormats = map[string]optFormat{
	"bwlimit": {keys: map[string]subSpec{"clone": {kind: "num"}, "default": {kind: "num"}, "migration": {kind: "num"},
		"move": {kind: "num"}, "restore": {kind: "num"}}},
	"crs": {asObject: true, keys: map[string]subSpec{
		"ha":                    {kind: "enum", enum: []string{"basic", "static", "dynamic"}},
		"ha-rebalance-on-start": boolSpec, "ha-auto-rebalance": boolSpec,
		"ha-auto-rebalance-hold-duration": {kind: "num"},
		"ha-auto-rebalance-margin":        {kind: "num", min: 0, max: 100},
		"ha-auto-rebalance-method":        {kind: "enum", enum: []string{"bruteforce", "topsis"}},
		"ha-auto-rebalance-threshold":     {kind: "num", min: 0, max: 100},
	}},
	"ha": {asObject: true, defaultKey: "shutdown_policy", keys: map[string]subSpec{
		"shutdown_policy": {kind: "enum", enum: []string{"freeze", "failover", "conditional", "migrate"}, required: true}}},
	"location": {keys: map[string]subSpec{"latitude": {kind: "num", required: true, min: -90, max: 90},
		"longitude": {kind: "num", required: true, min: -180, max: 180}, "name": {kind: "str"}}},
	"migration": {asObject: true, defaultKey: "type", keys: map[string]subSpec{
		"type": {kind: "enum", enum: []string{"secure", "insecure"}, required: true}, "network": {kind: "str"}}},
	"replication": {asObject: true, defaultKey: "type", keys: map[string]subSpec{
		"type": {kind: "enum", enum: []string{"secure", "insecure"}, required: true}, "network": {kind: "str"}}},
	"next-id": {asObject: true, keys: map[string]subSpec{"lower": {kind: "int"}, "upper": {kind: "int"},
		"unique": boolSpec, "enforce": boolSpec}},
	"notify": {asObject: true, keys: map[string]subSpec{
		"package-updates": {kind: "enum", enum: []string{"auto", "always", "never"}},
		"fencing":         {kind: "enum", enum: []string{"always", "never"}},
		"replication":     {kind: "enum", enum: []string{"always", "never"}},
		"target-fencing":  {kind: "str"}, "target-package-updates": {kind: "str"}, "target-replication": {kind: "str"}}},
	"tag-style": {asObject: true, keys: map[string]subSpec{"case-sensitive": boolSpec, "color-map": {kind: "str"},
		"ordering": {kind: "enum", enum: []string{"config", "alphabetical"}},
		"shape":    {kind: "enum", enum: []string{"full", "circle", "dense", "none"}}}},
	"token-policy": {asObject: true, keys: map[string]subSpec{"allow-extension-on-regenerate": boolSpec,
		"default-to-max-lifetime": boolSpec, "disallow-expiry-extension": boolSpec,
		"max-lifetime": {kind: "int", min: 1, max: 1e12}, "require-expiry": boolSpec, "require-privilege-separation": boolSpec}},
	"u2f": {asObject: true, keys: map[string]subSpec{"appid": {kind: "str"}, "origin": {kind: "str"}}},
	"user-tag-access": {asObject: true, lists: map[string]bool{"user-allow-list": true}, keys: map[string]subSpec{
		"user-allow": {kind: "enum", enum: []string{"none", "list", "existing", "free"}}, "user-allow-list": {kind: "str"}}},
	"webauthn": {asObject: true, keys: map[string]subSpec{"allow-subdomains": boolSpec, "id": {kind: "str"},
		"origin": {kind: "str"}, "rp": {kind: "str"}}},
}

var dcOptionEnums = map[string][]string{
	"console":  {"applet", "vv", "html5", "xtermjs"},
	"fencing":  {"watchdog", "hardware", "both"},
	"keyboard": strings.Fields("de de-ch da en-gb en-us es fi fr fr-be fr-ca fr-ch hu is it ja lt mk nl no pl pt pt-br sv sl tr"),
	"language": strings.Fields("ar ca da de en es eu fa fr hr he it ja ka kr nb nl nn pl pt_BR ru sl sv tr ukr zh_CN zh_TW"),
}

var clusterOptionKeys = privSet(strings.Fields(`bwlimit consent-text console crs description email_from fencing ha
	http_proxy keyboard language location mac_prefix max_workers migration migration_unsecure next-id notify
	registered-tags replication tag-style token-policy u2f user-tag-access webauthn`))

var (
	macPrefixRe = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){0,4}$`)
	base64Re    = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)
	tagListRe   = regexp.MustCompile(`^(?i)(?:[a-z0-9_][a-z0-9_\-+.]*;)*[a-z0-9_][a-z0-9_\-+.]*$`)
	emailRe     = regexp.MustCompile(`^[^\s@]+@[^\s@]+$`)
)

// checkFormat validates a property string against a format, returning PVE's per-key messages.
func checkFormat(f optFormat, v string) []string {
	p := parseProp(v)
	vals := map[string]string{}
	var msgs []string
	for _, k := range p.keys {
		vals[k] = p.vals[k]
	}
	if p.first != "" {
		if f.defaultKey == "" {
			msgs = append(msgs, fmt.Sprintf("value without key, but schema does not define a default key"))
		} else {
			vals[f.defaultKey] = p.first
		}
	}
	keys := sortedKeys(vals)
	for _, k := range keys {
		spec, ok := f.keys[k]
		x := vals[k]
		if !ok {
			msgs = append(msgs, k+": property is not defined in schema and the schema does not allow additional properties")
			continue
		}
		switch spec.kind {
		case "bool":
			if !regexp.MustCompile(`^(?i)(1|0|true|false|yes|no|on|off)$`).MatchString(x) {
				msgs = append(msgs, fmt.Sprintf("%s: type check ('boolean') failed - got '%s'", k, x))
			}
		case "int", "num":
			n, err := strconv.ParseFloat(x, 64)
			if err != nil || spec.kind == "int" && n != float64(int64(n)) {
				typ := "number"
				if spec.kind == "int" {
					typ = "integer"
				}
				msgs = append(msgs, fmt.Sprintf("%s: type check ('%s') failed - got '%s'", k, typ, x))
			} else if spec.max > spec.min && n < spec.min {
				msgs = append(msgs, fmt.Sprintf("%s: value must have a minimum value of %v", k, spec.min))
			} else if spec.max > spec.min && n > spec.max {
				msgs = append(msgs, fmt.Sprintf("%s: value may not exceed %v", k, spec.max))
			}
		case "enum":
			found := false
			for _, e := range spec.enum {
				found = found || e == x
			}
			if !found {
				msgs = append(msgs, fmt.Sprintf("%s: value '%s' does not have a value in the enumeration '%s'", k, x, strings.Join(spec.enum, ", ")))
			}
		}
	}
	var req []string
	for k, spec := range f.keys {
		if _, ok := vals[k]; spec.required && !ok {
			req = append(req, k)
		}
	}
	sort.Strings(req)
	for _, k := range req {
		msgs = append(msgs, k+": property is missing and it is not optional")
	}
	return msgs
}

func formatErr(key string, msgs []string) string {
	var b strings.Builder
	b.WriteString("invalid format - format error\n")
	for _, m := range msgs {
		b.WriteString(key + "." + m + "\n")
	}
	return b.String()
}

func handleClusterOptionsGet(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for k, raw := range c.s.st.options {
		v := fmt.Sprint(raw)
		f, isProp := dcOptionFormats[k]
		switch {
		case k == "registered-tags":
			out[k] = splitTags(v)
		case isProp && f.asObject:
			obj := map[string]any{}
			p := parseProp(v)
			if p.first != "" && f.defaultKey != "" {
				obj[f.defaultKey] = p.first
			}
			for _, k2 := range p.keys {
				x := p.vals[k2]
				switch {
				case f.lists[k2]:
					obj[k2] = splitTags(x)
				case f.keys[k2].kind == "bool":
					obj[k2] = strBoolInt(x)
				default:
					obj[k2] = x
				}
			}
			out[k] = obj
		default:
			out[k] = v
		}
	}
	out["allowed-tags"] = c.s.allowedTags()
	return out, nil
}

func splitTags(v string) []string {
	out := []string{}
	for _, t := range strings.Split(v, ";") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func strBoolInt(v string) int {
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return 1
	}
	return 0
}

// allowedTags: tags in use, the tags users may set and the registered tags, sorted and unique.
func (s *Server) allowedTags() []string {
	set := map[string]bool{}
	for _, t := range s.allTags() {
		set[t] = true
	}
	if uta, ok := s.st.options["user-tag-access"]; ok {
		for _, t := range splitTags(parseProp(fmt.Sprint(uta)).vals["user-allow-list"]) {
			set[t] = true
		}
	}
	if rt, ok := s.st.options["registered-tags"]; ok {
		for _, t := range splitTags(fmt.Sprint(rt)) {
			set[t] = true
		}
	}
	return sortedKeys(set)
}

func handleClusterOptionsPut(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	errs := map[string]string{}
	for k, v := range c.params {
		switch {
		case k == "delete" || k == "digest":
		case !clusterOptionKeys[k]:
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
		case dcOptionEnums[k] != nil:
			ok := false
			for _, e := range dcOptionEnums[k] {
				ok = ok || e == v
			}
			if !ok {
				errs[k] = fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", v, strings.Join(dcOptionEnums[k], ", "))
			}
		case k == "mac_prefix":
			if !macPrefixRe.MatchString(v) {
				errs[k] = "invalid format - value does not look like a valid MAC address prefix\n"
			} else if b, _ := strconv.ParseUint(v[:2], 16, 8); b&1 == 1 {
				errs[k] = "invalid format - value is not a valid unicast MAC address prefix\n"
			}
		case k == "consent-text":
			if !base64Re.MatchString(v) {
				errs[k] = "value does not match the regex pattern"
			} else if _, err := base64.StdEncoding.DecodeString(v); err != nil {
				errs[k] = "value does not match the regex pattern"
			}
		case k == "registered-tags":
			if !tagListRe.MatchString(v) {
				errs[k] = "value does not match the regex pattern"
			}
		case k == "http_proxy":
			if !strings.HasPrefix(v, "http://") {
				errs[k] = "value does not match the regex pattern"
			}
		case k == "email_from":
			if !emailRe.MatchString(v) {
				errs[k] = "value does not look like a valid email address"
			}
		case k == "max_workers":
			if n, err := strconv.Atoi(v); err != nil {
				errs[k] = fmt.Sprintf("type check ('integer') failed - got '%s'", v)
			} else if n < 1 {
				errs[k] = "value must have a minimum value of 1"
			}
		case k == "migration_unsecure":
			if !regexp.MustCompile(`^(0|1)$`).MatchString(v) {
				errs[k] = fmt.Sprintf("type check ('boolean') failed - got '%s'", v)
			}
		default:
			if f, ok := dcOptionFormats[k]; ok {
				if msgs := checkFormat(f, v); len(msgs) > 0 {
					errs[k] = formatErr(k, msgs)
				}
			}
		}
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	if v, ok := c.params["next-id"]; ok {
		p := parseProp(v)
		lo, hi := 100, 1000000
		if x, ok := p.vals["lower"]; ok {
			lo, _ = strconv.Atoi(x)
		}
		if x, ok := p.vals["upper"]; ok {
			hi, _ = strconv.Atoi(x)
		}
		if hi <= lo {
			return nil, internalErr("next-id: upper boundary (%d) must be greater than lower boundary (%d)\n", hi, lo)
		}
	}
	for _, k := range splitList(c.str("delete")) {
		delete(c.s.st.options, k)
	}
	for k, v := range c.params {
		if k == "delete" || k == "digest" {
			continue
		}
		c.s.st.options[k] = v
	}
	return nil, nil
}
