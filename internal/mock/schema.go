package mock

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// schemaNode is one entry of the PVE API schema tree (the JSON form of the
// public apidoc data). Only the fields the mock needs are decoded.
type schemaNode struct {
	Path     string                   `json:"path"`
	Text     string                   `json:"text"`
	Info     map[string]*schemaMethod `json:"info"`
	Children []*schemaNode            `json:"children"`
}

type schemaMethod struct {
	Parameters *schemaType `json:"parameters"`
	Returns    *schemaType `json:"returns"`
}

type schemaType struct {
	Type                 string                 `json:"type"`
	Properties           map[string]*schemaType `json:"properties"`
	AdditionalProperties any                    `json:"additionalProperties"`
	Optional             any                    `json:"optional"`
	Enum                 []any                  `json:"enum"`
	Minimum              any                    `json:"minimum"`
	Maximum              any                    `json:"maximum"`
	MaxLength            any                    `json:"maxLength"`
}

// num reads a schema number that may be encoded as a JSON number or string.
func num(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case string:
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	}
	return 0, false
}

type apiSchema struct {
	roots []*schemaNode
}

func loadSchemaFile(path string) (*apiSchema, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseSchema(data)
}

func parseSchema(data []byte) (*apiSchema, error) {
	var roots []*schemaNode
	if err := json.Unmarshal(data, &roots); err != nil {
		return nil, fmt.Errorf("schema: expected a JSON array of API tree nodes: %w", err)
	}
	return &apiSchema{roots: roots}, nil
}

func lastSeg(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func isVar(seg string) bool { return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") }

// lookup walks the tree for the request segments, preferring literal
// children over {variable} ones.
func (sc *apiSchema) lookup(segs []string) (*schemaNode, map[string]string) {
	if len(segs) == 0 {
		return nil, nil
	}
	vars := map[string]string{}
	level := sc.roots
	var cur *schemaNode
	for _, seg := range segs {
		var lit, varN *schemaNode
		for _, n := range level {
			ls := lastSeg(n.Path)
			if ls == seg {
				lit = n
				break
			}
			if isVar(ls) && varN == nil {
				varN = n
			}
		}
		switch {
		case lit != nil:
			cur = lit
		case varN != nil:
			cur = varN
			ls := lastSeg(varN.Path)
			vars[ls[1:len(ls)-1]] = seg
		default:
			return nil, nil
		}
		level = cur.Children
	}
	return cur, vars
}

func emptyFor(t *schemaType) any {
	if t == nil {
		return nil
	}
	switch t.Type {
	case "array":
		return []any{}
	case "object":
		return map[string]any{}
	}
	return nil
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case float64:
		return t != 0
	case string:
		return t != "" && t != "0"
	}
	return true
}

var idxSchemaRe = regexp.MustCompile(`^(.*)\[n\]$`)

// propFor finds the schema property for name, resolving "net[n]" style keys.
func propFor(props map[string]*schemaType, name string) *schemaType {
	if p, ok := props[name]; ok {
		return p
	}
	m := idxRe.FindStringSubmatch(name)
	if m == nil {
		return nil
	}
	return props[m[1]+"[n]"]
}

// validate checks params against a method's parameter schema the way PVE's
// parameter verification reports problems.
func validateParams(m *schemaMethod, params map[string]string, vars map[string]string) *apiError {
	if m == nil || m.Parameters == nil {
		return nil
	}
	props := m.Parameters.Properties
	errs := map[string]string{}
	all := map[string]string{}
	for k, v := range params {
		all[k] = v
	}
	for k, v := range vars {
		all[k] = v
	}
	for name, v := range all {
		if name == "_dc" {
			continue
		}
		p := propFor(props, name)
		if p == nil {
			if m.Parameters.AdditionalProperties != nil && !truthy(m.Parameters.AdditionalProperties) {
				errs[name] = "property is not defined in schema and the schema does not allow additional properties"
			}
			continue
		}
		if msg := checkValue(p, v); msg != "" {
			errs[name] = msg
		}
	}
	for name, p := range props {
		if strings.HasSuffix(name, "[n]") || truthy(p.Optional) {
			continue
		}
		if _, ok := all[name]; !ok {
			errs[name] = "property is missing and it is not optional"
		}
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	return nil
}

func checkValue(p *schemaType, v string) string {
	switch p.Type {
	case "integer":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Sprintf("type check ('integer') failed - got '%s'", v)
		}
		if lo, ok := num(p.Minimum); ok && float64(n) < lo {
			return fmt.Sprintf("value must have a minimum value of %s", fmtNum(lo))
		}
		if hi, ok := num(p.Maximum); ok && float64(n) > hi {
			return fmt.Sprintf("value must have a maximum value of %s", fmtNum(hi))
		}
	case "number":
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return fmt.Sprintf("type check ('number') failed - got '%s'", v)
		}
		if lo, ok := num(p.Minimum); ok && f < lo {
			return fmt.Sprintf("value must have a minimum value of %s", fmtNum(lo))
		}
		if hi, ok := num(p.Maximum); ok && f > hi {
			return fmt.Sprintf("value must have a maximum value of %s", fmtNum(hi))
		}
	case "boolean":
		switch strings.ToLower(v) {
		case "0", "1", "true", "false", "yes", "no", "on", "off":
		default:
			return fmt.Sprintf("type check ('boolean') failed - got '%s'", v)
		}
	case "string":
		if ml, ok := num(p.MaxLength); ok && float64(len(v)) > ml {
			return fmt.Sprintf("value may only be %s characters long", fmtNum(ml))
		}
	}
	if len(p.Enum) > 0 {
		var names []string
		for _, e := range p.Enum {
			s := fmt.Sprint(e)
			if s == v {
				return ""
			}
			names = append(names, s)
		}
		return fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", v, strings.Join(names, ", "))
	}
	return ""
}

func fmtNum(f float64) string {
	if f == math.Trunc(f) {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// nineOnly lists API subtrees that only exist on PVE 9.x. On a mock running
// as 8.4 they behave like unknown paths.
var nineOnly = []string{
	"/cluster/san",
	"/cluster/multipath",
	"/nodes/{node}/san",
	"/cluster/ha/rules",
	"/cluster/ha/status/arm-ha",
	"/cluster/ha/status/disarm-ha",
	"/cluster/sdn/fabrics",
	"/cluster/bulk-action",
	"/cluster/qemu",
	"/nodes/{node}/sdn/fabrics",
	"/nodes/{node}/maintenance",
	"/nodes/{node}/query-oci-repo-tags",
	"/plugins",
	"/nodes/{node}/scan/nvmeof",
	"/nodes/{node}/storage/{storage}/oci-registry-pull",
	"/nodes/{node}/storage/{storage}/identity",
}

func hiddenForVersion(major int, apiPath string, segs []string) bool {
	if major >= 9 {
		return false
	}
	for _, p := range nineOnly {
		ps := splitPath(p)
		if len(segs) < len(ps) {
			continue
		}
		if _, ok := matchSegs(ps, segs[:len(ps)]); ok {
			return true
		}
	}
	return false
}

func notImplemented(method, apiPath string) *apiError {
	return errf(http.StatusNotImplemented, "Method '%s %s' not implemented", method, apiPath)
}

// fallback answers a request for a path the mock does not implement.
func (s *Server) fallback(method, apiPath string, segs []string) (any, *apiError) {
	if s.schema == nil {
		return nil, notImplemented(method, apiPath)
	}
	n, _ := s.schema.lookup(segs)
	if n == nil {
		return nil, notImplemented(method, apiPath)
	}
	m := n.Info[method]
	if m == nil {
		return nil, notImplemented(method, apiPath)
	}
	if method == http.MethodGet {
		return emptyFor(m.Returns), nil
	}
	return nil, errf(http.StatusNotImplemented, "pve-mock: %s %s is a valid PVE API call but not implemented by the mock", method, n.Path)
}
