package mock

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// ctx is passed to every handler.
type ctx struct {
	s      *Server
	r      *http.Request
	who    *principal // nil only on public routes
	method string
	path   string              // API path without /api2/<fmt> prefix
	vars   map[string]string   // path template variables
	params map[string]string   // query + body parameters (strings, like PVE sees them)
	lists  map[string][]string // array parameters (repeated form keys or JSON arrays), item by item
	total  *int                // optional "total" next to "data" (task lists)
	upload *upload             // the file part of a multipart upload
}

type handlerFunc func(c *ctx) (any, *apiError)

type route struct {
	method  string
	pattern string
	segs    []string
	public  bool
	h       handlerFunc
	minVer  int // 0 = any; otherwise minimum major version (e.g. 9)
}

type router struct {
	routes []*route
}

func (rt *router) add(method, pattern string, h handlerFunc) *route {
	r := &route{method: method, pattern: pattern, segs: splitPath(pattern), h: h}
	rt.routes = append(rt.routes, r)
	return r
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// match returns the route for method+path, whether any route matches the
// path with another method, and the extracted variables.
func (rt *router) match(method string, segs []string, major int) (*route, bool, map[string]string) {
	pathKnown := false
	for _, r := range rt.routes {
		if r.minVer > major {
			continue
		}
		vars, ok := matchSegs(r.segs, segs)
		if !ok {
			continue
		}
		pathKnown = true
		if r.method == method {
			return r, true, vars
		}
	}
	return nil, pathKnown, nil
}

func matchSegs(pat, segs []string) (map[string]string, bool) {
	if len(pat) != len(segs) {
		return nil, false
	}
	var vars map[string]string
	for i, p := range pat {
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			if segs[i] == "" {
				return nil, false
			}
			if vars == nil {
				vars = map[string]string{}
			}
			vars[p[1:len(p)-1]] = segs[i]
			continue
		}
		if p != segs[i] {
			return nil, false
		}
	}
	return vars, true
}

// parseParams collects parameters from the query string and, for writes, from
// a form-encoded or JSON body. JSON values are converted to the string form
// PVE's parameter handling works with (booleans become 1/0). Array parameters are also returned
// item by item, since their items may contain commas (mapping entries).
func parseParams(r *http.Request) (map[string]string, map[string][]string, *upload, *apiError) {
	out := map[string]string{}
	lists := map[string][]string{}
	for k, v := range r.URL.Query() {
		if len(v) > 0 {
			out[k] = v[len(v)-1]
		}
	}
	if r.Body == nil || r.Method == http.MethodGet {
		return out, lists, nil, nil
	}
	if ct, p, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "multipart/form-data" {
		up, aerr := readMultipart(multipart.NewReader(r.Body, p["boundary"]), out)
		return out, lists, up, aerr
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		return nil, nil, nil, errf(http.StatusBadRequest, "unable to read request body")
	}
	if len(body) == 0 {
		return out, lists, nil, nil
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch ct {
	case "application/json":
		var m map[string]any
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return nil, nil, nil, errf(http.StatusBadRequest, "malformed JSON body: %v", err)
		}
		for k, v := range m {
			out[k] = jsonParamString(v)
			if a, ok := v.([]any); ok {
				for _, e := range a {
					lists[k] = append(lists[k], jsonParamString(e))
				}
			}
		}
	default:
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, nil, nil, errf(http.StatusBadRequest, "malformed form body")
		}
		for k, v := range vals {
			// Repeated keys carry array parameters (`vms=101&vms=102`); join them like JSON arrays.
			if len(v) > 0 {
				out[k] = strings.Join(v, ",")
				lists[k] = v
			}
		}
	}
	return out, lists, nil, nil
}

// list returns an array parameter item by item (a single value is a one-item list).
func (c *ctx) list(name string) []string {
	if l, ok := c.lists[name]; ok {
		return l
	}
	if v, ok := c.params[name]; ok {
		return []string{v}
	}
	return nil
}

func jsonParamString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "1"
		}
		return "0"
	case json.Number:
		return t.String()
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			parts = append(parts, jsonParamString(e))
		}
		return strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// --- parameter helpers ---

func (c *ctx) str(name string) string { return c.params[name] }

func (c *ctx) has(name string) bool {
	_, ok := c.params[name]
	return ok
}

func (c *ctx) intParam(name string, def int) (int, *apiError) {
	v, ok := c.params[name]
	if !ok || v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, paramErr1(name, fmt.Sprintf("type check ('integer') failed - got '%s'", v))
	}
	return n, nil
}

func (c *ctx) boolParam(name string) (bool, *apiError) {
	v, ok := c.params[name]
	if !ok || v == "" {
		return false, nil
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, paramErr1(name, fmt.Sprintf("type check ('boolean') failed - got '%s'", v))
}

func (c *ctx) enumParam(name, def string, allowed ...string) (string, *apiError) {
	v, ok := c.params[name]
	if !ok || v == "" {
		if def == "" {
			return "", paramErr1(name, "property is missing and it is not optional")
		}
		return def, nil
	}
	for _, a := range allowed {
		if a == v {
			return v, nil
		}
	}
	return "", paramErr1(name, fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", v, strings.Join(allowed, ", ")))
}

// index builds a directory listing like PVE's index endpoints.
func index(key string, names ...string) []map[string]any {
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		out = append(out, map[string]any{key: n})
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
