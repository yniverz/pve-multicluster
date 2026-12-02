package mock

import (
	"fmt"
	"strconv"
	"strings"
)

// External metric servers as PVE 9.3.1 answers them (probed 2026-11-29). The list carries only id,
// type, disable, server and port; a single entry carries its keys but not the token and has no
// digest. Creating or updating an enabled InfluxDB (HTTP/HTTPS) or Graphite (TCP) entry tests the
// connection; OpenTelemetry (9.0+) always does, even when disabled. PUT needs server and port and
// refuses `type`. The mock treats 192.0.2.0/24 and *.invalid as unreachable.

type metricServer struct {
	ID    string
	Type  string
	Props map[string]string
}

var metricKeys = map[string]map[string]string{
	"common":   {"disable": "bool", "server": "str", "port": "int", "mtu": "int"},
	"graphite": {"path": "str", "proto": "enum:udp,tcp", "timeout": "int"},
	"influxdb": {"influxdbproto": "enum:udp,http,https", "organization": "str", "bucket": "str", "token": "str",
		"api-path-prefix": "str", "max-body-size": "int", "timeout": "int", "verify-certificate": "bool"},
	"opentelemetry": {"otel-protocol": "enum:http,https", "otel-path": "str", "otel-timeout": "int",
		"otel-verify-ssl": "bool", "otel-headers": "str", "otel-compression": "enum:none,gzip",
		"otel-max-body-size": "int", "otel-resource-attributes": "str"},
}

func metricKind(typ, k string) (string, bool) {
	if v, ok := metricKeys["common"][k]; ok {
		return v, true
	}
	v, ok := metricKeys[typ][k]
	return v, ok
}

func anyMetricKey(k string) bool {
	for _, m := range metricKeys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func (s *Server) metric(id string) *metricServer {
	for _, m := range s.st.metrics {
		if m.ID == id {
			return m
		}
	}
	return nil
}

func unreachable(host string) bool {
	return strings.HasPrefix(host, "192.0.2.") || strings.HasSuffix(host, ".invalid")
}

// metricTest runs PVE's connection test for an entry about to be saved.
func metricTest(m *metricServer) *apiError {
	p := m.Props
	host, port := p["server"], p["port"]
	off := p["disable"] == "1"
	switch m.Type {
	case "opentelemetry":
		if unreachable(host) {
			return internalErr("Connection test failed: 500 Can't connect to %s:%s (Network is unreachable) at /usr/share/perl5/PVE/Status/OpenTelemetry.pm line 707.\n", host, port)
		}
	case "influxdb":
		if !off && (p["influxdbproto"] == "http" || p["influxdbproto"] == "https") && unreachable(host) {
			return internalErr("500 Can't connect to %s:%s (Network is unreachable)\n", host, port)
		}
	case "graphite":
		if !off && p["proto"] == "tcp" && unreachable(host) {
			return internalErr("couldn't create carbon socket [%s]:%s - Network is unreachable\n", host, port)
		}
	}
	return nil
}

func handleMetricsIndex(c *ctx) (any, *apiError) {
	return index("name", "export", "server"), nil
}

func handleMetricList(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, m := range c.s.st.metrics {
		port, _ := strconv.Atoi(m.Props["port"])
		e := map[string]any{"id": m.ID, "type": m.Type, "server": m.Props["server"], "port": port, "disable": 0}
		if m.Props["disable"] == "1" {
			e["disable"] = 1
		}
		out = append(out, e)
	}
	return out, nil
}

func (c *ctx) metricVar() (*metricServer, *apiError) {
	m := c.s.metric(c.vars["id"])
	if m == nil {
		return nil, internalErr("status server entry '%s' does not exist\n", c.vars["id"])
	}
	return m, nil
}

func handleMetricGet(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	m, err := c.metricVar()
	if err != nil {
		return nil, err
	}
	out := map[string]any{"type": m.Type}
	for k, v := range m.Props {
		if k == "token" {
			continue
		}
		if kind, _ := metricKind(m.Type, k); kind == "int" || kind == "bool" {
			n, _ := strconv.Atoi(v)
			out[k] = n
		} else {
			out[k] = v
		}
	}
	return out, nil
}

// metricProps checks the parameters against the entry's type and applies them to props.
func (c *ctx) metricProps(typ string, props map[string]string) *apiError {
	errs := map[string]string{}
	for k, v := range c.params {
		if k == "id" || k == "type" || k == "delete" || k == "digest" {
			continue
		}
		kind, ok := metricKind(typ, k)
		if !ok {
			if anyMetricKey(k) {
				continue // checked below, after the field checks (PVE's order)
			}
			errs[k] = "property is not defined in schema and the schema does not allow additional properties"
			continue
		}
		switch {
		case kind == "int":
			if _, err := strconv.Atoi(v); err != nil {
				errs[k] = fmt.Sprintf("type check ('integer') failed - got '%s'", v)
			} else if k == "port" {
				if n, _ := strconv.Atoi(v); n < 1 || n > 65536 {
					errs[k] = "value must have a minimum value of 1"
				}
			}
		case kind == "bool":
			if v != "0" && v != "1" {
				errs[k] = fmt.Sprintf("type check ('boolean') failed - got '%s'", v)
			}
		case strings.HasPrefix(kind, "enum:"):
			vals := strings.Split(strings.TrimPrefix(kind, "enum:"), ",")
			found := false
			for _, e := range vals {
				found = found || e == v
			}
			if !found {
				errs[k] = fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", v, strings.Join(vals, ", "))
			}
		}
	}
	for _, k := range []string{"server", "port"} {
		if c.str(k) == "" {
			errs[k] = "property is missing and it is not optional"
		}
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	for k := range c.params {
		if _, ok := metricKind(typ, k); !ok && anyMetricKey(k) {
			return internalErr("unexpected property '%s'\n", k)
		}
	}
	for _, k := range splitList(c.str("delete")) {
		delete(props, k)
	}
	for k, v := range c.params {
		if _, ok := metricKind(typ, k); ok {
			props[k] = v
		}
	}
	return nil
}

func handleMetricCreate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	id, typ := c.vars["id"], c.str("type")
	errs := map[string]string{}
	if !validConfigID(id) {
		errs["id"] = fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", id)
	}
	if typ == "" {
		errs["type"] = "property is missing and it is not optional"
	} else if typ != "graphite" && typ != "influxdb" && (typ != "opentelemetry" || !c.s.atLeast("9.0")) {
		errs["type"] = fmt.Sprintf("value '%s' does not have a value in the enumeration 'graphite, influxdb, opentelemetry'", typ)
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	m := &metricServer{ID: id, Type: typ, Props: map[string]string{}}
	if err := c.metricProps(typ, m.Props); err != nil {
		return nil, err
	}
	if c.s.metric(id) != nil {
		return nil, internalErr("Metric server '%s' already exists\n", id)
	}
	if err := metricTest(m); err != nil {
		return nil, err
	}
	c.s.st.metrics = append(c.s.st.metrics, m)
	return nil, nil
}

func handleMetricUpdate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	if c.has("type") {
		return nil, paramErr1("type", "property is not defined in schema and the schema does not allow additional properties")
	}
	m, err := c.metricVar()
	if err != nil {
		return nil, err
	}
	next := map[string]string{}
	for k, v := range m.Props {
		next[k] = v
	}
	if err := c.metricProps(m.Type, next); err != nil {
		return nil, err
	}
	if err := metricTest(&metricServer{ID: m.ID, Type: m.Type, Props: next}); err != nil {
		return nil, err
	}
	m.Props = next
	return nil, nil
}

func handleMetricDelete(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	for i, m := range c.s.st.metrics {
		if m.ID == c.vars["id"] {
			c.s.st.metrics = append(c.s.st.metrics[:i], c.s.st.metrics[i+1:]...)
			return nil, nil
		}
	}
	return nil, internalErr("cannot lookup undefined type! at /usr/share/perl5/PVE/API2/Cluster/MetricServer.pm line 295.\n")
}

func (s *Server) metricRoutes(r *router) {
	r.add("GET", "/cluster/metrics", handleMetricsIndex)
	r.add("GET", "/cluster/metrics/server", handleMetricList)
	r.add("GET", "/cluster/metrics/server/{id}", handleMetricGet)
	r.add("POST", "/cluster/metrics/server/{id}", handleMetricCreate)
	r.add("PUT", "/cluster/metrics/server/{id}", handleMetricUpdate)
	r.add("DELETE", "/cluster/metrics/server/{id}", handleMetricDelete)
}
