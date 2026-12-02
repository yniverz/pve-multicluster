package mock

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Notification targets and matchers as PVE 9.3.1 answers them (probed 2026-11-29). Targets and
// matchers share one name space and one config file (notifications.cfg), so one digest covers
// every entry (SHA-256, of the empty file when nothing is configured). Secrets (SMTP password,
// Gotify token, webhook secret values) live in a private file: they are never returned and do not
// change the digest. `delete` is an array of key names (repeated keys); unknown names fail with a
// serde error. The built-in `mail-to-root` and `default-matcher` can be edited (origin
// "modified-builtin"); deleting them resets them (deleting an unmodified one does nothing).
// Matchers take either the flat match-* options or (9.3+) an `expression` JSON tree, never both.

type notifEntity struct {
	Name    string
	Kind    string // sendmail | smtp | gotify | webhook | matcher
	Origin  string // user-created | builtin | modified-builtin
	Props   map[string]string
	Lists   map[string][]string
	Secrets map[string]string // smtp: password; gotify: token; webhook: secret name → base64 value
}

type notifKind struct {
	scalars map[string]string // key → str | bool | int | enum:a,b
	lists   []string
	secrets []string // scalar secrets (never returned)
	deletes []string // keys `delete` accepts, in PVE's order (it shows them in the error)
	create  []string // keys required on create
}

var notifKinds = map[string]notifKind{
	"sendmail": {
		scalars: map[string]string{"author": "str", "comment": "str", "disable": "bool", "from-address": "str"},
		lists:   []string{"mailto", "mailto-user"},
		deletes: []string{"author", "comment", "disable", "from-address", "mailto", "mailto-user"},
	},
	"smtp": {
		scalars: map[string]string{"author": "str", "comment": "str", "disable": "bool", "from-address": "str",
			"mode": "enum:insecure,starttls,tls", "port": "port", "server": "str", "username": "str"},
		lists:   []string{"mailto", "mailto-user"},
		secrets: []string{"password"},
		deletes: []string{"author", "comment", "disable", "mailto", "mailto-user", "password", "port", "username"},
		create:  []string{"server", "from-address"},
	},
	"gotify": {
		scalars: map[string]string{"comment": "str", "disable": "bool", "server": "str"},
		secrets: []string{"token"},
		deletes: []string{"comment", "disable"},
		create:  []string{"server", "token"},
	},
	"webhook": {
		scalars: map[string]string{"body": "str", "comment": "str", "disable": "bool", "method": "enum:post,put,get", "url": "str"},
		lists:   []string{"header", "secret"},
		deletes: []string{"comment", "disable", "header", "body", "secret"},
		create:  []string{"method", "url"},
	},
	"matcher": {
		scalars: map[string]string{"comment": "str", "disable": "bool", "expression": "str", "invert-match": "bool", "mode": "enum:all,any"},
		lists:   []string{"match-calendar", "match-field", "match-severity", "target"},
		deletes: []string{"comment", "disable", "expression", "invert-match", "match-calendar", "match-field", "match-severity", "mode", "target"},
	},
}

var notifSeverities = []string{"info", "notice", "warning", "error", "unknown"}

func builtinNotif(name string) *notifEntity {
	if name == "mail-to-root" {
		return &notifEntity{Name: name, Kind: "sendmail", Origin: "builtin",
			Props: map[string]string{"comment": "Send mails to root@pam's email address"},
			Lists: map[string][]string{"mailto-user": {"root@pam"}}, Secrets: map[string]string{}}
	}
	return &notifEntity{Name: "default-matcher", Kind: "matcher", Origin: "builtin",
		Props: map[string]string{"comment": "Route all notifications to mail-to-root", "mode": "all"},
		Lists: map[string][]string{"target": {"mail-to-root"}}, Secrets: map[string]string{}}
}

func builtinNotifs() []*notifEntity {
	return []*notifEntity{builtinNotif("mail-to-root"), builtinNotif("default-matcher")}
}

// notifDigest covers what notifications.cfg holds: user entries and modified built-ins.
func (s *Server) notifDigest() string {
	var file []any
	for _, e := range s.st.notif {
		if e.Origin != "builtin" {
			lists := map[string][]string{}
			for k, v := range e.Lists {
				if k != "secret" { // secret names live in the private file too
					lists[k] = v
				}
			}
			file = append(file, []any{e.Name, e.Kind, e.Props, lists})
		}
	}
	if len(file) == 0 {
		sum := sha256.Sum256(nil)
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(marshal(file))
	return hex.EncodeToString(sum[:])
}

func (s *Server) notifEntity(name string) *notifEntity {
	for _, e := range s.st.notif {
		if e.Name == name {
			return e
		}
	}
	return nil
}

func notifOut(e *notifEntity) map[string]any {
	out := map[string]any{"name": e.Name, "origin": e.Origin}
	k := notifKinds[e.Kind]
	for key, v := range e.Props {
		switch k.scalars[key] {
		case "bool", "port":
			n, _ := strconv.Atoi(v)
			out[key] = n
		default:
			out[key] = v
		}
	}
	for key, l := range e.Lists {
		if key == "secret" {
			names := []string{}
			for _, it := range l {
				names = append(names, "name="+it)
			}
			out[key] = names
			continue
		}
		out[key] = append([]string{}, l...)
	}
	return out
}

// --- reading ---

func (c *ctx) requireNotifRead(withUse bool) *apiError {
	privs := []string{"Mapping.Modify", "Mapping.Audit"}
	if withUse {
		privs = append(privs, "Mapping.Use")
	}
	return c.requireAny("/mapping/notifications", privs...)
}

func handleNotifIndex(c *ctx) (any, *apiError) {
	return index("name", "endpoints", "matchers", "targets", "matcher-fields", "matcher-field-values"), nil
}

func handleNotifEndpointIndex(c *ctx) (any, *apiError) {
	return index("name", "gotify", "sendmail", "smtp", "webhook"), nil
}

func handleNotifTargets(c *ctx) (any, *apiError) {
	if err := c.requireNotifRead(true); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, e := range c.s.st.notif {
		if e.Kind == "matcher" {
			continue
		}
		t := map[string]any{"name": e.Name, "type": e.Kind, "origin": e.Origin}
		if v, ok := e.Props["comment"]; ok {
			t["comment"] = v
		}
		if v, ok := e.Props["disable"]; ok {
			n, _ := strconv.Atoi(v)
			t["disable"] = n
		}
		out = append(out, t)
	}
	return out, nil
}

func notifKindHandlers(kind string) (list, get handlerFunc) {
	list = func(c *ctx) (any, *apiError) {
		if err := c.requireNotifRead(kind == "matcher"); err != nil {
			return nil, err
		}
		out := []map[string]any{}
		for _, e := range c.s.st.notif {
			if e.Kind == kind {
				out = append(out, notifOut(e))
			}
		}
		return out, nil
	}
	get = func(c *ctx) (any, *apiError) {
		if err := c.requireNotifRead(false); err != nil {
			return nil, err
		}
		e := c.s.notifEntity(c.vars["name"])
		if e == nil || e.Kind != kind {
			return nil, notifMissing(kind, c.vars["name"])
		}
		out := notifOut(e)
		out["digest"] = c.s.notifDigest()
		return out, nil
	}
	return
}

func notifMissing(kind, name string) *apiError {
	if kind == "matcher" {
		return errf(http.StatusNotFound, "matcher '%s' not found\n", name)
	}
	return errf(http.StatusNotFound, "endpoint '%s' not found\n", name)
}

func handleNotifFields(c *ctx) (any, *apiError) {
	if err := c.requireNotifRead(false); err != nil {
		return nil, err
	}
	return index("name", "type", "hostname", "job-id"), nil
}

func handleNotifFieldValues(c *ctx) (any, *apiError) {
	if err := c.requireNotifRead(false); err != nil {
		return nil, err
	}
	types := []string{"package-updates", "fencing", "replication", "vzdump", "system-mail"}
	if c.s.atLeast("9.3") {
		types = []string{"package-updates", "fencing", "multipath", "replication", "vzdump", "system-mail"}
	}
	out := []map[string]any{}
	for _, t := range types {
		out = append(out, map[string]any{"field": "type", "value": t})
	}
	for _, j := range c.s.st.backupJobs {
		v := map[string]any{"field": "job-id", "value": j.ID}
		if cm := j.Conf["comment"]; cm != "" {
			v["comment"] = cm
		}
		out = append(out, v)
	}
	for _, n := range c.s.st.nodes {
		out = append(out, map[string]any{"field": "hostname", "value": n.Name})
	}
	return out, nil
}

// --- writing ---

func (c *ctx) requireNotifWrite(kind string) *apiError {
	if err := c.require("/mapping/notifications", "Mapping.Modify"); err != nil {
		return err
	}
	if kind == "matcher" || c.method == "DELETE" {
		return nil
	}
	if c.s.canAll(c.who, "/", "Sys.Audit", "Sys.Modify") || c.s.canAll(c.who, "/", "Sys.AccessNetwork") {
		return nil
	}
	return permErr("/", "Sys.Audit", "Sys.Modify")
}

var hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (c *ctx) notifDigestCheck() *apiError {
	d, ok := c.params["digest"]
	if !ok || d == "" {
		return nil
	}
	if !hex64Re.MatchString(d) {
		return internalErr("error: invalid value: string \"%s\", expected valid configuration digest\n", d)
	}
	if d != c.s.notifDigest() {
		return errf(http.StatusBadRequest, "detected modified configuration - file changed by other user? Try again.\n")
	}
	return nil
}

// notifApply checks the request's parameters for kind and applies them to a copy of e.
func (c *ctx) notifApply(kind string, e *notifEntity, create bool) (*notifEntity, *apiError) {
	k := notifKinds[kind]
	n := &notifEntity{Name: e.Name, Kind: kind, Origin: e.Origin, Props: map[string]string{},
		Lists: map[string][]string{}, Secrets: map[string]string{}}
	for key, v := range e.Props {
		n.Props[key] = v
	}
	for key, v := range e.Lists {
		n.Lists[key] = append([]string{}, v...)
	}
	for key, v := range e.Secrets {
		n.Secrets[key] = v
	}
	errs := map[string]string{}
	isList := func(key string) bool {
		for _, l := range k.lists {
			if l == key {
				return true
			}
		}
		return false
	}
	isSecret := func(key string) bool {
		for _, l := range k.secrets {
			if l == key {
				return true
			}
		}
		return false
	}
	for key, v := range c.params {
		if key == "name" || key == "digest" || key == "delete" {
			continue
		}
		if key == "expression" && !c.s.atLeast("9.3") {
			errs[key] = "property is not defined in schema and the schema does not allow additional properties"
			continue
		}
		kind, scalar := k.scalars[key]
		switch {
		case isList(key):
			for i, it := range c.list(key) {
				if key == "mailto-user" && !strings.Contains(it, "@") {
					errs[fmt.Sprintf("%s[%d]", key, i)] = fmt.Sprintf("invalid format - value '%s' does not look like a valid user name\n", it)
				}
				if key == "target" && !validConfigID(it) {
					errs[fmt.Sprintf("%s[%d]", key, i)] = fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", it)
				}
			}
		case isSecret(key):
		case !scalar:
			errs[key] = "property is not defined in schema and the schema does not allow additional properties"
		case kind == "bool" && v != "0" && v != "1":
			errs[key] = fmt.Sprintf("type check ('boolean') failed - got '%s'", v)
		case kind == "port":
			if _, err := strconv.Atoi(v); err != nil {
				errs[key] = fmt.Sprintf("type check ('integer') failed - got '%s'", v)
			}
		case strings.HasPrefix(kind, "enum:"):
			ok := false
			for _, a := range strings.Split(kind[5:], ",") {
				ok = ok || a == v
			}
			if !ok {
				errs[key] = fmt.Sprintf("value '%s' does not have a value in the enumeration '%s'", v, strings.ReplaceAll(kind[5:], ",", ", "))
			}
		}
	}
	if create {
		for _, r := range k.create {
			if _, ok := c.params[r]; !ok {
				if _, e := errs[r]; !e {
					errs[r] = "property is missing and it is not optional"
				}
			}
		}
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	if p, ok := c.params["port"]; ok {
		if v, _ := strconv.Atoi(p); v < 0 || v > 65535 {
			return nil, internalErr("error: invalid value: integer `%s`, expected u16\n", p)
		}
	}
	for _, d := range c.list("delete") {
		ok := false
		for _, a := range k.deletes {
			ok = ok || a == d
		}
		if !ok {
			return nil, internalErr("error: unknown variant `%s`, expected %s\n", d, oneOf(k.deletes))
		}
		delete(n.Props, d)
		delete(n.Lists, d)
		delete(n.Secrets, d)
		if kind == "webhook" && d == "secret" {
			n.Secrets = map[string]string{}
		}
	}
	for key, v := range c.params {
		switch {
		case key == "name" || key == "digest" || key == "delete":
		case isSecret(key):
			if v != "" {
				n.Secrets[key] = v
			}
		case isList(key):
		default:
			n.Props[key] = v
		}
	}
	for _, key := range k.lists {
		if _, ok := c.params[key]; !ok {
			continue
		}
		items := c.list(key)
		switch key {
		case "header":
			for _, it := range items {
				p := parseProps(it)
				if p["value"] == "" {
					return nil, errf(http.StatusBadRequest, "header '%s' has empty value\n", p["name"])
				}
				if _, err := base64.StdEncoding.DecodeString(p["value"]); err != nil {
					return nil, errf(http.StatusBadRequest, "header '%s' does not have valid base64 encoded data\n", p["name"])
				}
			}
			n.Lists[key] = items
		case "secret":
			names := []string{}
			vals := map[string]string{}
			for _, it := range items {
				p := parseProps(it)
				v, has := p["value"]
				if !has {
					old, known := e.Secrets["secret:"+p["name"]]
					if !known {
						return nil, errf(http.StatusBadRequest, "secret '%s' not known\n", p["name"])
					}
					v = old
				} else if _, err := base64.StdEncoding.DecodeString(v); err != nil || v == "" {
					return nil, errf(http.StatusBadRequest, "secret '%s' does not have valid base64 encoded data\n", p["name"])
				}
				names = append(names, p["name"])
				vals["secret:"+p["name"]] = v
			}
			for sk := range n.Secrets {
				if strings.HasPrefix(sk, "secret:") {
					delete(n.Secrets, sk)
				}
			}
			for sk, sv := range vals {
				n.Secrets[sk] = sv
			}
			n.Lists[key] = names
		default:
			n.Lists[key] = items
		}
	}
	if err := c.notifValidate(n); err != nil {
		return nil, err
	}
	return n, nil
}

func oneOf(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = "`" + s + "`"
	}
	if len(q) == 2 {
		return q[0] + " or " + q[1]
	}
	return "one of " + strings.Join(q, ", ")
}

// parseProps reads a simple key=value,… property string (values without commas).
func parseProps(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

var webhookURLRe = regexp.MustCompile(`^https?://[^\s/]+.*$`)

// notifValidate runs the checks PVE makes on the merged entry.
func (c *ctx) notifValidate(n *notifEntity) *apiError {
	switch n.Kind {
	case "sendmail", "smtp":
		if len(n.Lists["mailto"]) == 0 && len(n.Lists["mailto-user"]) == 0 {
			return errf(http.StatusBadRequest, "must at least provide one recipient, either in mailto or in mailto-user\n")
		}
	case "webhook":
		if !webhookURLRe.MatchString(n.Props["url"]) {
			msg := fmt.Sprintf("writing \"notifications.cfg\" failed: verify section '%s' failed - parameter verification failed - 'url': value does not match the regex pattern", n.Name)
			return internalErr("could not serialize config: %s: %s\n", msg, msg)
		}
	case "matcher":
		return c.matcherValidate(n)
	}
	return nil
}

var matchFieldRe = regexp.MustCompile(`^(exact|regex):([^=]+)=(.*)$`)

func (c *ctx) matcherValidate(n *notifEntity) *apiError {
	for _, t := range n.Lists["target"] {
		e := c.s.notifEntity(t)
		if e == nil || e.Kind == "matcher" {
			return errf(http.StatusNotFound, "endpoint '%s' does not exist\n", t)
		}
	}
	if expr, ok := n.Props["expression"]; ok {
		var flat []string
		for _, k := range []string{"invert-match", "mode"} {
			if _, has := n.Props[k]; has {
				flat = append(flat, k)
			}
		}
		for _, k := range []string{"match-field", "match-severity", "match-calendar"} {
			if _, has := n.Lists[k]; has {
				flat = append(flat, k)
			}
		}
		if len(flat) > 0 {
			return errf(http.StatusBadRequest, "invalid matcher config: invalid configuration: 'expression' property is mutually exclusive with: %s\n", strings.Join(flat, ", "))
		}
		var tree any
		dec := json.NewDecoder(strings.NewReader(expr))
		dec.UseNumber()
		if err := dec.Decode(&tree); err != nil {
			return errf(http.StatusBadRequest, "invalid matcher config: invalid configuration: 'expression' is not valid: expected value at line 1 column 2\n")
		}
		if msg := checkMatchExpr(tree); msg != "" {
			return errf(http.StatusBadRequest, "invalid matcher config: invalid configuration: %s\n", msg)
		}
		var buf bytes.Buffer
		_ = json.Compact(&buf, []byte(expr))
		n.Props["expression"] = buf.String()
		return nil
	}
	for _, f := range n.Lists["match-field"] {
		m := matchFieldRe.FindStringSubmatch(f)
		if m == nil {
			return internalErr("error: invalid configuration: invalid match-field statement: %s\n", f)
		}
		if m[1] == "regex" {
			if _, err := regexp.Compile(m[3]); err != nil {
				return internalErr("error: invalid configuration: invalid regex: regex parse error:\n    %s\n", err)
			}
		}
	}
	for _, s := range n.Lists["match-severity"] {
		for _, it := range strings.Split(s, ",") {
			if !validSeverity(it) {
				return internalErr("error: invalid configuration: invalid severity: invalid configuration: invalid severity %s\n", it)
			}
		}
	}
	for _, s := range n.Lists["match-calendar"] {
		if msg := checkDailyDuration(s); msg != "" {
			return internalErr("error: invalid configuration: could not parse schedule: %s\n", msg)
		}
	}
	return nil
}

func validSeverity(s string) bool {
	for _, v := range notifSeverities {
		if v == s {
			return true
		}
	}
	return false
}

const exprInvalid = "'expression' is not valid: "

// checkMatchExpr validates a match expression tree; it returns PVE's message or "".
func checkMatchExpr(v any) string {
	o, ok := v.(map[string]any)
	if !ok || len(o) != 1 {
		return exprInvalid + "expected value at line 1 column 1"
	}
	for k, sub := range o {
		switch k {
		case "all-of", "any-of", "one-of":
			l, ok := sub.([]any)
			if !ok {
				return exprInvalid + "invalid type, expected a sequence"
			}
			if len(l) == 0 {
				return fmt.Sprintf("'expression' may not contain an empty '%s' rule", k)
			}
			for _, x := range l {
				if m := checkMatchExpr(x); m != "" {
					return m
				}
			}
		case "not":
			return checkMatchExpr(sub)
		case "constant":
			if _, ok := sub.(bool); !ok {
				return exprInvalid + "invalid type, expected a boolean"
			}
		case "match":
			return checkMatchRule(sub)
		default:
			return exprInvalid + fmt.Sprintf("unknown variant `%s`, expected one of `all-of`, `any-of`, `one-of`, `not`, `constant`, `match`", k)
		}
	}
	return ""
}

func checkMatchRule(v any) string {
	o, ok := v.(map[string]any)
	if !ok {
		return exprInvalid + "invalid type, expected internally tagged enum NotificationMatcher"
	}
	typ, ok := o["type"].(string)
	if !ok {
		return exprInvalid + "missing field `type`"
	}
	switch typ {
	case "severity":
		l, ok := o["severities"].([]any)
		if !ok {
			return exprInvalid + "missing field `severities`"
		}
		for _, x := range l {
			s, _ := x.(string)
			if !validSeverity(s) {
				return fmt.Sprintf("invalid severity: invalid configuration: invalid severity %s", s)
			}
		}
	case "calendar":
		s, ok := o["schedule"].(string)
		if !ok {
			return exprInvalid + "missing field `schedule`"
		}
		if msg := checkDailyDuration(s); msg != "" {
			return exprInvalid + "invalid configuration: could not parse schedule: " + msg
		}
	case "field":
		_, hasField := o["field"].(string)
		vals, hasVals := o["values"].([]any)
		re, hasRe := o["regex"].(string)
		if !hasField || hasVals == hasRe {
			return exprInvalid + "data did not match any variant of untagged enum FieldMatcher"
		}
		for _, x := range vals {
			if _, ok := x.(string); !ok {
				return exprInvalid + "data did not match any variant of untagged enum FieldMatcher"
			}
		}
		if hasRe {
			if _, err := regexp.Compile(re); err != nil {
				return fmt.Sprintf("invalid regex: regex parse error:\n    %s", err)
			}
		}
	default:
		return exprInvalid + fmt.Sprintf("unknown variant `%s`, expected one of `field`, `calendar`, `severity`", typ)
	}
	return ""
}

var (
	weekdayRe = regexp.MustCompile(`^(mon|tue|wed|thu|fri|sat|sun)(\.\.(mon|tue|wed|thu|fri|sat|sun))?$`)
	dayTimeRe = regexp.MustCompile(`^(\d{1,2})(?::(\d{2}))?$`)
)

// checkDailyDuration validates a notification calendar entry: optional weekdays, then a time
// range ("mon..fri 8-17", "8-17", "sat 08:00-12:30"). It returns PVE's message or "".
func checkDailyDuration(s string) string {
	parts := strings.Fields(s)
	rest := ""
	if len(parts) == 2 {
		for _, d := range strings.Split(parts[0], ",") {
			if !weekdayRe.MatchString(d) {
				return fmt.Sprintf("unable to parse daily duration at '%s' - Context(\"weekday\")", s)
			}
		}
		rest = parts[1]
	} else if len(parts) == 1 {
		if !strings.ContainsAny(parts[0][:1], "0123456789") {
			return "unable to parse daily duration at '' - Nom(Digit)"
		}
		rest = parts[0]
	} else {
		return fmt.Sprintf("unable to parse daily duration at '%s' - Context(\"weekday\")", s)
	}
	from, to, ok := strings.Cut(rest, "-")
	minutes := func(t string) int {
		m := dayTimeRe.FindStringSubmatch(t)
		if m == nil {
			return -1
		}
		h, _ := strconv.Atoi(m[1])
		mm, _ := strconv.Atoi(m[2])
		if h > 23 || mm > 59 {
			return -1
		}
		return h*60 + mm
	}
	a, b := minutes(from), minutes(to)
	if !ok || a < 0 || b < 0 {
		return fmt.Sprintf("unable to parse daily duration at '%s' - Nom(Digit)", rest)
	}
	if b < a {
		return fmt.Sprintf("unable to parse daily duration at '%s' - Context(\"end time before start time\")", to)
	}
	return ""
}

func notifCreateHandler(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if err := c.requireNotifWrite(kind); err != nil {
			return nil, err
		}
		name := c.str("name")
		if name == "" {
			return nil, paramErr1("name", "property is missing and it is not optional")
		}
		if !validConfigID(name) {
			return nil, configIDErr("name", name)
		}
		n, err := c.notifApply(kind, &notifEntity{Name: name, Kind: kind, Origin: "user-created"}, true)
		if err != nil {
			return nil, err
		}
		if c.s.notifEntity(name) != nil {
			return nil, errf(http.StatusBadRequest, "Cannot create '%s', an entity with the same name already exists\n", name)
		}
		c.s.st.notif = append(c.s.st.notif, n)
		return nil, nil
	}
}

func notifUpdateHandler(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if err := c.requireNotifWrite(kind); err != nil {
			return nil, err
		}
		name := c.vars["name"]
		e := c.s.notifEntity(name)
		if e == nil || e.Kind != kind {
			return nil, notifMissing(kind, name)
		}
		if err := c.notifDigestCheck(); err != nil {
			return nil, err
		}
		n, err := c.notifApply(kind, e, false)
		if err != nil {
			return nil, err
		}
		if n.Origin == "builtin" {
			n.Origin = "modified-builtin"
		}
		*e = *n
		return nil, nil
	}
}

func notifDeleteHandler(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if err := c.requireNotifWrite(kind); err != nil {
			return nil, err
		}
		name := c.vars["name"]
		e := c.s.notifEntity(name)
		if e == nil || e.Kind != kind {
			return nil, notifMissing(kind, name)
		}
		switch e.Origin {
		case "builtin":
			return nil, nil
		case "modified-builtin":
			*e = *builtinNotif(name)
			return nil, nil
		}
		if kind != "matcher" {
			var refs []string
			for _, m := range c.s.st.notif {
				if m.Kind != "matcher" {
					continue
				}
				for _, t := range m.Lists["target"] {
					if t == name {
						refs = append(refs, m.Name)
					}
				}
			}
			if len(refs) > 0 {
				return nil, errf(http.StatusBadRequest, "cannot delete '%s', referenced by: %s\n", name, strings.Join(refs, ", "))
			}
		}
		out := c.s.st.notif[:0]
		for _, x := range c.s.st.notif {
			if x != e {
				out = append(out, x)
			}
		}
		c.s.st.notif = out
		return nil, nil
	}
}

// notifRefused tells whether a test notification to host would fail to connect (TEST-NET-1,
// *.invalid and the loopback address, where no server listens).
func notifRefused(host string) bool {
	return unreachable(host) || host == "127.0.0.1" || host == "localhost"
}

// handleNotifTest: POST /cluster/notifications/targets/{name}/test. Disabled targets are tested
// too.
func handleNotifTest(c *ctx) (any, *apiError) {
	if err := c.requireNotifRead(true); err != nil {
		return nil, err
	}
	e := c.s.notifEntity(c.vars["name"])
	if e == nil || e.Kind == "matcher" {
		return nil, errf(http.StatusNotFound, "entity '%s' not found\n", c.vars["name"])
	}
	switch e.Kind {
	case "smtp":
		if notifRefused(e.Props["server"]) {
			return nil, internalErr("could not test target: SMTP request failed: Connection error: Connection refused (os error 111)\n")
		}
	case "gotify", "webhook":
		raw := e.Props["server"]
		if e.Kind == "webhook" {
			raw = e.Props["url"]
		}
		u, err := url.Parse(raw)
		if err != nil || notifRefused(u.Hostname()) {
			return nil, internalErr("could not test target: HTTP request failed: io: Connection refused\n")
		}
	}
	c.s.st.notifSent = append(c.s.st.notifSent, e.Name)
	return nil, nil
}

func (s *Server) notifRoutes(r *router) {
	r.add("GET", "/cluster/notifications", handleNotifIndex)
	r.add("GET", "/cluster/notifications/endpoints", handleNotifEndpointIndex)
	r.add("GET", "/cluster/notifications/targets", handleNotifTargets)
	r.add("POST", "/cluster/notifications/targets/{name}/test", handleNotifTest)
	r.add("GET", "/cluster/notifications/matcher-fields", handleNotifFields)
	r.add("GET", "/cluster/notifications/matcher-field-values", handleNotifFieldValues)
	for _, kind := range []string{"sendmail", "smtp", "gotify", "webhook", "matcher"} {
		base := "/cluster/notifications/endpoints/" + kind
		if kind == "matcher" {
			base = "/cluster/notifications/matchers"
		}
		list, get := notifKindHandlers(kind)
		r.add("GET", base, list)
		r.add("POST", base, notifCreateHandler(kind))
		r.add("GET", base+"/{name}", get)
		r.add("PUT", base+"/{name}", notifUpdateHandler(kind))
		r.add("DELETE", base+"/{name}", notifDeleteHandler(kind))
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// seedNotifications adds the lab cluster's targets and matchers.
func (b *builder) seedNotifications() {
	st := b.s.st
	none := map[string]string{}
	st.notif = append(st.notif,
		&notifEntity{Name: "phone", Kind: "gotify", Origin: "user-created",
			Props: map[string]string{"server": "https://gotify.lab.example", "comment": "On-call phone"},
			Lists: map[string][]string{}, Secrets: map[string]string{"token": "AbCdEf123"}},
		&notifEntity{Name: "office-smtp", Kind: "smtp", Origin: "user-created",
			Props: map[string]string{"server": "smtp.lab.example", "mode": "starttls", "from-address": "pve@lab.example",
				"username": "pve", "author": "Lab cluster"},
			Lists:   map[string][]string{"mailto-user": {"root@pam"}, "mailto": {"infra@lab.example"}},
			Secrets: map[string]string{"password": "smtp-pass"}},
		&notifEntity{Name: "chat-hook", Kind: "webhook", Origin: "user-created",
			Props: map[string]string{"method": "post", "url": "https://chat.lab.example/hooks/{{ secrets.token }}",
				"body": b64("{\n  \"text\": \"{{ title }}\\n{{ message }}\",\n  \"severity\": \"{{ severity }}\"\n}\n")},
			Lists:   map[string][]string{"header": {"name=Content-Type,value=" + b64("application/json")}, "secret": {"token"}},
			Secrets: map[string]string{"secret:token": b64("hook-secret")}},
		&notifEntity{Name: "backup-failures", Kind: "matcher", Origin: "user-created",
			Props:   map[string]string{"mode": "all", "comment": "Failed backups to the on-call phone"},
			Lists:   map[string][]string{"match-field": {"exact:type=vzdump"}, "match-severity": {"error"}, "target": {"phone"}},
			Secrets: none},
	)
	if b.s.atLeast("9.3") {
		st.notif = append(st.notif, &notifEntity{Name: "night-escalation", Kind: "matcher", Origin: "user-created",
			Props: map[string]string{"disable": "1", "comment": "Errors outside office hours",
				"expression": `{"all-of":[{"match":{"type":"severity","severities":["error"]}},{"not":{"match":{"type":"calendar","schedule":"mon..fri 8-18"}}},{"any-of":[{"match":{"type":"field","field":"type","values":["fencing","replication"]}},{"match":{"type":"field","field":"hostname","regex":"^pve[12]$"}}]}]}`},
			Lists: map[string][]string{"target": {"chat-hook", "phone"}}, Secrets: none})
	}
}
