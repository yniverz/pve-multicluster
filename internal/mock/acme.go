package mock

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ACME accounts and challenge plugins as PVE 9.3.1 answers them (probed 2026-11-29). Account
// endpoints other than the list are root@pam's alone (a root token gets "user != root@pam"); writes
// start a task. Plugins need Sys.Modify on '/', even to list them. The built-in `standalone` plugin
// is always listed and cannot be changed or removed. A plugin's `data` goes in base64 and comes back
// decoded. The mock plays three CAs: Let's Encrypt (production and staging) and a CA that requires
// External Account Binding at https://ca.mock.example/directory.

type acmeAccount struct {
	Name      string
	Directory string
	Contact   []string
	Location  string
	Created   time.Time
	TOS       string
	EAB       bool
}

type acmePlugin struct {
	ID    string
	Type  string // dns | standalone
	Props map[string]string
	Data  string // decoded
}

const (
	leProd    = "https://acme-v02.api.letsencrypt.org/directory"
	leStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	mockCA    = "https://ca.mock.example/directory"
)

type acmeCA struct {
	tos, website string
	eab          bool
}

var acmeCAs = map[string]acmeCA{
	leProd:    {tos: "https://letsencrypt.org/documents/LE-SA-v1.8-July-06-2026.pdf", website: "https://letsencrypt.org"},
	leStaging: {tos: "https://letsencrypt.org/documents/LE-SA-v1.8-July-06-2026.pdf", website: "https://letsencrypt.org/docs/staging-environment/"},
	mockCA:    {tos: "https://ca.mock.example/terms.html", website: "https://ca.mock.example", eab: true},
}

func configIDErr(field, id string) *apiError {
	return paramErr1(field, fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", id))
}

func validConfigID(id string) bool { return configIDRe.MatchString(id) }

func handleACMEIndex(c *ctx) (any, *apiError) {
	return index("name", "account", "challenge-schema", "directories", "meta", "plugins", "tos"), nil
}

func handleACMEDirectories(c *ctx) (any, *apiError) {
	return []map[string]any{
		{"name": "Let's Encrypt V2", "url": leProd},
		{"name": "Let's Encrypt V2 Staging", "url": leStaging},
	}, nil
}

func (c *ctx) acmeCA() (acmeCA, string, *apiError) {
	dir := c.str("directory")
	if dir == "" {
		dir = leProd
	}
	if !regexp.MustCompile(`^https?://`).MatchString(dir) {
		return acmeCA{}, dir, paramErr1("directory", "value does not match the regex pattern")
	}
	ca, ok := acmeCAs[dir]
	if !ok {
		return acmeCA{}, dir, internalErr("Can't connect to %s (Name or service not known)\n", strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(dir, "https://"), "http://"), "/", 2)[0])
	}
	return ca, dir, nil
}

func handleACMEMeta(c *ctx) (any, *apiError) {
	ca, _, err := c.acmeCA()
	if err != nil {
		return nil, err
	}
	out := map[string]any{"termsOfService": ca.tos, "website": ca.website, "caaIdentities": []string{"letsencrypt.org"}}
	if ca.eab {
		out["externalAccountRequired"] = 1
		out["caaIdentities"] = []string{"ca.mock.example"}
	} else {
		out["profiles"] = map[string]string{"classic": "https://letsencrypt.org/docs/profiles#classic",
			"tlsserver": "https://letsencrypt.org/docs/profiles#tlsserver", "shortlived": "https://letsencrypt.org/docs/profiles#shortlived"}
	}
	return out, nil
}

func handleACMETos(c *ctx) (any, *apiError) {
	ca, _, err := c.acmeCA()
	if err != nil {
		return nil, err
	}
	return ca.tos, nil
}

func handleACMEAccountList(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	for _, n := range sortedKeys(c.s.st.acmeAccounts) {
		out = append(out, map[string]any{"name": n})
	}
	return out, nil
}

func (c *ctx) acmeAccountVar() (*acmeAccount, *apiError) {
	if err := c.rootTicket(); err != nil {
		return nil, err
	}
	name := c.vars["name"]
	a := c.s.st.acmeAccounts[name]
	if a == nil {
		return nil, internalErr("ACME account config file '%s' does not exist.\n", name)
	}
	return a, nil
}

func handleACMEAccountGet(c *ctx) (any, *apiError) {
	a, err := c.acmeAccountVar()
	if err != nil {
		return nil, err
	}
	contact := []string{}
	for _, m := range a.Contact {
		contact = append(contact, "mailto:"+m)
	}
	return map[string]any{
		"directory": a.Directory, "location": a.Location, "tos": a.TOS,
		"account": map[string]any{"status": "valid", "contact": contact, "createdAt": a.Created.UTC().Format(time.RFC3339),
			"key": map[string]any{"kty": "RSA", "e": "AQAB"}},
	}, nil
}

func checkEmailList(v string) bool {
	for _, m := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if !emailRe.MatchString(m) {
			return false
		}
	}
	return strings.TrimSpace(v) != ""
}

func emailList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
}

func handleACMEAccountCreate(c *ctx) (any, *apiError) {
	if err := c.rootTicket(); err != nil {
		return nil, err
	}
	name := c.str("name")
	if name == "" {
		name = "default"
	}
	errs := map[string]string{}
	if !validConfigID(name) {
		errs["name"] = fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", name)
	}
	contact := c.str("contact")
	if contact == "" {
		errs["contact"] = "property is missing and it is not optional"
	} else if !checkEmailList(contact) {
		errs["contact"] = "value does not look like a valid list of email addresses"
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	if c.s.st.acmeAccounts[name] != nil {
		return nil, internalErr("ACME account config file '%s' already exists.\n", name)
	}
	ca, dir, err := c.acmeCA()
	if err != nil {
		return nil, err
	}
	tos := c.str("tos_url")
	user := c.who.authID()
	lines := []taskLine{{0, "Registering new ACME account.."}}
	t := c.s.startTask(c.s.apiNode(), "acmeregister", name, user, 2*time.Second, lines, func() string {
		switch {
		case tos == "":
			return "Error: POST to " + dir + " must agree to terms of service"
		case ca.eab && (c.str("eab-kid") == "" || c.str("eab-hmac-key") == ""):
			return "Error: POST to " + dir + " externalAccountRequired: an External Account Binding is required"
		}
		c.s.st.acmeAccounts[name] = &acmeAccount{Name: name, Directory: dir, Contact: emailList(contact), TOS: tos,
			EAB: ca.eab, Created: c.s.clock.Now(), Location: strings.TrimSuffix(dir, "/directory") + "/acct/" + strconv.Itoa(100000+len(c.s.st.acmeAccounts))}
		return "OK"
	})
	t.lines = append(t.lines, taskLine{1500 * time.Millisecond, "Registration successful, account URL: " + strings.TrimSuffix(dir, "/directory") + "/acct/…"})
	return t.UPID, nil
}

func handleACMEAccountUpdate(c *ctx) (any, *apiError) {
	a, err := c.acmeAccountVar()
	if err != nil {
		return nil, err
	}
	contact := c.str("contact")
	if contact != "" && !checkEmailList(contact) {
		return nil, paramErr1("contact", "value does not look like a valid list of email addresses")
	}
	t := c.s.startTask(c.s.apiNode(), "acmeupdate", a.Name, c.who.authID(), time.Second, []taskLine{{0, "Updating ACME account.."}}, func() string {
		if contact != "" {
			a.Contact = emailList(contact)
		}
		return "OK"
	})
	return t.UPID, nil
}

func handleACMEAccountDelete(c *ctx) (any, *apiError) {
	a, err := c.acmeAccountVar()
	if err != nil {
		return nil, err
	}
	t := c.s.startTask(c.s.apiNode(), "acmedeactivate", a.Name, c.who.authID(), time.Second, []taskLine{{0, "Deactivating ACME account.."}}, func() string {
		delete(c.s.st.acmeAccounts, a.Name)
		return "OK"
	})
	return t.UPID, nil
}

// --- plugins ---

var acmePluginKeys = map[string]bool{"api": true, "data": true, "disable": true, "nodes": true, "validation-delay": true}

func (s *Server) acmePluginDigest() string { return sha(s.st.acmePlugins) }

func (s *Server) acmePlugin(id string) *acmePlugin {
	for _, p := range s.st.acmePlugins {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func (s *Server) acmePluginOut(p *acmePlugin, digest string) map[string]any {
	out := map[string]any{"plugin": p.ID, "type": p.Type, "digest": digest}
	for k, v := range p.Props {
		switch k {
		case "validation-delay", "disable":
			n, _ := strconv.Atoi(v)
			out[k] = n
		default:
			out[k] = v
		}
	}
	if p.Data != "" {
		out["data"] = p.Data
	}
	return out
}

var standalonePlugin = &acmePlugin{ID: "standalone", Type: "standalone"}

func handleACMEPluginList(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	d := c.s.acmePluginDigest()
	out := []map[string]any{c.s.acmePluginOut(standalonePlugin, d)}
	for _, p := range c.s.st.acmePlugins {
		if typ := c.str("type"); typ != "" && typ != p.Type {
			continue
		}
		out = append(out, c.s.acmePluginOut(p, d))
	}
	if c.str("type") == "dns" {
		out = out[1:]
	}
	return out, nil
}

func (c *ctx) acmePluginVar() (*acmePlugin, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	id := c.vars["id"]
	if id == "standalone" {
		return standalonePlugin, nil
	}
	if p := c.s.acmePlugin(id); p != nil {
		return p, nil
	}
	return nil, internalErr("ACME plugin '%s' not defined\n", id)
}

func handleACMEPluginGet(c *ctx) (any, *apiError) {
	p, err := c.acmePluginVar()
	if err != nil {
		return nil, err
	}
	return c.s.acmePluginOut(p, c.s.acmePluginDigest()), nil
}

// acmePluginProps checks and applies the writable keys; standalone plugins take none of the DNS ones.
func (c *ctx) acmePluginProps(p *acmePlugin) *apiError {
	errs := map[string]string{}
	if v, ok := c.params["validation-delay"]; ok {
		if n, err := strconv.Atoi(v); err != nil {
			errs["validation-delay"] = fmt.Sprintf("type check ('integer') failed - got '%s'", v)
		} else if n < 0 || n > 172800 {
			errs["validation-delay"] = "value may not exceed 172800"
		}
	}
	if v, ok := c.params["api"]; ok && acmeAPI(v) == nil {
		errs["api"] = fmt.Sprintf("value '%s' does not have a value in the enumeration", v)
	}
	if v, ok := c.params["data"]; ok {
		if _, err := base64.StdEncoding.DecodeString(v); err != nil {
			errs["data"] = "invalid base64 data"
		}
	}
	if len(errs) > 0 {
		return paramErr(errs)
	}
	if p.Type == "standalone" {
		for _, k := range []string{"api", "data", "validation-delay"} {
			if c.has(k) {
				return internalErr("unexpected property '%s'\n", k)
			}
		}
	}
	for _, k := range splitList(c.str("delete")) {
		if k == "data" {
			p.Data = ""
		}
		delete(p.Props, k)
	}
	for k := range acmePluginKeys {
		v, ok := c.params[k]
		if !ok {
			continue
		}
		if k == "data" {
			b, _ := base64.StdEncoding.DecodeString(v)
			p.Data = string(b)
			continue
		}
		p.Props[k] = v
	}
	return nil
}

func handleACMEPluginCreate(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	id, typ := c.str("id"), c.str("type")
	errs := map[string]string{}
	if id == "" {
		errs["id"] = "property is missing and it is not optional"
	} else if !validConfigID(id) {
		errs["id"] = fmt.Sprintf("invalid format - invalid configuration ID '%s'\n", id)
	}
	if typ == "" {
		errs["type"] = "property is missing and it is not optional"
	} else if typ != "dns" && typ != "standalone" {
		errs["type"] = fmt.Sprintf("value '%s' does not have a value in the enumeration 'dns, standalone'", typ)
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	if id == "standalone" || c.s.acmePlugin(id) != nil {
		return nil, internalErr("ACME plugin ID '%s' already exists\n", id)
	}
	p := &acmePlugin{ID: id, Type: typ, Props: map[string]string{}}
	if err := c.acmePluginProps(p); err != nil {
		return nil, err
	}
	c.s.st.acmePlugins = append(c.s.st.acmePlugins, p)
	return nil, nil
}

func handleACMEPluginUpdate(c *ctx) (any, *apiError) {
	p, err := c.acmePluginVar()
	if err != nil {
		return nil, err
	}
	if d := c.str("digest"); d != "" && d != c.s.acmePluginDigest() {
		return nil, internalErr("detected modified configuration - file changed by other user? Try again.\n")
	}
	if p == standalonePlugin {
		return nil, c.acmePluginProps(&acmePlugin{Type: "standalone", Props: map[string]string{}})
	}
	return nil, c.acmePluginProps(p)
}

func handleACMEPluginDelete(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Modify"); err != nil {
		return nil, err
	}
	id := c.vars["id"]
	for i, p := range c.s.st.acmePlugins {
		if p.ID == id {
			c.s.st.acmePlugins = append(c.s.st.acmePlugins[:i], c.s.st.acmePlugins[i+1:]...)
			break
		}
	}
	return nil, nil
}

// --- challenge schema: a handful of the DNS APIs PVE knows ---

type acmeAPIInfo struct {
	id, name string
	fields   map[string]map[string]any
}

var acmeAPIs = []acmeAPIInfo{
	{"acmedns", "acme-dns", map[string]map[string]any{
		"ACMEDNS_BASE_URL":  {"type": "string", "description": "The API update endpoint"},
		"ACMEDNS_USERNAME":  {"type": "string", "description": "The acme-dns user"},
		"ACMEDNS_PASSWORD":  {"type": "string", "description": "The acme-dns password"},
		"ACMEDNS_SUBDOMAIN": {"type": "string", "description": "The subdomain you got from acme-dns registration"}}},
	{"acmeproxy", "acmeproxy", nil},
	{"ali", "Alibaba Cloud DNS", map[string]map[string]any{
		"Ali_Key":    {"type": "string", "description": "The API Key"},
		"Ali_Secret": {"type": "string", "description": "The API Secret"},
		"Ali_API":    {"type": "string", "description": "The API endpoint", "optional": 1, "default": "https://alidns.aliyuncs.com/"}}},
	{"aws", "Amazon Route53 (AWS)", map[string]map[string]any{
		"AWS_ACCESS_KEY_ID":     {"type": "string", "description": "The AWS access key ID"},
		"AWS_SECRET_ACCESS_KEY": {"type": "string", "description": "The AWS secret access key"}}},
	{"cf", "Cloudflare Managed DNS", map[string]map[string]any{
		"CF_Token":      {"type": "string", "description": "The CloudFlare API token"},
		"CF_Account_ID": {"type": "string", "description": "The CloudFlare account ID", "optional": 1},
		"CF_Zone_ID":    {"type": "string", "description": "The CloudFlare zone ID", "optional": 1}}},
	{"desec", "deSEC.io", map[string]map[string]any{"DEDYN_TOKEN": {"type": "string", "description": "The deSEC.io API token"}}},
	{"hetznercloud", "Hetzner Cloud", map[string]map[string]any{"HETZNER_TOKEN": {"type": "string", "description": "The Hetzner Cloud API token"}}},
	{"nsupdate", "nsupdate (RFC 2136)", map[string]map[string]any{
		"NSUPDATE_SERVER": {"type": "string", "description": "The DNS server"},
		"NSUPDATE_KEY":    {"type": "string", "description": "Path to the TSIG key file"}}},
	{"ovh", "OVH", nil},
}

func acmeAPI(id string) *acmeAPIInfo {
	for i := range acmeAPIs {
		if acmeAPIs[i].id == id {
			return &acmeAPIs[i]
		}
	}
	return nil
}

func handleACMEChallengeSchema(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	list := append([]acmeAPIInfo(nil), acmeAPIs...)
	sort.Slice(list, func(i, j int) bool { return list[i].id < list[j].id })
	for _, a := range list {
		schema := map[string]any{}
		if a.fields != nil {
			schema = map[string]any{"name": a.name, "fields": a.fields}
		}
		out = append(out, map[string]any{"id": a.id, "name": a.name, "type": "dns", "schema": schema})
	}
	return out, nil
}

func (s *Server) acmeRoutes(r *router) {
	r.add("GET", "/cluster/acme", handleACMEIndex)
	r.add("GET", "/cluster/acme/directories", handleACMEDirectories)
	r.add("GET", "/cluster/acme/meta", handleACMEMeta)
	r.add("GET", "/cluster/acme/tos", handleACMETos)
	r.add("GET", "/cluster/acme/challenge-schema", handleACMEChallengeSchema)
	r.add("GET", "/cluster/acme/account", handleACMEAccountList)
	r.add("POST", "/cluster/acme/account", handleACMEAccountCreate)
	r.add("GET", "/cluster/acme/account/{name}", handleACMEAccountGet)
	r.add("PUT", "/cluster/acme/account/{name}", handleACMEAccountUpdate)
	r.add("DELETE", "/cluster/acme/account/{name}", handleACMEAccountDelete)
	r.add("GET", "/cluster/acme/plugins", handleACMEPluginList)
	r.add("POST", "/cluster/acme/plugins", handleACMEPluginCreate)
	r.add("GET", "/cluster/acme/plugins/{id}", handleACMEPluginGet)
	r.add("PUT", "/cluster/acme/plugins/{id}", handleACMEPluginUpdate)
	r.add("DELETE", "/cluster/acme/plugins/{id}", handleACMEPluginDelete)
}

var _ = http.StatusOK

// apiNode is the node that handles API calls in the mock: the first online node.
func (s *Server) apiNode() string {
	for _, n := range s.sortedNodeNames() {
		if s.st.nodeByName[n].Online {
			return n
		}
	}
	return s.sortedNodeNames()[0]
}
