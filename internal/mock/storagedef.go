package mock

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Storage definitions (Datacenter → Storage): create, update, remove, the scans the dialogs use, the
// hyper-converged Ceph pool and file system lists, and the storage plugin registry (9.3). Content
// lists and visible properties follow GET /plugins/storage/plugin on PVE 9.3.1.

type storageKind struct {
	content    []string // supported content
	defContent []string
	required   []string // on create
	fixed      []string // cannot change after create
	shared     bool     // always shared (network storages)
}

var storageKinds = map[string]storageKind{
	"dir":         {content: []string{"backup", "ct-vol", "images", "import", "iso", "none", "rootdir", "snippets", "vm-state", "vm-vol", "vztmpl"}, defContent: []string{"images", "rootdir"}, required: []string{"path"}, fixed: []string{"path", "snapshot-as-volume-chain"}},
	"btrfs":       {content: []string{"backup", "ct-vol", "images", "import", "iso", "none", "rootdir", "snippets", "vm-state", "vm-vol", "vztmpl"}, defContent: []string{"images", "rootdir"}, required: []string{"path"}, fixed: []string{"path"}},
	"nfs":         {content: []string{"backup", "ct-vol", "images", "import", "iso", "rootdir", "snippets", "vm-state", "vm-vol", "vztmpl"}, defContent: []string{"images"}, required: []string{"server", "export"}, fixed: []string{"server", "export", "path", "snapshot-as-volume-chain"}, shared: true},
	"cifs":        {content: []string{"backup", "ct-vol", "images", "import", "iso", "rootdir", "snippets", "vm-state", "vm-vol", "vztmpl"}, defContent: []string{"images"}, required: []string{"server", "share"}, fixed: []string{"server", "share", "path", "snapshot-as-volume-chain"}, shared: true},
	"glusterfs":   {content: []string{"backup", "images", "iso", "snippets", "vztmpl"}, defContent: []string{"images"}, required: []string{"server", "volume"}, fixed: []string{"volume", "path"}, shared: true},
	"cephfs":      {content: []string{"backup", "import", "iso", "snippets", "vztmpl"}, defContent: []string{"backup"}, fixed: []string{"path"}, shared: true},
	"rbd":         {content: []string{"ct-vol", "images", "rootdir", "vm-state", "vm-vol"}, defContent: []string{"images"}, shared: true},
	"lvm":         {content: []string{"ct-vol", "images", "rootdir", "vm-state", "vm-vol"}, defContent: []string{"images"}, required: []string{"vgname"}, fixed: []string{"vgname", "base"}},
	"lvmthin":     {content: []string{"ct-vol", "images", "rootdir", "vm-state", "vm-vol"}, defContent: []string{"images", "rootdir"}, required: []string{"vgname", "thinpool"}, fixed: []string{"vgname", "thinpool"}},
	"zfspool":     {content: []string{"ct-vol", "images", "rootdir", "vm-state", "vm-vol"}, defContent: []string{"images", "rootdir"}, required: []string{"pool"}, fixed: []string{"pool"}},
	"zfs":         {content: []string{"images", "vm-state", "vm-vol"}, defContent: []string{"images"}, required: []string{"portal", "target", "pool", "blocksize", "iscsiprovider"}, fixed: []string{"portal", "target", "pool", "blocksize", "iscsiprovider"}, shared: true},
	"iscsi":       {content: []string{"images", "none", "vm-vol"}, defContent: []string{"images"}, required: []string{"portal", "target"}, fixed: []string{"portal", "target"}, shared: true},
	"iscsidirect": {content: []string{"images", "none", "vm-vol"}, defContent: []string{"images"}, required: []string{"portal", "target"}, fixed: []string{"portal", "target"}, shared: true},
	"pbs":         {content: []string{"backup", "none"}, defContent: []string{"backup"}, required: []string{"server", "datastore", "username"}, fixed: []string{"server", "datastore"}, shared: true},
	"esxi":        {content: []string{"import"}, defContent: []string{"import"}, required: []string{"server", "username", "password"}, fixed: []string{"server"}, shared: true},
	"nvmeof":      {content: []string{"images", "none", "vm-vol"}, defContent: []string{"images"}, required: []string{"portals", "subsysnqn"}, fixed: []string{"subsysnqn"}, shared: true},
	// a third-party plugin, as the 9.3 registry lists it
	"examplefs": {content: []string{"backup", "images", "iso"}, defContent: []string{"images"}, required: []string{"endpoint"}, fixed: []string{"endpoint"}, shared: true},
}

// Keys PVE keeps outside storage.cfg and never returns.
var secretKeys = map[string]bool{"password": true, "keyring": true, "master-pubkey": true}

func (s *Server) kindAvailable(typ string) bool {
	switch typ {
	case "glusterfs":
		return s.major < 9 // dropped in 9.0
	case "nvmeof", "examplefs":
		return s.major >= 9 // 9.3
	}
	_, ok := storageKinds[typ]
	return ok
}

var storageIDRe = regexp.MustCompile(`^[a-z][a-z0-9\-_.]*[a-z0-9]$`)

func (s *Server) defDigest() string {
	ids := make([]string, 0, len(s.st.storages))
	for _, st := range s.st.storages {
		b, _ := json.Marshal(storageConfig(st))
		ids = append(ids, string(b))
	}
	h := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return hex.EncodeToString(h[:20])
}

func checkContent(kind storageKind, content string) *apiError {
	for _, c := range splitList(content) {
		ok := false
		for _, k := range kind.content {
			if k == c {
				ok = true
			}
		}
		if !ok {
			return paramErr1("content", fmt.Sprintf("storage does not support content type '%s'", c))
		}
	}
	return nil
}

// applyStorageParams copies request parameters into a storage definition.
func applyStorageParams(st *storage, c *ctx) {
	for k, v := range c.params {
		switch k {
		case "storage", "type", "digest", "delete":
		case "content":
			st.Content = v
		case "nodes":
			if v == "" {
				st.Nodes = nil
			} else {
				st.Nodes = splitList(v)
			}
		case "disable":
			st.Disabled = v == "1"
		case "shared":
			if !storageKinds[st.Type].shared {
				st.Shared = v == "1"
			}
		default:
			if st.Extra == nil {
				st.Extra = map[string]any{}
			}
			st.Extra[k] = v
		}
	}
}

// fakeKey is an encryption key in the JSON shape PVE hands out once on creation.
func fakeKey(seed string) (string, string) {
	h := sha256.Sum256([]byte("key:" + seed))
	fp := make([]string, 0, 32)
	for _, b := range h {
		fp = append(fp, fmt.Sprintf("%02x", b))
	}
	fingerprint := strings.Join(fp, ":")
	key, _ := json.Marshal(map[string]any{
		"kdf": nil, "created": "2026-11-20T12:00:00+00:00", "modified": "2026-11-20T12:00:00+00:00",
		"data": base64.StdEncoding.EncodeToString(append(h[:], h[:]...)), "fingerprint": fingerprint,
	})
	return string(key), fingerprint
}

// handleStorageCreate: POST /storage.
func handleStorageCreate(c *ctx) (any, *apiError) {
	if err := c.require("/storage", "Datastore.Allocate"); err != nil {
		return nil, err
	}
	id, typ := c.str("storage"), c.str("type")
	if !storageIDRe.MatchString(id) {
		return nil, paramErr1("storage", "invalid format - storage ID '"+id+"' contains illegal characters")
	}
	if !c.s.kindAvailable(typ) {
		return nil, paramErr1("type", "value '"+typ+"' does not have a value in the enumeration")
	}
	if c.s.storageByID(id) != nil {
		return nil, internalErr("create storage failed: storage ID '%s' already defined", id)
	}
	kind := storageKinds[typ]
	missing := map[string]string{}
	for _, k := range kind.required {
		if c.str(k) == "" {
			missing[k] = "property is missing and it is not optional"
		}
	}
	if len(missing) > 0 {
		return nil, paramErr(missing)
	}
	if c.has("content") {
		if err := checkContent(kind, c.str("content")); err != nil {
			return nil, err
		}
	}
	// network storages are checked on creation; '.invalid' hosts never answer
	for _, k := range []string{"server", "portal", "portals", "monhost"} {
		if strings.HasSuffix(c.str(k), ".invalid") {
			return nil, internalErr("create storage failed: storage '%s' is not online", id)
		}
	}
	if typ == "pbs" && c.str("fingerprint") == "" {
		fp := pbsFingerprint(c.str("server"))
		return nil, internalErr("create storage failed: error fetching datastores - fingerprint '%s' not verified, abort!", fp)
	}
	st := &storage{ID: id, Type: typ, Content: strings.Join(kind.defContent, ","), Shared: kind.shared, Total: 1 << 40}
	switch typ {
	case "dir", "btrfs", "lvm", "lvmthin", "zfspool":
		st.Total = 500 << 30
	}
	if typ == "rbd" && c.str("pool") == "" {
		c.params["pool"] = "rbd"
	}
	var out = map[string]any{"storage": id, "type": typ}
	keyParam := c.str("encryption-key")
	delete(c.params, "encryption-key")
	for k := range secretKeys {
		delete(c.params, k)
	}
	applyStorageParams(st, c)
	if typ == "pbs" && keyParam != "" {
		key, fp := keyParam, ""
		if keyParam == "autogen" {
			key, fp = fakeKey(id)
			out["config"] = map[string]any{"encryption-key": key}
		} else {
			var k struct {
				Fingerprint string `json:"fingerprint"`
			}
			if json.Unmarshal([]byte(keyParam), &k) != nil || k.Fingerprint == "" {
				return nil, paramErr1("encryption-key", "unable to parse encryption key")
			}
			fp = k.Fingerprint
		}
		st.Extra["encryption-key"] = fp
	}
	if typ == "cifs" || typ == "nfs" || typ == "cephfs" || typ == "glusterfs" {
		if st.Extra == nil {
			st.Extra = map[string]any{}
		}
		if _, ok := st.Extra["path"]; !ok {
			st.Extra["path"] = "/mnt/pve/" + id
		}
	}
	c.s.st.storages = append(c.s.st.storages, st)
	return out, nil
}

// handleStorageUpdate: PUT /storage/{storage}.
func handleStorageUpdate(c *ctx) (any, *apiError) {
	id := c.vars["storage"]
	if err := c.require("/storage/"+id, "Datastore.Allocate"); err != nil {
		return nil, err
	}
	st := c.s.storageByID(id)
	if st == nil {
		return nil, internalErr("update storage failed: storage '%s' does not exist", id)
	}
	if d := c.str("digest"); d != "" && d != c.s.defDigest() {
		return nil, internalErr("update storage failed: detected modified configuration - file changed by other user? Try again.")
	}
	kind := storageKinds[st.Type]
	// fixed properties are not part of the update schema (PVE 9.3.1)
	for _, k := range kind.fixed {
		if c.has(k) {
			return nil, paramErr1(k, "property is not defined in schema and the schema does not allow additional properties")
		}
	}
	if c.has("content") {
		if err := checkContent(kind, c.str("content")); err != nil {
			return nil, err
		}
	}
	var out map[string]any
	if key := c.str("encryption-key"); key != "" {
		fp := ""
		if key == "autogen" {
			var k string
			k, fp = fakeKey(id + "-new")
			out = map[string]any{"config": map[string]any{"encryption-key": k}}
		} else {
			var k struct {
				Fingerprint string `json:"fingerprint"`
			}
			if json.Unmarshal([]byte(key), &k) != nil || k.Fingerprint == "" {
				return nil, paramErr1("encryption-key", "unable to parse encryption key")
			}
			fp = k.Fingerprint
		}
		delete(c.params, "encryption-key")
		if st.Extra == nil {
			st.Extra = map[string]any{}
		}
		st.Extra["encryption-key"] = fp
	}
	for k := range secretKeys {
		delete(c.params, k)
	}
	for _, k := range splitList(c.str("delete")) {
		for _, f := range kind.fixed {
			if f == k {
				return nil, internalErr("update storage failed: unable to delete required option '%s'", k)
			}
		}
		switch k {
		case "nodes":
			st.Nodes = nil
		case "disable":
			st.Disabled = false
		case "content":
			st.Content = strings.Join(kind.defContent, ",")
		case "shared":
			if !kind.shared {
				st.Shared = false
			}
		default:
			delete(st.Extra, k)
		}
	}
	applyStorageParams(st, c)
	if out == nil {
		return nil, nil
	}
	return out, nil
}

// handleStorageDelete: DELETE /storage/{storage}. Only the definition goes; data stays.
func handleStorageDelete(c *ctx) (any, *apiError) {
	id := c.vars["storage"]
	if err := c.require("/storage", "Datastore.Allocate"); err != nil {
		return nil, err
	}
	for i, st := range c.s.st.storages {
		if st.ID == id {
			c.s.st.storages = append(c.s.st.storages[:i], c.s.st.storages[i+1:]...)
			return nil, nil
		}
	}
	return nil, internalErr("delete storage failed: storage '%s' does not exist", id)
}

func pbsFingerprint(server string) string {
	h := sha256.Sum256([]byte("pbs:" + server))
	fp := make([]string, 0, 32)
	for _, b := range h {
		fp = append(fp, fmt.Sprintf("%02x", b))
	}
	return strings.Join(fp, ":")
}

// --- scans ---

func handleScanIndex(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	m := []string{"cifs", "iscsi", "lvm", "lvmthin", "nfs", "pbs", "zfs"}
	if c.s.major >= 9 {
		m = append(m, "nvmeof")
	} else {
		m = append(m, "glusterfs")
	}
	sort.Strings(m)
	out := []map[string]any{}
	for _, x := range m {
		out = append(out, map[string]any{"method": x})
	}
	return out, nil
}

func scanNode(c *ctx) *apiError {
	if _, err := c.node(); err != nil {
		return err
	}
	return c.require("/storage", "Datastore.Allocate")
}

func handleScanNFS(c *ctx) (any, *apiError) {
	if err := scanNode(c); err != nil {
		return nil, err
	}
	srv := c.str("server")
	if strings.HasSuffix(srv, ".invalid") {
		return nil, internalErr("command '/sbin/showmount --no-headers --exports %s' failed: exit code 1", srv)
	}
	return []map[string]any{
		{"path": "/mnt/tank/pve", "options": "10.10.0.0/24"},
		{"path": "/mnt/tank/iso", "options": "*"},
	}, nil
}

func handleScanCIFS(c *ctx) (any, *apiError) {
	if err := scanNode(c); err != nil {
		return nil, err
	}
	srv := c.str("server")
	if strings.HasSuffix(srv, ".invalid") {
		return nil, internalErr("Connection to %s failed (Error NT_STATUS_UNSUCCESSFUL)", srv)
	}
	if c.str("username") != "" && c.str("password") != "secret" {
		return nil, internalErr("session setup failed: NT_STATUS_LOGON_FAILURE")
	}
	return []map[string]any{
		{"share": "backup", "description": "PVE backups"},
		{"share": "media", "description": ""},
	}, nil
}

func handleScanISCSI(c *ctx) (any, *apiError) {
	if err := scanNode(c); err != nil {
		return nil, err
	}
	p := c.str("portal")
	if strings.HasSuffix(strings.Split(p, ":")[0], ".invalid") {
		return nil, internalErr("no portal of the target answered: %s", p)
	}
	host := strings.Split(p, ":")[0]
	return []map[string]any{
		{"target": "iqn.2026-01.lab.example:storage.lun1", "portal": host + ":3260"},
		{"target": "iqn.2026-01.lab.example:storage.lun2", "portal": host + ":3260"},
	}, nil
}

func handleScanLVM(c *ctx) (any, *apiError) {
	if err := scanNode(c); err != nil {
		return nil, err
	}
	return []map[string]any{
		{"vg": "pve", "size": int64(1800) << 30, "free": int64(16) << 30, "lvcount": 5},
		{"vg": "vmdata", "size": int64(4) << 40, "free": int64(4) << 40, "lvcount": 0},
	}, nil
}

func handleScanLVMThin(c *ctx) (any, *apiError) {
	if err := scanNode(c); err != nil {
		return nil, err
	}
	switch c.str("vg") {
	case "pve":
		return []map[string]any{{"lv": "data"}}, nil
	case "vmdata":
		return []map[string]any{}, nil
	}
	return nil, internalErr("command '/sbin/lvs … %s' failed: exit code 5", c.str("vg"))
}

func handleScanZFS(c *ctx) (any, *apiError) {
	if err := scanNode(c); err != nil {
		return nil, err
	}
	return []map[string]any{
		{"pool": "rpool", "size": int64(1800) << 30, "free": int64(1700) << 30},
		{"pool": "rpool/data", "size": int64(1800) << 30, "free": int64(1700) << 30},
		{"pool": "tank", "size": int64(8) << 40, "free": int64(6) << 40},
	}, nil
}

func handleScanPBS(c *ctx) (any, *apiError) {
	if err := scanNode(c); err != nil {
		return nil, err
	}
	srv := c.str("server")
	if strings.HasSuffix(srv, ".invalid") {
		return nil, internalErr("error fetching datastores - error trying to connect: dns error: failed to lookup address information")
	}
	if fp := c.str("fingerprint"); fp == "" || !strings.EqualFold(fp, pbsFingerprint(srv)) {
		return nil, internalErr("error fetching datastores - fingerprint '%s' not verified, abort!", pbsFingerprint(srv))
	}
	if c.str("password") != "secret" {
		return nil, internalErr("error fetching datastores - permission check failed.")
	}
	return []map[string]any{
		{"store": "store1", "comment": "Daily backups"},
		{"store": "offsite"},
	}, nil
}

func handleScanNVMeoF(c *ctx) (any, *apiError) {
	if err := scanNode(c); err != nil {
		return nil, err
	}
	p := c.str("portal")
	if strings.Contains(p, ".invalid") {
		return nil, internalErr("discovery on %s failed", p)
	}
	host := strings.Split(p, ":")[0]
	return []map[string]any{
		{"subsysnqn": "nqn.2026-01.lab.example:nvme.array1", "portals": host + ":4420"},
	}, nil
}

func handleScanGluster(c *ctx) (any, *apiError) {
	if c.s.major >= 9 {
		return nil, notImplemented("GET", c.path)
	}
	if err := scanNode(c); err != nil {
		return nil, err
	}
	return []map[string]any{{"volname": "gv0"}, {"volname": "gv-backup"}}, nil
}

// --- hyper-converged Ceph ---

func (s *Server) hasCeph() bool {
	for _, st := range s.st.storages {
		if st.Type == "rbd" || st.Type == "cephfs" {
			return true
		}
	}
	return false
}

// --- plugin registry (9.3) ---

func pluginEntry(typ string) map[string]any {
	k := storageKinds[typ]
	origin := "builtin"
	schema := map[string]any{
		"content": map[string]any{"type": "string", "optional": 1, "title": "Content", "x-hidden": 0, "x-advanced": 0},
		"nodes":   map[string]any{"type": "string", "optional": 1, "title": "Nodes", "x-hidden": 0, "x-advanced": 0},
		"disable": map[string]any{"type": "boolean", "optional": 1, "title": "Disable", "x-hidden": 0, "x-advanced": 0},
	}
	if typ == "examplefs" {
		origin = "external"
		schema["endpoint"] = map[string]any{"type": "string", "optional": 0, "title": "Endpoint", "description": "URL of the storage service.", "x-hidden": 0, "x-advanced": 0}
		schema["token"] = map[string]any{"type": "string", "optional": 1, "title": "Access Token", "sensitive": 1, "x-hidden": 0, "x-advanced": 0}
		schema["chunk-size"] = map[string]any{"type": "integer", "optional": 1, "minimum": 1, "maximum": 64, "default": 4, "title": "Chunk Size (MiB)", "x-hidden": 0, "x-advanced": 1}
		schema["compression"] = map[string]any{"type": "string", "optional": 1, "enum": []string{"none", "lz4", "zstd"}, "default": "lz4", "title": "Compression", "x-hidden": 0, "x-advanced": 1}
		schema["verify-tls"] = map[string]any{"type": "boolean", "optional": 1, "default": 1, "title": "Verify TLS", "x-hidden": 0, "x-advanced": 0}
	}
	return map[string]any{
		"type": typ, "origin": origin, "schema": schema,
		"content": map[string]any{"supported": k.content, "default": k.defContent},
	}
}

func handlePluginList(c *ctx) (any, *apiError) {
	out := []map[string]any{}
	keys := make([]string, 0, len(storageKinds))
	for k := range storageKinds {
		if c.s.kindAvailable(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, pluginEntry(k))
	}
	return out, nil
}

func handlePluginGet(c *ctx) (any, *apiError) {
	t := c.vars["type"]
	if !c.s.kindAvailable(t) {
		return nil, internalErr("unknown storage type '%s'", t)
	}
	return pluginEntry(t), nil
}
