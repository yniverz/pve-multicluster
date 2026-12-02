package mock

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Storage content: upload, download from a URL, the appliance template catalogue, OCI pulls,
// removing volumes and volume attributes. Messages and task logs follow what PVE 9.3.1 returns.

// upload is the file part of a multipart request, read as a stream (never held in memory).
type upload struct {
	Name string
	Size int64
	Sums map[string]string // algorithm → hex digest
}

var checksumAlgos = []string{"md5", "sha1", "sha224", "sha256", "sha384", "sha512"}

func newHashes() map[string]hash.Hash {
	return map[string]hash.Hash{
		"md5": md5.New(), "sha1": sha1.New(), "sha224": sha256.New224(), "sha256": sha256.New(),
		"sha384": sha512.New384(), "sha512": sha512.New(),
	}
}

// readMultipart reads form fields into params and streams the file part through the hashes.
func readMultipart(mr *multipart.Reader, params map[string]string) (*upload, *apiError) {
	var up *upload
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return up, nil
		}
		if err != nil {
			return nil, errf(http.StatusBadRequest, "malformed multipart body")
		}
		if part.FileName() == "" {
			b, err := io.ReadAll(io.LimitReader(part, 64<<10))
			if err != nil {
				return nil, errf(http.StatusBadRequest, "unable to read request body")
			}
			params[part.FormName()] = string(b)
			continue
		}
		hs := newHashes()
		ws := make([]io.Writer, 0, len(hs))
		for _, h := range hs {
			ws = append(ws, h)
		}
		n, err := io.Copy(io.MultiWriter(ws...), part)
		if err != nil {
			return nil, errf(http.StatusBadRequest, "unable to read request body")
		}
		up = &upload{Name: part.FileName(), Size: n, Sums: map[string]string{}}
		for k, h := range hs {
			up.Sums[k] = hex.EncodeToString(h.Sum(nil))
		}
		params[part.FormName()] = part.FileName()
	}
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_.\-]`)

// normalizeName replaces characters PVE does not keep in file names.
func normalizeName(n string) string { return unsafeName.ReplaceAllString(n, "_") }

// templateFormat returns the format PVE reports for a file name of a content type, or "" when the
// extension is not allowed there.
func (s *Server) templateFormat(content, name string) string {
	l := strings.ToLower(name)
	switch content {
	case "iso":
		if strings.HasSuffix(l, ".iso") || strings.HasSuffix(l, ".img") {
			return "iso"
		}
	case "vztmpl":
		for _, e := range []struct{ ext, f string }{{".tar.gz", "tgz"}, {".tgz", "tgz"}, {".tar.xz", "txz"}, {".tar.zst", "tzst"}} {
			if strings.HasSuffix(l, e.ext) {
				return e.f
			}
		}
		if s.major >= 9 && strings.HasSuffix(l, ".tar") {
			return "tar" // OCI image archives (9.1+)
		}
	case "import":
		for _, e := range []string{"ova", "ovf", "qcow2", "raw", "vmdk", "img"} {
			if strings.HasSuffix(l, "."+e) {
				return e
			}
		}
	}
	return ""
}

func badExtension(content string) *apiError {
	if content == "import" {
		return paramErr1("filename", "invalid filename or wrong extension")
	}
	return paramErr1("filename", "wrong file extension")
}

// templateTarget checks that a file of content type can be stored on st and returns its volume ID
// and path on the node.
func (s *Server) templateTarget(st *storage, content, name string) (string, string, *apiError) {
	switch st.Type {
	case "dir", "nfs", "cifs", "cephfs", "btrfs", "glusterfs":
	default:
		return "", "", internalErr("can't upload to storage type '%s'", st.Type)
	}
	if !contentHas(st.Content, content) {
		return "", "", internalErr("storage '%s' does not support '%s' content", st.ID, content)
	}
	base, _ := st.Extra["path"].(string)
	if base == "" {
		base = "/mnt/pve/" + st.ID
	}
	sub := map[string]string{"iso": "template/iso", "vztmpl": "template/cache", "import": "import"}[content]
	return st.ID + ":" + content + "/" + name, base + "/" + sub + "/" + name, nil
}

// addTemplateFile stores (or replaces) a file volume on st.
func (s *Server) addTemplateFile(st *storage, nodeName, volid, content, format string, size int64) {
	s.deleteVolume(volid)
	v := &volume{VolID: volid, Storage: st.ID, Format: format, Size: size, Content: content, CTime: s.clock.Now().Unix()}
	if !st.Shared {
		v.Node = nodeName
	}
	s.st.volumes = append(s.st.volumes, v)
}

func tmpName(seed string) string {
	h := md5.Sum([]byte(seed))
	return "/var/tmp/pveupload-" + hex.EncodeToString(h[:])
}

func checksumParams(c *ctx) (string, string, *apiError) {
	algo, sum := c.str("checksum-algorithm"), strings.ToLower(strings.TrimSpace(c.str("checksum")))
	if (algo == "") != (sum == "") {
		if algo == "" {
			return "", "", paramErr1("checksum-algorithm", "'checksum-algorithm' is required when 'checksum' is set")
		}
		return "", "", paramErr1("checksum", "'checksum' is required when 'checksum-algorithm' is set")
	}
	return algo, sum, nil
}

// handleUpload: POST /nodes/{node}/storage/{storage}/upload (multipart, file part "filename").
func handleUpload(c *ctx) (any, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	if err := c.require("/storage/"+st.ID, "Datastore.AllocateTemplate"); err != nil {
		return nil, err
	}
	if c.upload == nil {
		return nil, paramErr1("filename", "property is missing and it is not optional")
	}
	content := c.str("content")
	name := normalizeName(path.Base(c.upload.Name))
	format := c.s.templateFormat(content, name)
	if format == "" {
		return nil, badExtension(content)
	}
	volid, target, err := c.s.templateTarget(st, content, name)
	if err != nil {
		return nil, err
	}
	algo, sum, err := checksumParams(c)
	if err != nil {
		return nil, err
	}
	up := *c.upload
	tmp := tmpName(volid + strconv.FormatInt(c.s.clock.Now().UnixNano(), 10))
	lines := []taskLine{{0, "starting file import from: " + tmp}}
	if algo != "" {
		got := up.Sums[algo]
		if got != sum {
			lines = append(lines, taskLine{0, "calculating checksum..."})
			msg := fmt.Sprintf("checksum mismatch: got '%s' != expect '%s'", got, sum)
			return c.s.startTask(n.Name, "imgcopy", "", c.who.UserID, 2*time.Second, lines, func() string { return msg }).UPID, nil
		}
		lines = append(lines, taskLine{0, "calculating checksum...OK, checksum verified"})
	}
	lines = append(lines,
		taskLine{0, "target node: " + n.Name},
		taskLine{0, "target file: " + target},
		taskLine{0, fmt.Sprintf("file size is: %d", up.Size)},
		taskLine{0, "command: cp -- " + tmp + " " + target},
		taskLine{time.Second, "finished file import successfully"},
	)
	s := c.s
	return s.startTask(n.Name, "imgcopy", "", c.who.UserID, 2*time.Second, lines, func() string {
		s.addTemplateFile(st, n.Name, volid, content, format, up.Size)
		return "OK"
	}).UPID, nil
}

// fakeDownload is what a URL "serves" in the mock: a size and content derived from the URL, so
// tests can compute the checksum (sha256 of the URL string, and so on).
func fakeDownload(u string) (int64, map[string]string) {
	hs := newHashes()
	sums := map[string]string{}
	for k, h := range hs {
		h.Write([]byte(u))
		sums[k] = hex.EncodeToString(h.Sum(nil))
	}
	b := md5.Sum([]byte(u))
	return 48<<20 + int64(b[0])<<20 + int64(b[1])<<12, sums
}

func canAccessNetwork(c *ctx, nodeName string) bool {
	return c.s.canAll(c.who, "/", "Sys.Audit", "Sys.Modify") || c.s.canAll(c.who, "/nodes/"+nodeName, "Sys.AccessNetwork")
}

func unreachableHost(u *url.URL) bool {
	return strings.HasSuffix(u.Hostname(), ".invalid") || u.Hostname() == ""
}

// handleQueryURLMetadata: GET /nodes/{node}/query-url-metadata.
func handleQueryURLMetadata(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if !canAccessNetwork(c, n.Name) {
		return nil, permErr("/nodes/"+n.Name, "Sys.AccessNetwork")
	}
	raw := c.str("url")
	u, perr := url.Parse(raw)
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, paramErr1("url", "invalid URL")
	}
	if unreachableHost(u) {
		port := u.Port()
		if port == "" {
			port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
		}
		return nil, internalErr("invalid server response: '500 Can't connect to %s:%s (Name or service not known)'", u.Hostname(), port)
	}
	file := path.Base(u.Path)
	if u.Path == "" || strings.HasSuffix(u.Path, "/") {
		return map[string]any{"mimetype": "text/html"}, nil
	}
	size, _ := fakeDownload(raw)
	return map[string]any{"filename": file, "size": size, "mimetype": "application/octet-stream"}, nil
}

var decompressors = map[string]bool{"gz": true, "lzo": true, "zst": true, "bz2": true}

// handleDownloadURL: POST /nodes/{node}/storage/{storage}/download-url.
func handleDownloadURL(c *ctx) (any, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	if err := c.require("/storage/"+st.ID, "Datastore.AllocateTemplate"); err != nil {
		return nil, err
	}
	if !canAccessNetwork(c, n.Name) {
		return nil, permErr("/nodes/"+n.Name, "Sys.AccessNetwork")
	}
	content := c.str("content")
	name := normalizeName(c.str("filename"))
	format := c.s.templateFormat(content, name)
	if format == "" {
		return nil, badExtension(content)
	}
	volid, target, err := c.s.templateTarget(st, content, name)
	if err != nil {
		return nil, err
	}
	algo, sum, err := checksumParams(c)
	if err != nil {
		return nil, err
	}
	raw := c.str("url")
	u, perr := url.Parse(raw)
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, paramErr1("url", "invalid URL")
	}
	user := c.who.UserID
	comp := c.str("compression")
	if comp != "" && content != "iso" {
		return c.s.failTask(n.Name, "download", name, user, time.Second, "decompression not supported for "+content).UPID, nil
	}
	if comp != "" && !decompressors[comp] {
		return c.s.failTask(n.Name, "download", name, user, time.Second, "no decompression method found").UPID, nil
	}
	lines := []taskLine{
		{0, "downloading " + raw + " to " + target},
		{0, "--" + c.s.clock.Now().UTC().Format("2006-01-02 15:04:05") + "--  " + raw},
	}
	if unreachableHost(u) {
		lines = append(lines, taskLine{0, fmt.Sprintf("Resolving %s (%s)... failed: Name or service not known.", u.Hostname(), u.Hostname())})
		msg := fmt.Sprintf("download failed: wget: unable to resolve host address '%s'", u.Hostname())
		return c.s.startTask(n.Name, "download", name, user, time.Second, lines, func() string { return msg }).UPID, nil
	}
	size, sums := fakeDownload(raw)
	lines = append(lines, taskLine{time.Second, fmt.Sprintf("Length: %d, saved to '%s.tmp'", size, target)}, taskLine{2 * time.Second, "download of '" + raw + "' finished"})
	if algo != "" {
		if sums[algo] != sum {
			msg := fmt.Sprintf("checksum mismatch: got '%s' != expect '%s'", sums[algo], sum)
			lines = append(lines, taskLine{2 * time.Second, "calculating checksum..."})
			return c.s.startTask(n.Name, "download", name, user, 3*time.Second, lines, func() string { return msg }).UPID, nil
		}
		lines = append(lines, taskLine{2 * time.Second, "calculating checksum...OK, checksum verified"})
	}
	if comp != "" {
		lines = append(lines, taskLine{2 * time.Second, "decompressing " + target + "." + comp + " to " + target})
	}
	s := c.s
	return s.startTask(n.Name, "download", name, user, 3*time.Second, lines, func() string {
		s.addTemplateFile(st, n.Name, volid, content, format, size)
		return "OK"
	}).UPID, nil
}

// aplTemplates is the mock's appliance catalogue (made-up versions and checksums).
var aplTemplates = []map[string]any{
	{"section": "system", "package": "alpine-3.22-default", "version": "20250617", "os": "alpine",
		"template": "alpine-3.22-default_20250617_amd64.tar.xz", "headline": "Alpine Linux 3.22 (standard)",
		"description": "Alpine Linux 3.22 (standard)\n A small, security oriented Linux distribution.", "type": "lxc"},
	{"section": "system", "package": "debian-13-standard", "version": "13.1-2", "os": "debian-13",
		"template": "debian-13-standard_13.1-2_amd64.tar.zst", "headline": "Debian 13 Trixie (standard)",
		"description": "Debian 13 Trixie (standard)\n A small Debian Trixie system including all standard packages.", "type": "lxc"},
	{"section": "system", "package": "ubuntu-24.04-standard", "version": "24.04-2", "os": "ubuntu-24.04",
		"template": "ubuntu-24.04-standard_24.04-2_amd64.tar.zst", "headline": "Ubuntu 24.04 Noble (standard)",
		"description": "Ubuntu 24.04 Noble (standard)\n A small Ubuntu 24.04 system including all standard packages.", "type": "lxc"},
	{"section": "system", "package": "rockylinux-9-default", "version": "20240912", "os": "rockylinux",
		"template": "rockylinux-9-default_20240912_amd64.tar.xz", "headline": "Rocky Linux 9 (default)",
		"description": "Rocky Linux 9 (default)", "type": "lxc"},
	{"section": "turnkeylinux", "package": "turnkey-wordpress", "version": "19.0.5", "os": "debian-13",
		"template": "debian-13-turnkey-wordpress_19.0.5_amd64.tar.gz", "headline": "TurnKey WordPress",
		"description": "TurnKey WordPress - Blog Publishing Platform", "type": "lxc",
		"infopage": "https://www.turnkeylinux.org/wordpress", "manageurl": "http://__IPADDRESS__/"},
	{"section": "turnkeylinux", "package": "turnkey-nextcloud", "version": "19.0.5", "os": "debian-13",
		"template": "debian-13-turnkey-nextcloud_19.0.5_amd64.tar.gz", "headline": "TurnKey Nextcloud",
		"description": "TurnKey Nextcloud - Share and Sync Files", "type": "lxc",
		"infopage": "https://www.turnkeylinux.org/nextcloud", "manageurl": "https://__IPADDRESS__/"},
}

func aplEntry(t map[string]any) map[string]any {
	m := map[string]any{"architecture": "amd64", "source": "https://releases.example.org/pve"}
	for k, v := range t {
		m[k] = v
	}
	h := sha512.Sum512([]byte(t["template"].(string)))
	m["sha512sum"] = hex.EncodeToString(h[:])
	m["location"] = "https://mirror.example.org/images/" + t["template"].(string)
	return m
}

// handleAplinfo: GET /nodes/{node}/aplinfo.
func handleAplinfo(c *ctx) (any, *apiError) {
	if _, err := c.node(); err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(aplTemplates))
	for _, t := range aplTemplates {
		out = append(out, aplEntry(t))
	}
	return out, nil
}

// handleAplDownload: POST /nodes/{node}/aplinfo (template, storage).
func handleAplDownload(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	id := c.str("storage")
	if err := c.require("/storage/"+id, "Datastore.AllocateTemplate"); err != nil {
		return nil, err
	}
	st := c.s.storageByID(id)
	if st == nil || !st.onNode(n.Name) {
		return nil, internalErr("storage '%s' does not exist", id)
	}
	name := c.str("template")
	var tpl map[string]any
	for _, t := range aplTemplates {
		if t["template"] == name {
			tpl = aplEntry(t)
		}
	}
	if tpl == nil {
		return nil, internalErr("no such template")
	}
	volid, target, aerr := c.s.templateTarget(st, "vztmpl", name)
	if aerr != nil {
		return nil, aerr
	}
	loc := tpl["location"].(string)
	lines := []taskLine{
		{0, "downloading " + loc + " to " + target},
		{time.Second, "download of '" + loc + "' finished"},
		{2 * time.Second, "calculating checksum...OK, checksum verified"},
	}
	s := c.s
	b := md5.Sum([]byte(name))
	size := 100<<20 + int64(b[0])<<20
	return s.startTask(n.Name, "download", name, c.who.UserID, 3*time.Second, lines, func() string {
		s.addTemplateFile(st, n.Name, volid, "vztmpl", s.templateFormat("vztmpl", name), size)
		return "OK"
	}).UPID, nil
}

// handleOCITags: GET /nodes/{node}/query-oci-repo-tags (9.1+).
func handleOCITags(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.AccessNetwork"); err != nil {
		return nil, err
	}
	ref := c.str("reference")
	if strings.Contains(ref, "nonexistent") || strings.Contains(ref, ":") && !strings.Contains(strings.SplitN(ref, "/", 2)[0], ".") {
		return nil, internalErr("command 'skopeo list-tags docker://%s' failed: exit code 1", ref)
	}
	return []string{"3", "3.21", "3.22", "3.22.1", "edge", "latest"}, nil
}

// ociFileName derives the stored archive name from an image reference (docker.io/library/alpine:3.20
// → alpine_3.20.tar), as PVE 9.3.1 names it.
func ociFileName(ref string) string {
	name, tag := ref, "latest"
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		name, tag = ref[:i], ref[i+1:]
	}
	if i := strings.Index(name, "@"); i >= 0 {
		name = name[:i]
	}
	return normalizeName(path.Base(name) + "_" + tag + ".tar")
}

// handleOCIPull: POST /nodes/{node}/storage/{storage}/oci-registry-pull (9.1+).
func handleOCIPull(c *ctx) (any, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	if err := c.require("/storage/"+st.ID, "Datastore.AllocateTemplate"); err != nil {
		return nil, err
	}
	if err := c.require("/nodes/"+n.Name, "Sys.AccessNetwork"); err != nil {
		return nil, err
	}
	ref := c.str("reference")
	name := ociFileName(ref)
	if f := c.str("filename"); f != "" {
		name = normalizeName(f)
		if !strings.HasSuffix(name, ".tar") {
			name += ".tar"
		}
	}
	volid, _, aerr := c.s.templateTarget(st, "vztmpl", name)
	if aerr != nil {
		return nil, aerr
	}
	user := c.who.UserID
	if strings.Contains(ref, "nonexistent") {
		return c.s.failTask(n.Name, "ociregistrypull", name, user, time.Second,
			fmt.Sprintf("command 'skopeo copy docker://%s oci-archive:%s' failed: exit code 1", ref, name)).UPID, nil
	}
	h := sha256.Sum256([]byte(ref))
	lines := []taskLine{
		{0, "Getting image source signatures"},
		{time.Second, "Copying blob sha256:" + hex.EncodeToString(h[:])},
		{time.Second, "Copying config sha256:" + hex.EncodeToString(h[:])[:32] + hex.EncodeToString(h[:])[32:]},
		{2 * time.Second, "Writing manifest to image destination"},
	}
	s := c.s
	size := 3<<20 + int64(h[0])<<12
	return s.startTask(n.Name, "ociregistrypull", name, user, 2*time.Second, lines, func() string {
		s.addTemplateFile(st, n.Name, volid, "vztmpl", "tar", size)
		return "OK"
	}).UPID, nil
}

// contentVolume finds a volume on the storage the path names, as seen from the node.
func (c *ctx) contentVolume() (*node, *storage, *volume, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, nil, nil, err
	}
	id := c.vars["volume"]
	if !strings.Contains(id, ":") {
		id = st.ID + ":" + id
	}
	for _, v := range c.s.volumesOn(st, n.Name) {
		if v.VolID == id {
			return n, st, v, nil
		}
	}
	return nil, nil, nil, internalErr("no such volume '%s'", id)
}

func volumePath(st *storage, v *volume) string {
	base, _ := st.Extra["path"].(string)
	if base == "" {
		base = "/mnt/pve/" + st.ID
	}
	rest := strings.TrimPrefix(v.VolID, st.ID+":")
	switch v.Content {
	case "iso":
		return base + "/template/iso/" + strings.TrimPrefix(rest, "iso/")
	case "vztmpl":
		return base + "/template/cache/" + strings.TrimPrefix(rest, "vztmpl/")
	case "backup":
		return base + "/dump/" + strings.TrimPrefix(rest, "backup/")
	case "snippets":
		return base + "/snippets/" + strings.TrimPrefix(rest, "snippets/")
	case "import":
		return base + "/import/" + strings.TrimPrefix(rest, "import/")
	}
	switch st.Type {
	case "rbd":
		return "rbd:" + st.ID + "/" + rest
	case "zfspool":
		return "/dev/zvol/" + fmt.Sprint(st.Extra["pool"]) + "/" + rest
	case "lvmthin", "lvm":
		return "/dev/" + fmt.Sprint(st.Extra["vgname"]) + "/" + rest
	}
	return base + "/images/" + strconv.Itoa(v.VMID) + "/" + rest
}

// handleVolumeGet: GET /nodes/{node}/storage/{storage}/content/{volume}.
func handleVolumeGet(c *ctx) (any, *apiError) {
	_, st, v, err := c.contentVolume()
	if err != nil {
		return nil, err
	}
	if v.VMID != 0 {
		if !c.s.canAny(c.who, "/vms/"+strconv.Itoa(v.VMID), "VM.Audit") && !c.s.canAll(c.who, "/storage/"+st.ID, "Datastore.Allocate") {
			return nil, permErr("/vms/"+strconv.Itoa(v.VMID), "VM.Audit")
		}
	}
	m := map[string]any{"size": v.Size, "used": v.Used, "format": v.Format, "path": volumePath(st, v)}
	if v.Content == "backup" {
		m["notes"] = v.Notes
		m["protected"] = boolInt(v.Protect)
	}
	return m, nil
}

// handleVolumePut: PUT /nodes/{node}/storage/{storage}/content/{volume} (notes, protected).
func handleVolumePut(c *ctx) (any, *apiError) {
	_, st, v, err := c.contentVolume()
	if err != nil {
		return nil, err
	}
	if v.VMID != 0 {
		if !c.s.canAny(c.who, "/vms/"+strconv.Itoa(v.VMID), "VM.Backup") && !c.s.canAll(c.who, "/storage/"+st.ID, "Datastore.Allocate") {
			return nil, permErr("/vms/"+strconv.Itoa(v.VMID), "VM.Backup")
		}
	} else if err := c.require("/storage/"+st.ID, "Datastore.Allocate"); err != nil {
		return nil, err
	}
	if c.has("protected") {
		if v.Content != "backup" {
			return nil, internalErr("protection is not supported for content type '%s'", v.Content)
		}
		p, perr := c.boolParam("protected")
		if perr != nil {
			return nil, perr
		}
		v.Protect = p
	}
	if c.has("notes") {
		if v.Content != "backup" {
			return nil, internalErr("notes are not supported for content type '%s'", v.Content)
		}
		v.Notes = c.str("notes")
	}
	return nil, nil
}

// handleVolumeDelete: DELETE /nodes/{node}/storage/{storage}/content/{volume}. Like PVE, this
// removes a volume even when a guest still references it; the UI has to guard against that.
func handleVolumeDelete(c *ctx) (any, *apiError) {
	n, st, v, err := c.contentVolume()
	if err != nil {
		return nil, err
	}
	if v.Content == "backup" && v.VMID != 0 && c.s.canAll(c.who, "/vms/"+strconv.Itoa(v.VMID), "VM.Backup") &&
		c.s.canAll(c.who, "/storage/"+st.ID, "Datastore.AllocateSpace") {
		// allowed: backup owner with space allocation
	} else if err := c.require("/storage/"+st.ID, "Datastore.Allocate"); err != nil {
		return nil, err
	}
	id := st.ID
	if v.VMID != 0 && (v.Content == "images" || v.Content == "rootdir") {
		id = strconv.Itoa(v.VMID) + "@" + st.ID
	}
	s := c.s
	volid := v.VolID
	lines := []taskLine{{0, "Removed volume '" + volid + "'"}}
	if v.Content != "images" && v.Content != "rootdir" {
		lines = nil
	}
	if v.Protect {
		// PVE 9.3.1 starts the task and fails it
		rest := strings.TrimPrefix(volid, st.ID+":")
		return s.failTask(n.Name, "imgdel", id, c.who.authID(), 300*time.Millisecond,
			fmt.Sprintf("cannot remove protected volume '%s' on '%s'", rest, st.ID)).UPID, nil
	}
	return s.startTask(n.Name, "imgdel", id, c.who.UserID, time.Second, lines, func() string {
		s.deleteVolume(volid)
		return "OK"
	}).UPID, nil
}

// handleVolumeAlloc: POST /nodes/{node}/storage/{storage}/content (vmid, filename, size, format).
// Sizes without a suffix are in KiB, as the schema says.
func handleVolumeAlloc(c *ctx) (any, *apiError) {
	n, st, err := c.nodeStorage()
	if err != nil {
		return nil, err
	}
	if err := c.require("/storage/"+st.ID, "Datastore.AllocateSpace"); err != nil {
		return nil, err
	}
	vmid, err := c.intParam("vmid", 0)
	if err != nil {
		return nil, err
	}
	name := c.str("filename")
	m := volNameRe.FindStringSubmatch(name)
	if m == nil || m[1] != strconv.Itoa(vmid) {
		return nil, internalErr("illegal name '%s' - should be 'vm-%d-*'", name, vmid)
	}
	sz := c.str("size")
	if sz != "" && sz[len(sz)-1] >= '0' && sz[len(sz)-1] <= '9' {
		sz += "K"
	}
	size := parseSize(sz)
	if size <= 0 {
		return nil, paramErr1("size", "invalid size")
	}
	content := "images"
	if strings.HasPrefix(name, "subvol-") {
		content = "rootdir"
	}
	if !contentHas(st.Content, content) {
		return nil, internalErr("storage '%s' does not support '%s' content", st.ID, content)
	}
	volid := st.ID + ":" + name
	if c.s.findVolume(volid) != nil {
		return nil, internalErr("volume '%s' already exists", volid)
	}
	format := c.str("format")
	if format == "" {
		format = "raw"
	}
	v := &volume{VolID: volid, Storage: st.ID, Format: format, Size: size, VMID: vmid, Content: content, CTime: c.s.clock.Now().Unix()}
	if !st.Shared {
		v.Node = n.Name
	}
	c.s.st.volumes = append(c.s.st.volumes, v)
	return volid, nil
}
