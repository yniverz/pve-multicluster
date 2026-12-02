package mock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// upload sends a multipart upload with the file part last, as browsers and the stock UI do.
func (e *testEnv) upload(a *auth, node, store string, fields map[string]string, name string, data []byte) resp {
	e.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("filename", name)
	_, _ = fw.Write(data)
	_ = mw.Close()
	req, _ := http.NewRequest("POST", e.hs.URL+"/api2/json/nodes/"+node+"/storage/"+store+"/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "PVEAuthCookie", Value: url.QueryEscape(a.ticket)})
	req.Header.Set("CSRFPreventionToken", a.csrf)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := resp{code: res.StatusCode, status: res.Status, raw: string(raw)}
	_ = json.Unmarshal(raw, &r.body)
	return r
}

// finish advances the clock past a task and returns its exit status and log.
func (e *testEnv) finish(a *auth, upid string) (string, []string) {
	e.t.Helper()
	e.clock.Advance(5 * time.Second)
	_, exit := e.taskStatus(a, upid)
	return exit, e.taskLogLines(a, upid)
}

func (e *testEnv) volids(a *auth, node, store, content string) []string {
	e.t.Helper()
	var out []string
	for _, v := range e.mustOK(e.do("GET", "/nodes/"+node+"/storage/"+store+"/content", a, url.Values{"content": {content}})).dataList(e.t) {
		out = append(out, v["volid"].(string))
	}
	return out
}

func TestUpload(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	data := bytes.Repeat([]byte{0}, 4096)
	sum := sha256.Sum256(data)

	// wrong checksum: the task fails with PVE's message, nothing is stored
	r := e.mustOK(e.upload(root, "pve1", "local", map[string]string{"content": "iso", "checksum-algorithm": "sha256", "checksum": "deadbeef"}, "t.iso", data))
	exit, log := e.finish(root, r.data().(string))
	if !strings.HasPrefix(exit, "checksum mismatch: got '"+hex.EncodeToString(sum[:])) {
		t.Fatalf("exit %q", exit)
	}
	if !strings.HasPrefix(log[0], "starting file import from: /var/tmp/pveupload-") {
		t.Fatalf("log %v", log)
	}
	// right checksum, file name normalized
	r = e.mustOK(e.upload(root, "pve1", "local", map[string]string{"content": "iso", "checksum-algorithm": "sha256", "checksum": hex.EncodeToString(sum[:])}, "my file+1.iso", data))
	exit, log = e.finish(root, r.data().(string))
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "checksum verified") {
		t.Fatalf("exit %q log %v", exit, log)
	}
	if ids := e.volids(root, "pve1", "local", "iso"); !contains(ids, "local:iso/my_file_1.iso") {
		t.Fatalf("iso list %v", ids)
	}
	// other node of a local storage does not see it
	if ids := e.volids(root, "pve2", "local", "iso"); contains(ids, "local:iso/my_file_1.iso") {
		t.Fatal("file on pve2")
	}

	// refusals
	if r := e.upload(root, "pve1", "local", map[string]string{"content": "iso"}, "t.txt", data); r.code != 400 || r.errors()["filename"] != "wrong file extension" {
		t.Fatalf("extension: %s", r.raw)
	}
	if r := e.upload(root, "pve1", "local", map[string]string{"content": "import"}, "t.iso", data); r.code != 400 || r.errors()["filename"] != "invalid filename or wrong extension" {
		t.Fatalf("import extension: %s", r.raw)
	}
	if r := e.upload(root, "pve1", "nas-backup", map[string]string{"content": "import"}, "t.qcow2", data); r.code != 500 || !strings.Contains(r.raw, "does not support 'import' content") {
		t.Fatalf("content: %s", r.raw)
	}
	if r := e.upload(root, "pve1", "ceph-vm", map[string]string{"content": "iso"}, "t.iso", data); r.code != 500 || !strings.Contains(r.raw, "can't upload to storage type 'rbd'") {
		t.Fatalf("rbd: %s", r.raw)
	}
	// OCI archives are templates on 9.x
	r = e.mustOK(e.upload(root, "pve1", "local", map[string]string{"content": "vztmpl"}, "app.tar", data))
	if exit, _ := e.finish(root, r.data().(string)); exit != "OK" {
		t.Fatalf("tar: %s", exit)
	}
}

func TestDownloadURL(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	u := "https://downloads.example.org/os/rescue.iso.zst"
	meta := e.mustOK(e.do("GET", "/nodes/pve1/query-url-metadata", root, url.Values{"url": {u}})).dataMap(t)
	if meta["filename"] != "rescue.iso.zst" || num64(meta["size"]) == 0 {
		t.Fatalf("meta %v", meta)
	}
	if r := e.do("GET", "/nodes/pve1/query-url-metadata", root, url.Values{"url": {"https://x.invalid/a.iso"}}); r.code != 500 ||
		!strings.Contains(r.status, "Can't connect to x.invalid:443") {
		t.Fatalf("meta error: %s", r.status)
	}

	sum := sha256.Sum256([]byte(u))
	dl := func(f url.Values) (string, []string) {
		r := e.mustOK(e.do("POST", "/nodes/pve1/storage/local/download-url", root, f))
		return e.finish(root, r.data().(string))
	}
	exit, log := dl(url.Values{"content": {"iso"}, "filename": {"rescue.iso"}, "url": {u}, "compression": {"zst"},
		"checksum-algorithm": {"sha256"}, "checksum": {hex.EncodeToString(sum[:])}})
	if exit != "OK" || !strings.Contains(strings.Join(log, "\n"), "decompressing") {
		t.Fatalf("download: %s %v", exit, log)
	}
	if !contains(e.volids(root, "pve1", "local", "iso"), "local:iso/rescue.iso") {
		t.Fatal("not stored")
	}
	if exit, _ := dl(url.Values{"content": {"iso"}, "filename": {"a.iso"}, "url": {u}, "compression": {"xz"}}); exit != "no decompression method found" {
		t.Fatal(exit)
	}
	if exit, _ := dl(url.Values{"content": {"vztmpl"}, "filename": {"a.tar.gz"}, "url": {u}, "compression": {"gz"}}); exit != "decompression not supported for vztmpl" {
		t.Fatal(exit)
	}
	if exit, _ := dl(url.Values{"content": {"iso"}, "filename": {"a.iso"}, "url": {"https://x.invalid/a.iso"}}); exit != "download failed: wget: unable to resolve host address 'x.invalid'" {
		t.Fatal(exit)
	}
	if exit, _ := dl(url.Values{"content": {"iso"}, "filename": {"a.iso"}, "url": {u}, "checksum-algorithm": {"md5"}, "checksum": {"00"}}); !strings.HasPrefix(exit, "checksum mismatch") {
		t.Fatal(exit)
	}
	if r := e.do("POST", "/nodes/pve1/storage/local/download-url", root, url.Values{"content": {"iso"}, "filename": {"a.zip"}, "url": {u}}); r.code != 400 {
		t.Fatalf("extension: %s", r.raw)
	}
}

func TestTemplatesAndOCI(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	apl := e.mustOK(e.do("GET", "/nodes/pve1/aplinfo", root, nil)).dataList(t)
	if len(apl) < 4 || apl[0]["sha512sum"] == nil {
		t.Fatalf("aplinfo %v", apl)
	}
	r := e.mustOK(e.do("POST", "/nodes/pve1/aplinfo", root, url.Values{"storage": {"nas-backup"}, "template": {"debian-13-turnkey-wordpress_19.0.5_amd64.tar.gz"}}))
	if exit, _ := e.finish(root, r.data().(string)); exit != "OK" {
		t.Fatal(exit)
	}
	if !contains(e.volids(root, "pve2", "nas-backup", "vztmpl"), "nas-backup:vztmpl/debian-13-turnkey-wordpress_19.0.5_amd64.tar.gz") {
		t.Fatal("template not on the shared storage")
	}

	tags := e.mustOK(e.do("GET", "/nodes/pve1/query-oci-repo-tags", root, url.Values{"reference": {"docker.io/library/alpine"}})).data().([]any)
	if len(tags) == 0 {
		t.Fatal("no tags")
	}
	if r := e.do("GET", "/nodes/pve1/query-oci-repo-tags", root, url.Values{"reference": {"docker.io/library/nonexistent"}}); r.code != 500 {
		t.Fatalf("tags error %s", r.raw)
	}
	r = e.mustOK(e.do("POST", "/nodes/pve1/storage/local/oci-registry-pull", root, url.Values{"reference": {"docker.io/library/alpine:3.22"}}))
	if !strings.Contains(r.data().(string), ":ociregistrypull:alpine_3.22.tar:") {
		t.Fatalf("upid %v", r.data())
	}
	if exit, _ := e.finish(root, r.data().(string)); exit != "OK" {
		t.Fatal(exit)
	}
	if !contains(e.volids(root, "pve1", "local", "vztmpl"), "local:vztmpl/alpine_3.22.tar") {
		t.Fatal("oci archive missing")
	}

	// PVE 8.4 has no OCI support
	old := newEnv(t, Options{Version: "8.4"})
	oroot := old.login("root@pam", RootPassword)
	if r := old.do("GET", "/nodes/pve1/query-oci-repo-tags", oroot, url.Values{"reference": {"docker.io/library/alpine"}}); r.code != 501 {
		t.Fatalf("8.4 tags: %s", r.status)
	}
}

func TestVolumeRemoveAndAttributes(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	vol := "/nodes/pve1/storage/local-lvm/content/" + url.PathEscape("local-lvm:vm-999-disk-0")
	a := e.mustOK(e.do("GET", vol, root, nil)).dataMap(t)
	if a["path"] != "/dev/pve/vm-999-disk-0" || a["format"] != "raw" {
		t.Fatalf("attributes %v", a)
	}
	r := e.mustOK(e.do("DELETE", vol, root, nil))
	if !strings.Contains(r.data().(string), ":imgdel:999@local-lvm:") {
		t.Fatalf("upid %v", r.data())
	}
	exit, log := e.finish(root, r.data().(string))
	if exit != "OK" || log[0] != "Removed volume 'local-lvm:vm-999-disk-0'" {
		t.Fatalf("%s %v", exit, log)
	}
	if r := e.do("GET", vol, root, nil); r.code != 500 {
		t.Fatalf("still there: %s", r.raw)
	}
	// allocate it again (sizes without suffix are KiB)
	got := e.mustOK(e.do("POST", "/nodes/pve1/storage/local-lvm/content", root, url.Values{"vmid": {"999"}, "filename": {"vm-999-disk-0"}, "size": {"8388608"}}))
	if got.data() != "local-lvm:vm-999-disk-0" || num64(e.mustOK(e.do("GET", vol, root, nil)).dataMap(t)["size"]) != 8<<30 {
		t.Fatalf("alloc: %s", got.raw)
	}
	if r := e.do("POST", "/nodes/pve1/storage/local-lvm/content", root, url.Values{"vmid": {"998"}, "filename": {"vm-999-disk-1"}, "size": {"1G"}}); r.code != 500 {
		t.Fatalf("name check: %s", r.raw)
	}

	// notes and protection on a backup; a protected backup cannot be removed
	bk := e.volids(root, "pve1", "nas-backup", "backup")[0]
	bpath := "/nodes/pve1/storage/nas-backup/content/" + url.PathEscape(bk)
	e.mustOK(e.do("PUT", bpath, root, url.Values{"notes": {"before upgrade"}, "protected": {"1"}}))
	a = e.mustOK(e.do("GET", bpath, root, nil)).dataMap(t)
	if a["notes"] != "before upgrade" || a["protected"] != float64(1) {
		t.Fatalf("backup attributes %v", a)
	}
	// PVE 9.3.1 starts the removal task and fails it
	if exit, _ := e.finish(root, e.mustOK(e.do("DELETE", bpath, root, nil)).data().(string)); !strings.Contains(exit, "cannot remove protected volume") {
		t.Fatalf("protected delete: %s", exit)
	}
	e.mustOK(e.do("PUT", bpath, root, url.Values{"protected": {"0"}}))
	// protection is only for backups
	if r := e.do("PUT", "/nodes/pve1/storage/local/content/"+url.PathEscape("local:iso/debian-13.2.0-amd64-netinst.iso"), root, url.Values{"protected": {"1"}}); r.code != 500 {
		t.Fatalf("iso protection: %s", r.raw)
	}
}
