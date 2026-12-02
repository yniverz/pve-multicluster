package mock

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// wsDial opens a WebSocket to the test server with a's ticket cookie.
func (e *testEnv) wsDial(path string, a *auth) (*wsConn, *http.Response) {
	return e.wsDialAuth(path, a)
}

// wsDialAuth authenticates with a's ticket cookie or API token.
func (e *testEnv) wsDialAuth(path string, a *auth) (*wsConn, *http.Response) {
	e.t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(e.hs.URL, "http://"))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	fmt.Fprintf(c, "GET /api2/json%s HTTP/1.1\r\nHost: mock\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n%s\r\n",
		path, key, authHeader(a))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, resp
	}
	if resp.Header.Get("Sec-Websocket-Accept") != wsAcceptKey(key) || resp.Header.Get("Sec-Websocket-Protocol") != "binary" {
		e.t.Fatalf("handshake headers: %v", resp.Header)
	}
	return &wsConn{c: c, br: br, client: true}, resp
}

func authHeader(a *auth) string {
	if a.token != "" {
		return "Authorization: PVEAPIToken=" + a.token + "\r\n"
	}
	return "Cookie: PVEAuthCookie=" + url.QueryEscape(a.ticket) + "\r\n"
}

func wsPath(base string, d map[string]any) string {
	return fmt.Sprintf("%s/vncwebsocket?port=%s&vncticket=%s", base, d["port"], url.QueryEscape(d["ticket"].(string)))
}

// readUntil reads text messages until the collected output contains want.
func readUntil(t *testing.T, ws *wsConn, want string) string {
	t.Helper()
	var got strings.Builder
	for !strings.Contains(got.String(), want) {
		_, m, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("waiting for %q, got %q: %v", want, got.String(), err)
		}
		got.Write(m)
	}
	return got.String()
}

func TestTermproxyShell(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	d := e.mustOK(e.do("POST", "/nodes/pve2/termproxy", a, nil)).dataMap(t)
	if d["user"] != "root@pam" || !strings.HasPrefix(d["ticket"].(string), "PVEVNC:") || !strings.Contains(d["upid"].(string), ":vncshell:") {
		t.Fatalf("termproxy: %v", d)
	}
	ws, resp := e.wsDial(wsPath("/nodes/pve2", d), a)
	if ws == nil {
		t.Fatalf("upgrade: %d", resp.StatusCode)
	}
	ws.WriteMessage(wsBinary, []byte("root@pam:"+d["ticket"].(string)+"\n"))
	if _, m, err := ws.ReadMessage(); err != nil || string(m) != "OK" {
		t.Fatalf("login answer %q %v", m, err)
	}
	readUntil(t, ws, "root@pve2:~# ")
	// resize and input in one message, input split across messages
	ws.WriteMessage(wsBinary, []byte("1:100:30:0:5:stty "))
	ws.WriteMessage(wsBinary, []byte("0:5:size\r2"))
	readUntil(t, ws, "30 100\r\n")
	ws.WriteMessage(wsBinary, []byte("0:11:hostnamx\x7fe\r"))
	readUntil(t, ws, "pve2\r\n")
	ws.WriteMessage(wsBinary, []byte("0:5:exit\r"))
	readUntil(t, ws, "logout")
	if _, _, err := ws.ReadMessage(); err != io.EOF {
		t.Fatalf("want close after exit, got %v", err)
	}
	// exactly one close frame: nothing follows it
	ws.c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, _, err := ws.readFrame(); err == nil {
		t.Fatal("frame after close")
	}
	time.Sleep(50 * time.Millisecond)
	if st, exit := e.taskStatus(a, d["upid"].(string)); st != "stopped" || exit != "OK" {
		t.Fatalf("task %s %s", st, exit)
	}

	// the ticket is single use
	if _, resp := e.wsDial(wsPath("/nodes/pve2", d), a); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused ticket: %d", resp.StatusCode)
	}
}

func TestTermproxyDrop(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	d := e.mustOK(e.do("POST", "/nodes/pve2/termproxy", a, nil)).dataMap(t)
	ws, _ := e.wsDial(wsPath("/nodes/pve2", d), a)
	ws.WriteMessage(wsBinary, []byte("root@pam:"+d["ticket"].(string)+"\n"))
	readUntil(t, ws, "root@pve2:~# ")
	ws.WriteMessage(wsBinary, []byte("0:10:mock-drop\r"))
	// the connection ends without a close frame
	ws.c.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		_, op, _, err := ws.readFrame()
		if err != nil {
			if err != io.EOF {
				t.Fatalf("want EOF, got %v", err)
			}
			break
		}
		if op == wsClose {
			t.Fatal("close frame on a dropped connection")
		}
	}
	time.Sleep(50 * time.Millisecond)
	if _, exit := e.taskStatus(a, d["upid"].(string)); exit != "connection lost" {
		t.Fatalf("task exit %q", exit)
	}
}

func TestNodeShellLoginForOthers(t *testing.T) {
	e := newEnv(t, Options{})
	alice := e.loginAlice()
	// alice may not open a node console at all (no Sys.Console)
	if r := e.do("POST", "/nodes/pve1/termproxy", alice, nil); r.code != 403 {
		t.Fatalf("alice termproxy: %d", r.code)
	}
	ta := &auth{token: CITokenID + "=" + CITokenSecret}
	d := e.mustOK(e.do("POST", "/nodes/pve1/termproxy", ta, nil)).dataMap(t)
	if d["user"] != CITokenID {
		t.Fatalf("token console user %v", d["user"])
	}
	ws, resp := e.wsDialAuth(wsPath("/nodes/pve1", d), ta)
	if ws == nil {
		t.Fatalf("upgrade: %d", resp.StatusCode)
	}
	// vncshell and spiceshell refuse tokens
	for _, p := range []string{"/nodes/pve1/vncshell", "/nodes/pve1/spiceshell"} {
		if r := e.do("POST", p, ta, nil); r.code != 500 || !strings.Contains(r.status, "does not look like a valid user name") {
			t.Fatalf("%s with token: %s", p, r.status)
		}
	}
	ws.WriteMessage(wsBinary, []byte(CITokenID+":"+d["ticket"].(string)+"\n"))
	readUntil(t, ws, "OK")
	readUntil(t, ws, "pve1 login: ")
	ws.WriteMessage(wsBinary, []byte("0:5:root\r"))
	readUntil(t, ws, "Password: ")
	ws.WriteMessage(wsBinary, []byte("0:7:secret\r"))
	if out := readUntil(t, ws, "Login incorrect"); strings.Contains(out, "secret") {
		t.Fatal("password echoed")
	}
}

func TestConsoleTicketChecks(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	d := e.mustOK(e.do("POST", "/nodes/pve1/lxc/200/termproxy", a, nil)).dataMap(t)
	bad := map[string]any{"port": d["port"], "ticket": "PVEVNC:forged"}
	if _, resp := e.wsDial(wsPath("/nodes/pve1/lxc/200", bad), a); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("forged ticket: %d", resp.StatusCode)
	}
	if _, resp := e.wsDial(wsPath("/nodes/pve1/lxc/201", d), a); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other guest: %d", resp.StatusCode)
	}
	// another user cannot use root's ticket
	alice := e.loginAlice()
	if _, resp := e.wsDial(wsPath("/nodes/pve1/lxc/200", d), alice); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other user: %d", resp.StatusCode)
	}
	// expired after 30 s, and the task ends with a timeout
	e.clock.Advance(31 * time.Second)
	if _, resp := e.wsDial(wsPath("/nodes/pve1/lxc/200", d), a); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired ticket: %d", resp.StatusCode)
	}
	if st, exit := e.taskStatus(a, d["upid"].(string)); st != "stopped" || exit != "connection timed out" {
		t.Fatalf("task %s %s", st, exit)
	}
	// missing parameters
	if r := e.do("GET", "/nodes/pve1/lxc/200/vncwebsocket", a, nil); r.code == 101 {
		t.Fatal("plain GET upgraded")
	}
}

func TestConsoleStoppedGuest(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	d := e.mustOK(e.do("POST", "/nodes/pve1/lxc/203/termproxy", a, nil)).dataMap(t)
	ws, _ := e.wsDial(wsPath("/nodes/pve1/lxc/203", d), a)
	if _, _, err := ws.ReadMessage(); err != io.EOF {
		t.Fatalf("want close, got %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, exit := e.taskStatus(a, d["upid"].(string)); exit != "CT 203 not running" {
		t.Fatalf("task exit %q", exit)
	}
	// a serial terminal needs the serial port
	d = e.mustOK(e.do("POST", "/nodes/pve1/qemu/101/termproxy", a, url.Values{"serial": {"serial1"}})).dataMap(t)
	ws, _ = e.wsDial(wsPath("/nodes/pve1/qemu/101", d), a)
	if _, _, err := ws.ReadMessage(); err != io.EOF {
		t.Fatalf("want close, got %v", err)
	}
}

func rfbRead(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatalf("rfb read %d: %v", n, err)
	}
	return b
}

// rfbLogin runs the handshake up to ServerInit and returns the desktop name.
func rfbLogin(t *testing.T, ws *wsConn, r io.Reader, secret string) (string, bool) {
	t.Helper()
	if v := string(rfbRead(t, r, 12)); v != "RFB 003.008\n" {
		t.Fatalf("version %q", v)
	}
	ws.Write([]byte("RFB 003.008\n"))
	if types := rfbRead(t, r, 2); types[0] != 1 || types[1] != 2 {
		t.Fatalf("security types %v", types)
	}
	ws.Write([]byte{2})
	ws.Write(vncAuthResponse(secret, rfbRead(t, r, 16)))
	if res := binary.BigEndian.Uint32(rfbRead(t, r, 4)); res != 0 {
		n := binary.BigEndian.Uint32(rfbRead(t, r, 4))
		if reason := string(rfbRead(t, r, int(n))); reason != "Authentication failed" {
			t.Fatalf("reason %q", reason)
		}
		return "", false
	}
	ws.Write([]byte{1})
	si := rfbRead(t, r, 24)
	if w, h := binary.BigEndian.Uint16(si), binary.BigEndian.Uint16(si[2:]); w != vncWidth || h != vncHeight {
		t.Fatalf("size %dx%d", w, h)
	}
	return string(rfbRead(t, r, int(binary.BigEndian.Uint32(si[20:])))), true
}

func TestVNCSession(t *testing.T) {
	e := newEnv(t, Options{})
	a := e.login("root@pam", RootPassword)
	vm := "/nodes/pve1/qemu/101"
	d := e.mustOK(e.do("POST", vm+"/vncproxy", a, url.Values{"websocket": {"1"}})).dataMap(t)
	pw, _ := d["password"].(string)
	if len(pw) != 8 || !strings.HasPrefix(d["ticket"].(string), pw+":PVEVNC:") {
		t.Fatalf("9.x vncproxy: %v", d)
	}

	// wrong password
	ws, _ := e.wsDial(wsPath(vm, d), a)
	if _, ok := rfbLogin(t, ws, ws, "wrongpw!"); ok {
		t.Fatal("wrong password accepted")
	}

	// the ticket's first 8 bytes are the password
	d = e.mustOK(e.do("POST", vm+"/vncproxy", a, url.Values{"websocket": {"1"}})).dataMap(t)
	ws, _ = e.wsDial(wsPath(vm, d), a)
	r := bufio.NewReader(ws)
	name, ok := rfbLogin(t, ws, r, d["ticket"].(string))
	if !ok || name != "VM 101 (web01)" {
		t.Fatalf("login %v %q", ok, name)
	}
	// noVNC's pixel format: 32 bpp, little endian, red at shift 0
	ws.Write([]byte{0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0})
	ws.Write([]byte{3, 0, 0, 0, 0, 0, 2, 128, 1, 144})
	centre := func() [3]byte {
		hdr := rfbRead(t, r, 16)
		if hdr[0] != 0 || binary.BigEndian.Uint16(hdr[2:]) != 1 || binary.BigEndian.Uint32(hdr[12:]) != 0 {
			t.Fatalf("update header %v", hdr)
		}
		px := rfbRead(t, r, vncWidth*vncHeight*4)
		o := (200*vncWidth + 320) * 4
		return [3]byte{px[o], px[o+1], px[o+2]}
	}
	if c := centre(); c != vncPalette[0] {
		t.Fatalf("centre %v", c)
	}
	// incremental request, then "a" + Return: the colour moves on and the line comes back
	ws.Write([]byte{3, 1, 0, 0, 0, 0, 2, 128, 1, 144})
	key := func(ks uint32, down byte) { ws.Write(binary.BigEndian.AppendUint32([]byte{4, down, 0, 0}, ks)) }
	key('a', 1)
	key('a', 0)
	if c := centre(); c != vncPalette[1] {
		t.Fatalf("centre after key %v", c)
	}
	key(0x01000000|'ä', 1)
	key(0xff0d, 1)
	cut := func() string {
		hdr := rfbRead(t, r, 8)
		if hdr[0] != 3 {
			t.Fatalf("want ServerCutText, got type %d", hdr[0])
		}
		return string(rfbRead(t, r, int(binary.BigEndian.Uint32(hdr[4:]))))
	}
	if got := cut(); got != "typed: aä" {
		t.Fatalf("typed %q", got)
	}
	ws.Write(append(binary.BigEndian.AppendUint32([]byte{6, 0, 0, 0}, 2), "hi"...))
	if got := cut(); got != "mock: hi" {
		t.Fatalf("clipboard %q", got)
	}
	ws.Close()
}

func TestVNC84AndSpice(t *testing.T) {
	e := newEnv(t, Options{Version: "8.4"})
	a := e.login("root@pam", RootPassword)
	d := e.mustOK(e.do("POST", "/nodes/pve1/qemu/101/vncproxy", a, url.Values{"websocket": {"1"}})).dataMap(t)
	if d["password"] != nil || !strings.HasPrefix(d["ticket"].(string), "PVEVNC:") {
		t.Fatalf("8.4 vncproxy: %v", d)
	}
	ws, _ := e.wsDial(wsPath("/nodes/pve1/qemu/101", d), a)
	if _, ok := rfbLogin(t, ws, ws, d["ticket"].(string)); !ok {
		t.Fatal("8.4 ticket login failed")
	}

	e = newEnv(t, Options{})
	a = e.login("root@pam", RootPassword)
	sp := e.mustOK(e.do("POST", "/nodes/pve3/qemu/104/spiceproxy", a, url.Values{"proxy": {"192.0.2.10"}})).dataMap(t)
	if sp["type"] != "spice" || sp["proxy"] != "http://192.0.2.10:3128" || sp["title"] != "VM 104" || !strings.Contains(sp["ca"].(string), `\n`) {
		t.Fatalf("spice: %v", sp)
	}
	if r := e.do("POST", "/nodes/pve1/qemu/101/spiceproxy", a, nil); r.code != 500 || !strings.Contains(r.status, "no spice port") {
		t.Fatalf("no qxl: %s", r.status)
	}
	if r := e.do("POST", "/nodes/pve1/qemu/105/spiceproxy", a, nil); r.code != 500 || !strings.Contains(r.status, "VM 105 not running") {
		t.Fatalf("stopped: %s", r.status)
	}
	e.mustOK(e.do("POST", "/nodes/pve1/spiceshell", a, nil))
	e.mustOK(e.do("POST", "/nodes/pve1/lxc/200/spiceproxy", a, nil))
}
