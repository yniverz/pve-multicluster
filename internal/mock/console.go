package mock

import (
	"bufio"
	"bytes"
	"crypto/des"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Consoles: termproxy (xterm.js), vncproxy/vncshell (noVNC) and the SPICE
// config calls. A proxy call hands out a one-time ticket for a port; the
// vncwebsocket GET upgrades to a WebSocket and runs a fake session: a tiny
// shell for termproxy, a small RFB server for VNC. Behaviour follows what PVE
// 9.3 does on the wire:
//   - termproxy: the client first sends "user:ticket\n", the server answers
//     "OK"; then "0:<bytes>:<data>" is input, "1:<cols>:<rows>:" a resize and
//     "2" a ping. Output is raw terminal bytes.
//   - vncproxy: VNC authentication with the first 8 bytes of the ticket. Since
//     9.x the reply also has `password`, and the ticket starts with it.

const consoleTicketLife = 30 * time.Second

type consoleTicket struct {
	port   int
	node   string
	kind   string // node, qemu, lxc
	vmid   int
	proto  string // term or vnc
	ticket string
	secret string // VNC password (first 8 bytes count)
	user   string
	serial string
	cmd    string // node shell: login (default), upgrade, ceph_install
	opts   string // cmd-opts: NUL-terminated arguments
	expiry time.Time
	used   bool
	task   *task
	result string // task exit status once the session ends
}

func (s *Server) allocConsolePort() int {
	if s.consoles == nil {
		s.consoles = map[int]*consoleTicket{}
	}
	for p := 5900; ; p++ {
		if s.consoles[p] == nil {
			return p
		}
	}
}

func (s *Server) randText(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[s.rnd.Intn(len(alphabet))]
	}
	return string(b)
}

func (s *Server) newVNCTicket(now time.Time) string {
	return fmt.Sprintf("PVEVNC:%08X::%s", now.Unix(), s.randText(43, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"))
}

// consoleTarget resolves the node and, for guests, the guest of a console call.
func (c *ctx) consoleTarget(kind string) (*node, *guest, *apiError) {
	if kind == "node" {
		n, err := c.node()
		if err != nil {
			return nil, nil, err
		}
		if err := c.require("/nodes/"+n.Name, "Sys.Console"); err != nil {
			return nil, nil, err
		}
		return n, nil, nil
	}
	g, err := c.guest(kind, "VM.Console")
	if err != nil {
		return nil, nil, err
	}
	return c.s.st.nodeByName[g.Node], g, nil
}

func (s *Server) issueConsole(c *ctx, n *node, g *guest, kind, proto, taskType, serial string) *consoleTicket {
	now := s.clock.Now()
	ct := &consoleTicket{port: s.allocConsolePort(), node: n.Name, kind: kind, proto: proto, user: c.who.authID(),
		serial: serial, expiry: now.Add(consoleTicketLife), result: "OK"}
	id := ""
	if g != nil {
		ct.vmid = g.VMID
		id = strconv.Itoa(g.VMID)
	}
	ct.ticket = s.newVNCTicket(now)
	ct.secret = ct.ticket
	s.consoles[ct.port] = ct
	ct.task = s.startTask(n.Name, taskType, id, ct.user, consoleTicketLife, nil, func() string {
		if !ct.used {
			delete(s.consoles, ct.port)
			return "connection timed out"
		}
		return ct.result
	})
	return ct
}

func handleTermproxy(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, g, err := c.consoleTarget(kind)
		if err != nil {
			return nil, err
		}
		serial := ""
		if kind == "qemu" {
			serial = c.str("serial")
		}
		cmd := ""
		if kind == "node" {
			var err *apiError
			if cmd, err = c.enumParam("cmd", "login", "login", "upgrade", "ceph_install"); err != nil {
				return nil, err
			}
		}
		taskType := map[string]string{"node": "vncshell", "qemu": "vncproxy", "lxc": "vncproxy"}[kind]
		ct := c.s.issueConsole(c, n, g, kind, "term", taskType, serial)
		ct.cmd = cmd
		ct.opts = c.str("cmd-opts")
		return map[string]any{"port": strconv.Itoa(ct.port), "ticket": ct.ticket, "upid": ct.task.UPID, "user": ct.user}, nil
	}
}

func handleVncproxy(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, g, err := c.consoleTarget(kind)
		if err != nil {
			return nil, err
		}
		if kind == "node" && c.who.TokenName != "" {
			return nil, internalErr("value '%s' does not look like a valid user name", c.who.authID())
		}
		taskType := map[string]string{"node": "vncshell", "qemu": "vncproxy", "lxc": "vncproxy"}[kind]
		ct := c.s.issueConsole(c, n, g, kind, "vnc", taskType, "")
		out := map[string]any{"port": strconv.Itoa(ct.port), "ticket": ct.ticket, "upid": ct.task.UPID, "user": ct.user,
			"cert": "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n"}
		gen, _ := c.boolParam("generate-password")
		if c.s.major >= 9 || gen {
			pw := c.s.randText(8, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
			ct.secret = pw
			if c.s.major >= 9 {
				ct.ticket = pw + ":" + ct.ticket
				out["ticket"] = ct.ticket
			}
			out["password"] = pw
		}
		return out, nil
	}
}

func handleSpice(kind string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		n, g, err := c.consoleTarget(kind)
		if err != nil {
			return nil, err
		}
		title := fmt.Sprintf("Shell on '%s'", n.Name)
		id := "0"
		switch {
		case kind == "node" && c.who.TokenName != "":
			return nil, internalErr("value '%s' does not look like a valid user name", c.who.authID())
		case g != nil && !g.running():
			return nil, internalErr("%s %d not running", guestKind(g), g.VMID)
		case kind == "qemu" && !strings.HasPrefix(g.Config["vga"], "qxl"):
			return nil, internalErr("no spice port")
		}
		if g != nil {
			title = fmt.Sprintf("%s %d", guestKind(g), g.VMID)
			id = strconv.Itoa(g.VMID)
		}
		proxy := c.str("proxy")
		if proxy == "" {
			proxy = n.IP
		}
		if strings.Contains(proxy, ":") && !strings.HasPrefix(proxy, "[") {
			proxy = "[" + proxy + "]"
		}
		now := c.s.clock.Now()
		return map[string]any{
			"type":              "spice",
			"proxy":             "http://" + proxy + ":3128",
			"host":              fmt.Sprintf("pvespiceproxy:%08x:%s:%s:61000::%s", now.Unix(), id, n.Name, c.s.randText(40, "0123456789abcdef")),
			"tls-port":          "61000",
			"password":          c.s.randText(40, "0123456789abcdef"),
			"ca":                `-----BEGIN CERTIFICATE-----\nMOCKCA\n-----END CERTIFICATE-----\n`,
			"host-subject":      "OU=PVE Cluster Node,O=Proxmox Virtual Environment,CN=" + n.Name,
			"title":             title,
			"delete-this-file":  1,
			"toggle-fullscreen": "Shift+F11",
			"release-cursor":    "Ctrl+Alt+R",
			"secure-attention":  "Ctrl+Alt+Ins",
		}, nil
	}
}

// consoleSession is what a session needs once the lock is released.
type consoleSession struct {
	ct      *consoleTicket
	running bool
	host    string // shell prompt host name
	title   string // VNC desktop name
	noTerm  string // why a serial terminal cannot open ("" when it can)
	login   bool   // node shell for anyone but root@pam with a ticket: a login prompt
	intro   string // output of the command the session runs (ceph_install)
}

// serveConsoleWS handles GET .../vncwebsocket?port=&vncticket= with an upgrade.
func (s *Server) serveConsoleWS(w http.ResponseWriter, r *http.Request) {
	sess, aerr := s.claimConsole(r)
	if aerr != nil {
		writeResult(w, r, formatJSON, nil, nil, aerr)
		return
	}
	ws, err := wsAccept(w, r)
	if err != nil {
		s.endConsole(sess.ct, "unable to accept websocket")
		return
	}
	result := "OK"
	switch {
	case !sess.running:
		result = fmt.Sprintf("%s not running", map[string]string{"qemu": "VM", "lxc": "CT"}[sess.ct.kind]+" "+strconv.Itoa(sess.ct.vmid))
	case sess.noTerm != "":
		result = sess.noTerm
	case sess.ct.proto == "term":
		if sess.ct.cmd == "ceph_install" && !sess.login {
			s.mu.Lock()
			sess.intro = s.cephInstall(sess.ct.node, sess.ct.opts)
			s.mu.Unlock()
		}
		if runTerm(ws, sess) {
			// "mock-drop": the connection breaks without a close frame, like a network failure
			ws.c.Close()
			s.endConsole(sess.ct, "connection lost")
			return
		}
	default:
		if runVNC(ws, sess) {
			ws.c.Close() // see mock-drop above
			s.endConsole(sess.ct, "connection lost")
			return
		}
	}
	ws.Close()
	s.endConsole(sess.ct, result)
}

func (s *Server) claimConsole(r *http.Request) (*consoleSession, *apiError) {
	segs, err := splitEscaped(r.URL.EscapedPath())
	if err != nil || len(segs) < 3 || segs[0] != "nodes" {
		return nil, errf(http.StatusBadRequest, "invalid path")
	}
	params, _, _, aerr := parseParams(r)
	if aerr != nil {
		return nil, aerr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tick()
	now := s.clock.Now()
	who, aerr := s.authenticate(r, now)
	if aerr != nil {
		return nil, aerr
	}
	kind, vmid := "node", 0
	if len(segs) == 5 {
		kind = segs[2]
		vmid, _ = strconv.Atoi(segs[3])
	} else if len(segs) != 3 {
		return nil, errf(http.StatusNotImplemented, "Method 'GET %s' not implemented", r.URL.Path)
	}
	port, perr := strconv.Atoi(params["port"])
	if params["port"] == "" {
		return nil, paramErr1("port", "property is missing and it is not optional")
	}
	if perr != nil || port < 5900 || port > 5999 {
		return nil, paramErr1("port", "value must have a maximum value of 5999")
	}
	if params["vncticket"] == "" {
		return nil, paramErr1("vncticket", "property is missing and it is not optional")
	}
	ct := s.consoles[port]
	if ct == nil || ct.used || ct.node != segs[1] || ct.kind != kind || ct.vmid != vmid || ct.user != who.authID() ||
		now.After(ct.expiry) || subtle.ConstantTimeCompare([]byte(ct.ticket), []byte(params["vncticket"])) != 1 {
		return nil, &apiError{Status: http.StatusUnauthorized, Message: "permission denied - invalid PVEVNC ticket"}
	}
	ct.used = true
	ct.task.End = now.Add(24 * time.Hour)
	sess := &consoleSession{ct: ct, running: true, host: ct.node, title: ct.node,
		login: kind == "node" && (who.UserID != "root@pam" || who.TokenName != "")}
	if g := s.st.guests[vmid]; kind != "node" && g != nil {
		sess.running = g.running()
		sess.host = g.name()
		sess.title = fmt.Sprintf("%s %d (%s)", guestKind(g), g.VMID, g.name())
		if ct.serial != "" {
			if _, ok := g.Config[ct.serial]; !ok {
				sess.noTerm = "unable to find a serial interface"
			}
		}
	}
	return sess, nil
}

func (s *Server) endConsole(ct *consoleTicket, result string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ct.result = result
	ct.task.End = s.clock.Now()
	delete(s.consoles, ct.port)
	s.tick()
}

// --- termproxy: a small fake shell ---

// runTerm serves a terminal session; it reports true when the session was dropped on purpose.
func runTerm(ws *wsConn, sess *consoleSession) (dropped bool) {
	ws.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, first, err := ws.ReadMessage()
	ws.c.SetReadDeadline(time.Time{})
	if err != nil || string(first) != sess.ct.user+":"+sess.ct.ticket+"\n" {
		return false
	}
	if err := ws.WriteMessage(wsBinary, []byte("OK")); err != nil {
		return false
	}
	sh := &fakeShell{host: sess.host, rows: 24, cols: 80, out: ws}
	if sess.ct.cmd == "upgrade" && !sess.login {
		// pveupgrade: the mock's node is up to date; the shell stays open afterwards
		sh.write("Starting system upgrade: apt-get dist-upgrade\r\nReading package lists... Done\r\nBuilding dependency tree... Done\r\n" +
			"Calculating upgrade... Done\r\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\r\n\r\nYour System is up-to-date\r\n\r\n")
	} else if sess.intro != "" {
		sh.write(sess.intro)
	} else if sess.login {
		sh.login = 1
		sh.write("\r\n")
	} else {
		sh.write("Linux " + sess.host + " 6.17.2-1-pve #1 SMP PREEMPT_DYNAMIC x86_64 (pve-mock)\r\n\r\n")
	}
	sh.prompt()
	var buf []byte
	for {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			return false
		}
		buf = append(buf, msg...)
		var done bool
		buf, done = sh.feed(buf)
		if done {
			return sh.dropped
		}
	}
}

type fakeShell struct {
	host       string
	rows, cols int
	line       []rune
	esc        bool
	login      int // 1: asking for the user name, 2: for the password (never accepted)
	dropped    bool
	out        io.Writer
}

func (sh *fakeShell) write(s string) { _, _ = sh.out.Write([]byte(s)) }
func (sh *fakeShell) prompt() {
	switch sh.login {
	case 1:
		sh.write(sh.host + " login: ")
	case 2:
		sh.write("Password: ")
	default:
		sh.write("root@" + sh.host + ":~# ")
	}
}

// feed consumes complete protocol messages from buf and returns the rest.
func (sh *fakeShell) feed(buf []byte) ([]byte, bool) {
	for len(buf) > 0 {
		switch buf[0] {
		case '2': // ping
			buf = buf[1:]
		case '1': // 1:cols:rows:
			parts := strings.SplitN(string(buf), ":", 4)
			if len(parts) < 4 {
				return buf, false
			}
			sh.cols, _ = strconv.Atoi(parts[1])
			sh.rows, _ = strconv.Atoi(parts[2])
			buf = buf[len(parts[0])+len(parts[1])+len(parts[2])+3:]
		case '0': // 0:len:data
			if len(buf) < 2 {
				return buf, false
			}
			i := bytes.IndexByte(buf[2:], ':')
			if i < 0 {
				return buf, false
			}
			n, err := strconv.Atoi(string(buf[2 : 2+i]))
			start := 2 + i + 1
			if err != nil || len(buf) < start+n {
				return buf, err != nil
			}
			if sh.input(string(buf[start : start+n])) {
				return nil, true
			}
			buf = buf[start+n:]
		default:
			return nil, true // protocol error
		}
	}
	return buf, false
}

// input handles typed bytes; it reports true when the shell exits.
func (sh *fakeShell) input(s string) bool {
	for _, r := range s {
		switch {
		case sh.esc:
			// skip an escape sequence: ESC [ ... final byte, or ESC + one char
			if r != '[' && r != 'O' && (r >= 0x40 && r <= 0x7e) {
				sh.esc = false
			}
		case r == 0x1b:
			sh.esc = true
		case r == '\r' || r == '\n':
			sh.write("\r\n")
			if sh.run(strings.TrimSpace(string(sh.line))) {
				return true
			}
			sh.line = sh.line[:0]
			sh.prompt()
		case r == 0x7f || r == '\b':
			if len(sh.line) > 0 {
				sh.line = sh.line[:len(sh.line)-1]
				sh.write("\b \b")
			}
		case r == 0x03:
			sh.write("^C\r\n")
			sh.line = sh.line[:0]
			sh.prompt()
		case r == 0x04:
			if len(sh.line) == 0 {
				sh.write("logout\r\n")
				return true
			}
		case r >= 0x20:
			sh.line = append(sh.line, r)
			if sh.login != 2 { // passwords are not echoed
				sh.write(string(r))
			}
		}
	}
	return false
}

func (sh *fakeShell) run(cmd string) bool {
	switch sh.login {
	case 1:
		sh.login = 2
		return false
	case 2:
		time.Sleep(200 * time.Millisecond)
		sh.write("\r\nLogin incorrect\r\n")
		sh.login = 1
		return false
	}
	name, arg, _ := strings.Cut(cmd, " ")
	switch {
	case cmd == "":
	case cmd == "exit" || cmd == "logout":
		sh.write("logout\r\n")
		return true
	case cmd == "mock-drop":
		sh.dropped = true
		return true
	case cmd == "hostname":
		sh.write(sh.host + "\r\n")
	case cmd == "stty size":
		sh.write(fmt.Sprintf("%d %d\r\n", sh.rows, sh.cols))
	case cmd == "clear":
		sh.write("\x1b[H\x1b[2J")
	case name == "echo":
		sh.write(arg + "\r\n")
	default:
		sh.write("-bash: " + name + ": command not found\r\n")
	}
	return false
}

// --- VNC: a small RFB 3.8 server ---

const (
	vncWidth  = 640
	vncHeight = 400
)

type pixelFormat struct {
	bpp                    byte
	bigEndian              bool
	rshift, gshift, bshift byte
}

// vncPalette is the colour of the centre bar; each key press moves to the next.
var vncPalette = [][3]byte{{0x3d, 0xdc, 0x84}, {0x5b, 0x9c, 0xff}, {0xff, 0xb0, 0x3b}, {0xed, 0xed, 0xef}}

func vncDESKey(secret string) []byte {
	k := make([]byte, 8)
	copy(k, secret)
	for i, b := range k {
		var r byte
		for j := 0; j < 8; j++ {
			if b&(1<<j) != 0 {
				r |= 1 << (7 - j)
			}
		}
		k[i] = r
	}
	return k
}

// vncAuthResponse is the client's answer to a VNC authentication challenge.
func vncAuthResponse(secret string, challenge []byte) []byte {
	bl, _ := des.NewCipher(vncDESKey(secret))
	out := make([]byte, 16)
	bl.Encrypt(out[:8], challenge[:8])
	bl.Encrypt(out[8:], challenge[8:])
	return out
}

// runVNC serves an RFB session; it reports true when the session was dropped on purpose.
func runVNC(ws *wsConn, sess *consoleSession) (dropped bool) {
	r := bufio.NewReader(ws)
	ws.c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := ws.Write([]byte("RFB 003.008\n")); err != nil {
		return false
	}
	ver := make([]byte, 12)
	if _, err := io.ReadFull(r, ver); err != nil || !strings.HasPrefix(string(ver), "RFB 003.") {
		return false
	}
	if _, err := ws.Write([]byte{1, 2}); err != nil { // one type: VNC authentication
		return false
	}
	choice, err := r.ReadByte()
	if err != nil || choice != 2 {
		return false
	}
	challenge := make([]byte, 16)
	_, _ = rand.Read(challenge)
	if _, err := ws.Write(challenge); err != nil {
		return false
	}
	answer := make([]byte, 16)
	if _, err := io.ReadFull(r, answer); err != nil {
		return false
	}
	if subtle.ConstantTimeCompare(answer, vncAuthResponse(sess.ct.secret, challenge)) != 1 {
		reason := "Authentication failed"
		msg := binary.BigEndian.AppendUint32([]byte{0, 0, 0, 1}, uint32(len(reason)))
		_, _ = ws.Write(append(msg, reason...))
		return false
	}
	if _, err := ws.Write([]byte{0, 0, 0, 0}); err != nil {
		return false
	}
	if _, err := r.ReadByte(); err != nil { // ClientInit (shared flag)
		return false
	}
	ws.c.SetReadDeadline(time.Time{})
	pf := pixelFormat{bpp: 32, rshift: 16, gshift: 8, bshift: 0}
	init := binary.BigEndian.AppendUint16(nil, vncWidth)
	init = binary.BigEndian.AppendUint16(init, vncHeight)
	init = append(init, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0)
	init = binary.BigEndian.AppendUint32(init, uint32(len(sess.title)))
	if _, err := ws.Write(append(init, sess.title...)); err != nil {
		return false
	}

	presses := 0
	dirty, pending := true, false
	var typed []rune
	send := func() error {
		dirty, pending = false, false
		_, err := ws.Write(vncFrame(pf, presses))
		return err
	}
	for {
		typ, err := r.ReadByte()
		if err != nil {
			return false
		}
		switch typ {
		case 0: // SetPixelFormat
			b := make([]byte, 19)
			if _, err := io.ReadFull(r, b); err != nil {
				return false
			}
			p := b[3:]
			if p[0] == 32 && p[3] == 1 {
				pf = pixelFormat{bpp: 32, bigEndian: p[2] != 0, rshift: p[10], gshift: p[11], bshift: p[12]}
			}
			dirty = true
		case 2: // SetEncodings
			b := make([]byte, 3)
			if _, err := io.ReadFull(r, b); err != nil {
				return false
			}
			if _, err := io.CopyN(io.Discard, r, int64(binary.BigEndian.Uint16(b[1:]))*4); err != nil {
				return false
			}
		case 3: // FramebufferUpdateRequest
			b := make([]byte, 9)
			if _, err := io.ReadFull(r, b); err != nil {
				return false
			}
			if b[0] == 0 || dirty {
				if send() != nil {
					return false
				}
			} else {
				pending = true
			}
		case 4: // KeyEvent
			b := make([]byte, 7)
			if _, err := io.ReadFull(r, b); err != nil {
				return false
			}
			if b[0] == 0 {
				continue
			}
			presses++
			dirty = true
			switch ks := binary.BigEndian.Uint32(b[3:]); {
			case ks == 0xff0d: // Return: report the typed line through the clipboard
				if string(typed) == "mock-drop" {
					return true
				}
				if vncCutText(ws, "typed: "+string(typed)) != nil {
					return false
				}
				typed = typed[:0]
			case ks == 0xff08:
				if len(typed) > 0 {
					typed = typed[:len(typed)-1]
				}
			case ks >= 0x20 && ks <= 0xff:
				typed = append(typed, rune(ks))
			case ks&0xff000000 == 0x01000000:
				typed = append(typed, rune(ks&0xffffff))
			}
			if pending && send() != nil {
				return false
			}
		case 5: // PointerEvent
			if _, err := io.CopyN(io.Discard, r, 5); err != nil {
				return false
			}
		case 6: // ClientCutText: echo it back
			b := make([]byte, 7)
			if _, err := io.ReadFull(r, b); err != nil {
				return false
			}
			n := binary.BigEndian.Uint32(b[3:])
			if n > 1<<20 {
				return false
			}
			text := make([]byte, n)
			if _, err := io.ReadFull(r, text); err != nil {
				return false
			}
			if vncCutText(ws, "mock: "+string(text)) != nil {
				return false
			}
		default:
			return false
		}
	}
}

func vncCutText(ws *wsConn, text string) error {
	msg := binary.BigEndian.AppendUint32([]byte{3, 0, 0, 0}, uint32(len(text)))
	_, err := ws.Write(append(msg, text...))
	return err
}

// vncFrame is a full raw-encoded framebuffer update: a dark screen with a
// coloured bar in the middle whose colour changes with every key press.
func vncFrame(pf pixelFormat, presses int) []byte {
	out := make([]byte, 0, 16+vncWidth*vncHeight*4)
	out = append(out, 0, 0, 0, 1, 0, 0, 0, 0)
	out = binary.BigEndian.AppendUint16(out, vncWidth)
	out = binary.BigEndian.AppendUint16(out, vncHeight)
	out = append(out, 0, 0, 0, 0) // raw
	pix := func(c [3]byte) [4]byte {
		v := uint32(c[0])<<pf.rshift | uint32(c[1])<<pf.gshift | uint32(c[2])<<pf.bshift
		var b [4]byte
		if pf.bigEndian {
			binary.BigEndian.PutUint32(b[:], v)
		} else {
			binary.LittleEndian.PutUint32(b[:], v)
		}
		return b
	}
	bg, border, bar := pix([3]byte{0x10, 0x11, 0x14}), pix([3]byte{0x2a, 0x2c, 0x30}), pix(vncPalette[presses%len(vncPalette)])
	for y := 0; y < vncHeight; y++ {
		for x := 0; x < vncWidth; x++ {
			p := bg
			switch {
			case x == 0 || y == 0 || x == vncWidth-1 || y == vncHeight-1:
				p = border
			case x >= 160 && x < 480 && y >= 170 && y < 230:
				p = bar
			}
			out = append(out, p[:]...)
		}
	}
	return out
}
