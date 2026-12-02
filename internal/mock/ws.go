package mock

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// A minimal RFC 6455 WebSocket implementation (stdlib only) for the console
// endpoints. It supports what noVNC and xterm.js need: binary and text
// messages, fragmentation, ping/pong and close.

const (
	wsText   = 1
	wsBinary = 2
	wsClose  = 8
	wsPing   = 9
	wsPong   = 10

	wsMaxMessage = 16 << 20
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

type wsConn struct {
	c      net.Conn
	br     *bufio.Reader
	client bool // client frames are masked
	wmu    sync.Mutex
	closed bool   // a close frame was sent (only one may be)
	rbuf   []byte // unread payload for Read
}

func wsAcceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

// wsAccept completes the server side of the handshake. It answers with the
// "binary" subprotocol when the client offers it, as PVE does.
func wsAccept(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !isWebSocketUpgrade(r) || key == "" || r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "bad websocket handshake", http.StatusBadRequest)
		return nil, errors.New("bad websocket handshake")
	}
	proto := ""
	for _, p := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
		if strings.TrimSpace(p) == "binary" {
			proto = "binary"
		}
	}
	c, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n"
	if proto != "" {
		resp += "Sec-WebSocket-Protocol: " + proto + "\r\n"
	}
	if _, err := brw.WriteString(resp + "\r\n"); err != nil {
		c.Close()
		return nil, err
	}
	if err := brw.Flush(); err != nil {
		c.Close()
		return nil, err
	}
	return &wsConn{c: c, br: brw.Reader}, nil
}

func (ws *wsConn) readFrame() (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(ws.br, h[:]); err != nil {
		return
	}
	fin = h[0]&0x80 != 0
	op = h[0] & 0x0f
	masked := h[1]&0x80 != 0
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(ws.br, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(ws.br, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > wsMaxMessage {
		err = errors.New("websocket frame too large")
		return
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(ws.br, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(ws.br, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return
}

// ReadMessage returns the next data message. Pings are answered, a close
// frame is echoed and reported as io.EOF.
func (ws *wsConn) ReadMessage() (byte, []byte, error) {
	var op byte
	var msg []byte
	for {
		fin, fop, p, err := ws.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch fop {
		case wsPing:
			if err := ws.WriteMessage(wsPong, p); err != nil {
				return 0, nil, err
			}
			continue
		case wsPong:
			continue
		case wsClose:
			_ = ws.WriteMessage(wsClose, p)
			return 0, nil, io.EOF
		case 0: // continuation
		default:
			op = fop
			msg = msg[:0]
		}
		msg = append(msg, p...)
		if len(msg) > wsMaxMessage {
			return 0, nil, errors.New("websocket message too large")
		}
		if fin {
			return op, msg, nil
		}
	}
}

// WriteMessage sends one unfragmented frame. Nothing is sent after a close frame.
func (ws *wsConn) WriteMessage(op byte, p []byte) error {
	ws.wmu.Lock()
	defer ws.wmu.Unlock()
	if ws.closed {
		return net.ErrClosed
	}
	if op == wsClose {
		ws.closed = true
	}
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|op)
	maskBit := byte(0)
	if ws.client {
		maskBit = 0x80
	}
	switch n := len(p); {
	case n < 126:
		hdr = append(hdr, maskBit|byte(n))
	case n <= 0xffff:
		hdr = append(hdr, maskBit|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, maskBit|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	if ws.client {
		var mask [4]byte
		_, _ = rand.Read(mask[:])
		hdr = append(hdr, mask[:]...)
		m := make([]byte, len(p))
		for i := range p {
			m[i] = p[i] ^ mask[i%4]
		}
		p = m
	}
	if _, err := ws.c.Write(hdr); err != nil {
		return err
	}
	_, err := ws.c.Write(p)
	return err
}

// Read reads the payload of data messages as one byte stream (RFB does not
// align its messages with WebSocket frames).
func (ws *wsConn) Read(p []byte) (int, error) {
	for len(ws.rbuf) == 0 {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			return 0, err
		}
		ws.rbuf = msg
	}
	n := copy(p, ws.rbuf)
	ws.rbuf = ws.rbuf[n:]
	return n, nil
}

// Write sends p as one binary message.
func (ws *wsConn) Write(p []byte) (int, error) {
	if err := ws.WriteMessage(wsBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close sends a normal close frame and closes the connection.
func (ws *wsConn) Close() error {
	_ = ws.WriteMessage(wsClose, []byte{0x03, 0xe8})
	return ws.c.Close()
}
