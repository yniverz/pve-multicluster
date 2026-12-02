package mock

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// apiError is an error with an HTTP status, PVE style. The message goes into
// the HTTP status line (as pveproxy does) and, with a trailing newline, into
// the body's "message" field. Errors carries per-parameter messages.
type apiError struct {
	Status  int
	Message string
	Errors  map[string]string
}

func (e *apiError) Error() string { return e.Message }

func errf(status int, format string, args ...any) *apiError {
	return &apiError{Status: status, Message: fmt.Sprintf(format, args...)}
}

// paramErr builds PVE's "Parameter verification failed." error.
func paramErr(errs map[string]string) *apiError {
	return &apiError{Status: http.StatusBadRequest, Message: "Parameter verification failed.", Errors: errs}
}

func paramErr1(field, msg string) *apiError {
	return paramErr(map[string]string{field: msg})
}

func permErr(path string, privs ...string) *apiError {
	return errf(http.StatusForbidden, "Permission check failed (%s, %s)", path, strings.Join(privs, "|"))
}

// internalErr mimics an uncaught die() in a PVE API handler: HTTP 500 with
// the message in the status line.
func internalErr(format string, args ...any) *apiError {
	return errf(http.StatusInternalServerError, format, args...)
}

type format int

const (
	formatJSON format = iota
	formatExtJS
)

// writeResult serializes a handler result (or error) in the requested format.
func writeResult(w http.ResponseWriter, r *http.Request, f format, data any, total *int, aerr *apiError) {
	h := w.Header()
	h.Set("Cache-Control", "max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", time.Now().UTC().Format(http.TimeFormat))
	h.Set("Server", "pve-API-daemon/3.0")
	h.Set("Content-Type", "application/json;charset=UTF-8")
	if rf, ok := data.(*rawFile); ok && aerr == nil {
		h.Set("Content-Type", rf.Type)
		h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", rf.Name))
		h.Set("Content-Length", strconv.Itoa(len(rf.Body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rf.Body)
		return
	}

	if f == formatExtJS {
		body := map[string]any{"data": data, "success": 1}
		if total != nil {
			body["total"] = *total
		}
		if aerr != nil {
			body = map[string]any{
				"data":    nil,
				"success": 0,
				"message": strings.TrimRight(aerr.Message, "\n") + "\n",
				"status":  aerr.Status,
			}
			if len(aerr.Errors) > 0 {
				body["errors"] = aerr.Errors
			}
		}
		buf := marshal(body)
		w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf)
		return
	}

	if aerr == nil {
		body := map[string]any{"data": data}
		if x, ok := data.(*withExtra); ok {
			body["data"] = x.Data
			for k, v := range x.Extra {
				body[k] = v
			}
		}
		if total != nil {
			body["total"] = *total
		}
		buf := marshal(body)
		w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf)
		return
	}
	body := map[string]any{"data": nil, "message": strings.TrimRight(aerr.Message, "\n") + "\n"}
	if len(aerr.Errors) > 0 {
		body["errors"] = aerr.Errors
	}
	buf := marshal(body)
	writeWithReason(w, r, aerr.Status, aerr.Message, buf)
}

// writeWithReason writes a response whose HTTP status line carries a custom
// reason phrase, like pveproxy does ("HTTP/1.1 401 authentication failure").
// net/http only writes canonical reason phrases, so on an HTTP/1.x
// connection the response is written raw after hijacking it. Where hijacking
// is not possible (HTTP/2, httptest.ResponseRecorder) it falls back to the
// canonical phrase and an X-PVE-Reason header; the message is in the body
// either way.
func writeWithReason(w http.ResponseWriter, r *http.Request, status int, reason string, body []byte) {
	reason = sanitizeReason(reason)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if hj, ok := w.(http.Hijacker); ok && r.ProtoMajor == 1 {
		conn, rw, err := hj.Hijack()
		if err == nil {
			defer conn.Close()
			writeRaw(rw, status, reason, w.Header(), body)
			return
		}
	}
	w.Header().Set("X-PVE-Reason", reason)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeRaw(rw *bufio.ReadWriter, status int, reason string, h http.Header, body []byte) {
	fmt.Fprintf(rw, "HTTP/1.1 %d %s\r\n", status, reason)
	h.Set("Connection", "close")
	h.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	_ = h.Write(rw)
	_, _ = rw.WriteString("\r\n")
	_, _ = rw.Write(body)
	_ = rw.Flush()
}

func sanitizeReason(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 {
			return ' '
		}
		return r
	}, s)
	if s == "" {
		return "error"
	}
	return s
}

// marshal encodes like PVE's JSON writer: no HTML escaping of <, > and &.
func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n")
}

// withExtra is a result with further top-level keys next to `data` (the network list's `changes`).
type withExtra struct {
	Data  any
	Extra map[string]any
}
