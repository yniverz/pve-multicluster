// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
)

// ErrorHeader names the hub's error code on a hub-generated answer under /c/<cluster>/api2/…, so
// the override layer can tell "log in to this cluster" from a PVE error with the same status.
const ErrorHeader = httpx.ErrorHeader

// WriteData answers in PVE's format: /api2/extjs → {"success":1,"data":…}, otherwise {"data":…}.
func WriteData(w http.ResponseWriter, format string, data any) {
	body := map[string]any{"data": data}
	if format == "extjs" {
		body["success"] = 1
	}
	writeJSON(w, http.StatusOK, body)
}

// WriteError answers a hub-generated error in PVE's format, so the stock UI shows it like a PVE
// error: /api2/extjs always with HTTP 200 and success 0, message, status (a string, as PVE sends
// it) and per-field errors; other formats with the HTTP status and {"message", "data": null,
// "errors"}. The hub's code goes into the ErrorHeader.
func WriteError(w http.ResponseWriter, format string, e *httpx.Error) {
	writeJSON(w, errorStatus(format, e), errorBody(format, e, w.Header()))
}

func errorStatus(format string, e *httpx.Error) int {
	if format == "extjs" {
		return http.StatusOK
	}
	return e.Status
}

func errorBody(format string, e *httpx.Error, h http.Header) map[string]any {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	if !strings.HasSuffix(msg, "\n") {
		msg += "\n"
	}
	body := map[string]any{"message": msg, "data": nil}
	if len(e.Fields) > 0 {
		body["errors"] = e.Fields
	}
	if format == "extjs" {
		body["success"] = 0
		body["status"] = strconv.Itoa(e.Status)
	}
	if e.Code != "" {
		h.Set(ErrorHeader, e.Code)
	}
	return body
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	b, _ := json.Marshal(body)
	h := w.Header()
	h.Set("Content-Type", "application/json;charset=UTF-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// formatOf returns the API format of an escaped /c/<cluster>/api2/<format>/… path ("" when the
// path is not one).
func formatOf(escaped string) string {
	segs := strings.SplitN(strings.TrimPrefix(escaped, "/c/"), "/", 4)
	if len(segs) >= 3 && segs[1] == "api2" && Formats[segs[2]] {
		return segs[2]
	}
	return ""
}

// writeErr writes a hub error for a proxied request: in PVE's format when the path names one,
// else as a hub envelope.
func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var e *httpx.Error
	if he, ok := err.(*httpx.Error); ok {
		e = he
	} else {
		httpx.WriteError(w, err)
		return
	}
	if f := formatOf(r.URL.EscapedPath()); f != "" {
		WriteError(w, f, e)
		return
	}
	httpx.WriteError(w, e)
}
