// SPDX-License-Identifier: AGPL-3.0-or-later

package mock

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
)

// requestLog records every API request the mock receives, so tests can assert which cluster a
// request went to (several mocks side by side). GET /mock/requests?since=<seq> lists the entries
// after seq; DELETE /mock/requests clears the log.
type requestLog struct {
	mu      sync.Mutex
	seq     int
	entries []loggedRequest
}

type loggedRequest struct {
	Seq    int    `json:"seq"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query,omitempty"`
}

const requestLogMax = 50000

func (l *requestLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	if len(l.entries) >= requestLogMax {
		l.entries = append(l.entries[:0], l.entries[len(l.entries)/2:]...)
	}
	l.entries = append(l.entries, loggedRequest{Seq: l.seq, Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery})
}

func (l *requestLog) serve(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		out := []loggedRequest{}
		for _, e := range l.entries {
			if e.Seq > since {
				out = append(out, e)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": out, "seq": l.seq})
	case http.MethodDelete:
		l.entries = nil
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "GET or DELETE", http.StatusMethodNotAllowed)
	}
}
