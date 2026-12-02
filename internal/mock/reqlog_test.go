// SPDX-License-Identifier: AGPL-3.0-or-later

package mock

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequestLog(t *testing.T) {
	s, err := New(Options{ClusterName: "branch"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api2/json/access/domains", "/api2/json/version?x=1"} {
		s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mock/requests?since=1", nil))
	var out struct {
		Data []loggedRequest `json:"data"`
		Seq  int             `json:"seq"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Seq != 2 || len(out.Data) != 1 || out.Data[0].Path != "/api2/json/version" || out.Data[0].Query != "x=1" {
		t.Fatalf("log = %+v", out)
	}
	s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/mock/requests", nil))
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mock/requests", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Data) != 0 {
		t.Fatalf("after clear: %s", rec.Body.String())
	}
	if got := s.ClusterName(); got != "branch" {
		t.Fatalf("cluster name %q", got)
	}
}
