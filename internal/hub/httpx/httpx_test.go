// SPDX-License-Identifier: AGPL-3.0-or-later

package httpx

import (
	"net/http/httptest"
	"testing"
)

func TestWriteErrorSetsCodeHeader(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteError(rec, ErrUnauthorized)
	if rec.Code != 401 || rec.Header().Get(ErrorHeader) != "unauthorized" {
		t.Fatalf("status %d, header %q", rec.Code, rec.Header().Get(ErrorHeader))
	}
}
