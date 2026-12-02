package auth

import "net/http"

// CSRFHeader carries the session's CSRF token on state-changing requests.
const CSRFHeader = "X-PVEMC-CSRF"

// NeedsCSRF reports whether a request method must carry the CSRF header.
func NeedsCSRF(method string) bool {
	return method != http.MethodGet && method != http.MethodHead
}

// CheckCSRF reports whether r carries the CSRF token of the session.
func CheckCSRF(cur Current, r *http.Request) bool {
	return TokenEqual(cur.Session.CSRF, r.Header.Get(CSRFHeader))
}
