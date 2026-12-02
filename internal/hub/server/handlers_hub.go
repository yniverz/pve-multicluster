package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
)

// Limits of the hub's own settings.
const (
	maxConsentChars = 10000
	// AuditRetention is how long audit entries are kept.
	AuditRetention = 365 * 24 * time.Hour
	settingConsent = "consent_text"
)

// record appends an audit entry; the user and client come from the request.
// Failures are logged, never shown: the action itself already happened.
func (s *Server) record(r *http.Request, e store.AuditEntry) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	if cur, ok := auth.FromContext(r.Context()); ok {
		if e.UserID == 0 {
			e.UserID = cur.User.ID
		}
		if e.Username == "" {
			e.Username = cur.User.Username
		}
	}
	if e.Client == "" {
		e.Client = s.clientIP(r)
	}
	// the request may be over (proxy responses); the entry must still land
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := s.store.AddAudit(ctx, e); err != nil {
		s.log.Warn("audit log", "action", e.Action, "err", err)
	}
}

// PruneAudit drops audit entries older than the retention period.
func (s *Server) PruneAudit(ctx context.Context) error {
	_, err := s.store.PruneAudit(ctx, time.Now().Add(-AuditRetention))
	return err
}

// handleGetSettings returns the hub-wide settings (admin).
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	consent, err := s.store.Setting(r.Context(), settingConsent)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, map[string]any{"consentText": consent, "startup": s.startupConfig()})
}

// handlePutSettings changes hub-wide settings (admin).
func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ConsentText *string `json:"consentText"`
	}
	if err := httpx.DecodeJSON(w, r, &body); err != nil {
		httpx.WriteError(w, err)
		return
	}
	if body.ConsentText != nil {
		v := strings.TrimSpace(strings.ReplaceAll(*body.ConsentText, "\r\n", "\n"))
		if !utf8.ValidString(v) || utf8.RuneCountInString(v) > maxConsentChars {
			httpx.WriteError(w, httpx.FieldError("consentText", "at most 10000 characters"))
			return
		}
		if err := s.store.SetSetting(r.Context(), settingConsent, v); err != nil {
			httpx.WriteError(w, err)
			return
		}
		detail := "consent text removed"
		if v != "" {
			detail = "consent text changed"
		}
		s.record(r, store.AuditEntry{Action: "settings", Detail: detail})
	}
	s.handleGetSettings(w, r)
}

// handleAudit lists the audit log (admin): ?before=<id>&limit=&q=&cluster=&failed=1.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	list, err := s.store.ListAudit(r.Context(), store.AuditFilter{
		Before:  before,
		Limit:   limit,
		Query:   q.Get("q"),
		Cluster: q.Get("cluster"),
		Failed:  q.Get("failed") == "1",
	})
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteData(w, list)
}
