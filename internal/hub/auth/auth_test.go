package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/auth"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
	"github.com/yniverz/pve-multicluster/internal/hub/store/storetest"
)

var cheap = auth.Argon2Params{Memory: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestPasswordHashing(t *testing.T) {
	h, err := auth.HashPassword("correct horse", cheap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("unexpected hash format %q", h)
	}
	if ok, err := auth.VerifyPassword(h, "correct horse"); !ok || err != nil {
		t.Fatalf("verify correct: %v %v", ok, err)
	}
	if ok, _ := auth.VerifyPassword(h, "wrong"); ok {
		t.Fatal("wrong password verified")
	}
	h2, _ := auth.HashPassword("correct horse", cheap)
	if h == h2 {
		t.Fatal("hashes are not salted")
	}
	for _, bad := range []string{"", "plain", "$argon2i$v=19$m=1,t=1,p=1$AA$AA", "$argon2id$v=19$m=0,t=1,p=1$AA$AA", "$argon2id$v=19$m=1024,t=1,p=1$!!$AA"} {
		if _, err := auth.VerifyPassword(bad, "x"); err == nil {
			t.Errorf("malformed hash %q accepted", bad)
		}
	}
}

func TestPasswordDefaultParams(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	h, err := auth.HashPassword("pw", auth.DefaultArgon2)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := auth.VerifyPassword(h, "pw"); !ok {
		t.Fatal("default params do not verify")
	}
}

func newSessions(t *testing.T) (*auth.Sessions, store.User, *time.Time) {
	t.Helper()
	s := storetest.New(t)
	u, err := s.CreateUser(context.Background(), "alice", "x", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	m := auth.NewSessions(s, true)
	m.Now = func() time.Time { return now }
	return m, u, &now
}

func requestWith(cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func TestSessionLifecycle(t *testing.T) {
	m, u, now := newSessions(t)
	w := httptest.NewRecorder()
	cur, err := m.Create(context.Background(), w, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies: %v", cookies)
	}
	c := cookies[0]
	if c.Name != auth.SecureCookieName || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Fatalf("cookie attributes: %+v", c)
	}
	if cur.Session.CSRF == "" || cur.Session.IDHash == c.Value {
		t.Fatal("csrf missing or raw token stored")
	}

	got, err := m.Lookup(requestWith(cookies))
	if err != nil || got.User.ID != u.ID || got.Session.CSRF != cur.Session.CSRF {
		t.Fatalf("lookup: %+v %v", got, err)
	}

	// Sliding idle expiry: activity every 11 h keeps the session alive.
	for range 3 {
		*now = now.Add(11 * time.Hour)
		if _, err := m.Lookup(requestWith(cookies)); err != nil {
			t.Fatalf("session expired despite activity: %v", err)
		}
	}
	// Idle for more than 12 h ends it.
	*now = now.Add(12*time.Hour + time.Second)
	if _, err := m.Lookup(requestWith(cookies)); err != auth.ErrNoSession {
		t.Fatalf("idle session still valid: %v", err)
	}
}

func TestSessionAbsoluteExpiry(t *testing.T) {
	m, u, now := newSessions(t)
	w := httptest.NewRecorder()
	if _, err := m.Create(context.Background(), w, u.ID); err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	for elapsed := time.Duration(0); elapsed < 7*24*time.Hour; elapsed += 10 * time.Hour {
		*now = now.Add(10 * time.Hour)
		_, err := m.Lookup(requestWith(cookies))
		if elapsed+10*time.Hour > 7*24*time.Hour {
			if err != auth.ErrNoSession {
				t.Fatalf("session older than 7 d still valid")
			}
			return
		}
		if err != nil {
			t.Fatalf("lookup at %v: %v", elapsed, err)
		}
	}
}

func TestSessionDestroyAndBadCookies(t *testing.T) {
	m, u, _ := newSessions(t)
	w := httptest.NewRecorder()
	_, _ = m.Create(context.Background(), w, u.ID)
	cookies := w.Result().Cookies()

	w2 := httptest.NewRecorder()
	if err := m.Destroy(w2, requestWith(cookies)); err != nil {
		t.Fatal(err)
	}
	if c := w2.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
		t.Fatalf("destroy did not clear cookie: %+v", c)
	}
	if _, err := m.Lookup(requestWith(cookies)); err != auth.ErrNoSession {
		t.Fatal("destroyed session still valid")
	}
	if _, err := m.Lookup(requestWith([]*http.Cookie{{Name: auth.CookieName, Value: "forged"}})); err != auth.ErrNoSession {
		t.Fatal("forged cookie accepted")
	}
	if _, err := m.Lookup(requestWith(nil)); err != auth.ErrNoSession {
		t.Fatal("missing cookie accepted")
	}
}

func TestCSRF(t *testing.T) {
	cur := auth.Current{Session: store.Session{CSRF: "tok"}}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	if auth.CheckCSRF(cur, r) {
		t.Fatal("missing header accepted")
	}
	r.Header.Set(auth.CSRFHeader, "nope")
	if auth.CheckCSRF(cur, r) {
		t.Fatal("wrong token accepted")
	}
	r.Header.Set(auth.CSRFHeader, "tok")
	if !auth.CheckCSRF(cur, r) {
		t.Fatal("right token rejected")
	}
	if auth.CheckCSRF(auth.Current{}, httptest.NewRequest(http.MethodPost, "/", nil)) {
		t.Fatal("empty session token matched empty header")
	}
	for m, want := range map[string]bool{"GET": false, "HEAD": false, "POST": true, "PUT": true, "DELETE": true, "OPTIONS": true} {
		if auth.NeedsCSRF(m) != want {
			t.Errorf("NeedsCSRF(%s) != %v", m, want)
		}
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := auth.NewLimiter(3, time.Minute)
	l.Now = func() time.Time { return now }
	for range 3 {
		if ok, _ := l.Allow("ip"); !ok {
			t.Fatal("blocked too early")
		}
		l.Fail("ip")
		now = now.Add(time.Second)
	}
	ok, wait := l.Allow("ip")
	if ok || wait <= 0 || wait > time.Minute {
		t.Fatalf("not blocked after 3 failures: %v %v", ok, wait)
	}
	if ok, _ := l.Allow("other"); !ok {
		t.Fatal("unrelated key blocked")
	}
	now = now.Add(wait)
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("still blocked after window")
	}
	l.Fail("ip")
	l.Fail("ip")
	l.Reset("ip")
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("reset did not unblock")
	}
}

func TestSetupToken(t *testing.T) {
	s := auth.NewSetupToken()
	tok := s.Value()
	if len(tok) < 20 {
		t.Fatalf("token too short: %q", tok)
	}
	if s.Check("") || s.Check("wrong") {
		t.Fatal("wrong token accepted")
	}
	if !s.Check(tok) {
		t.Fatal("right token rejected")
	}
	s.Consume()
	if s.Check(tok) || s.Value() != "" {
		t.Fatal("consumed token still valid")
	}
	if auth.NewSetupToken().Value() == tok {
		t.Fatal("tokens repeat")
	}
}

// Signing in on a browser that still presents a session ends that session on the server (A6).
func TestSignInEndsPresentedSession(t *testing.T) {
	m, u, _ := newSessions(t)
	w := httptest.NewRecorder()
	if _, err := m.Create(context.Background(), w, u.ID); err != nil {
		t.Fatal(err)
	}
	old := w.Result().Cookies()
	w2 := httptest.NewRecorder()
	if _, err := m.SignIn(context.Background(), w2, requestWith(old), u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Lookup(requestWith(old)); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("the earlier session still works: %v", err)
	}
	if _, err := m.Lookup(requestWith(w2.Result().Cookies())); err != nil {
		t.Fatalf("new session: %v", err)
	}
}
