package cluster_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/cluster"
	"github.com/yniverz/pve-multicluster/internal/hub/httpx"
	"github.com/yniverz/pve-multicluster/internal/hub/pve"
	"github.com/yniverz/pve-multicluster/internal/hub/pve/pvetest"
	"github.com/yniverz/pve-multicluster/internal/hub/store"
	"github.com/yniverz/pve-multicluster/internal/hub/store/storetest"
)

var ctx = context.Background()

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	m     *cluster.Manager
	st    *store.Store
	fake  *pvetest.Fake
	clock *clock
	user  store.User
}

func setup(t *testing.T) *env {
	t.Helper()
	st := storetest.New(t)
	fake := pvetest.New(t)
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	m, err := cluster.New(ctx, st, cluster.Options{Now: clk.Now, RootCAs: fake.CertPool()})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := st.CreateUser(ctx, "alice", "x", false, clk.Now())
	if _, err := m.Create(ctx, cluster.Input{ID: "home", Name: "Home", Nodes: []cluster.NodeInput{{URL: fake.URL(), Fingerprint: fake.Fingerprint()}}}); err != nil {
		t.Fatal(err)
	}
	return &env{m: m, st: st, fake: fake, clock: clk, user: u}
}

func fieldOf(err error) string {
	var he *httpx.Error
	if errors.As(err, &he) {
		for k := range he.Fields {
			return k
		}
	}
	return ""
}

func TestRegistryValidation(t *testing.T) {
	e := setup(t)
	cases := []struct {
		in    cluster.Input
		field string
	}{
		{cluster.Input{ID: "Bad_ID", Name: "x", Nodes: []cluster.NodeInput{{URL: e.fake.URL()}}}, "id"},
		{cluster.Input{ID: "a", Name: " ", Nodes: []cluster.NodeInput{{URL: e.fake.URL()}}}, "name"},
		{cluster.Input{ID: "a", Name: "x"}, "nodes"},
		{cluster.Input{ID: "a", Name: "x", Nodes: []cluster.NodeInput{{URL: "http://x"}}}, "nodes.0.url"},
		{cluster.Input{ID: "a", Name: "x", Nodes: []cluster.NodeInput{{URL: e.fake.URL(), Fingerprint: "zz"}}}, "nodes.0.fingerprint"},
		{cluster.Input{ID: "a", Name: "x", Nodes: []cluster.NodeInput{{URL: e.fake.URL(), Fingerprint: e.fake.Fingerprint()}, {URL: e.fake.URL(), Fingerprint: e.fake.Fingerprint()}}}, "nodes.1.url"},
	}
	for _, c := range cases {
		if _, err := e.m.Create(ctx, c.in); fieldOf(err) != c.field {
			t.Errorf("%+v: got %v, want field %s", c.in, err, c.field)
		}
	}
	// Duplicate ID.
	_, err := e.m.Create(ctx, cluster.Input{ID: "home", Name: "x", Nodes: []cluster.NodeInput{{URL: e.fake.URL(), Fingerprint: e.fake.Fingerprint()}}})
	var he *httpx.Error
	if !errors.As(err, &he) || he.Status != http.StatusConflict {
		t.Fatalf("duplicate id: %v", err)
	}
	// Update cannot change the ID.
	if _, _, err := e.m.Update(ctx, "home", cluster.Input{ID: "other", Name: "x"}); fieldOf(err) != "id" {
		t.Fatalf("id change: %v", err)
	}
}

// A new node address must never receive the logins made for the old ones (docs/security.md P1).
func TestUpdateWithNewAddressDropsLogins(t *testing.T) {
	e := setup(t)
	if _, err := e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret"); err != nil {
		t.Fatal(err)
	}
	same := cluster.Input{Name: "Home", Nodes: []cluster.NodeInput{{URL: e.fake.URL(), Fingerprint: e.fake.Fingerprint()}}}
	if _, dropped, err := e.m.Update(ctx, "home", same); err != nil || dropped {
		t.Fatalf("rename: dropped %v %v", dropped, err)
	}
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); err != nil {
		t.Fatalf("login lost on a rename: %v", err)
	}
	other := pvetest.New(t)
	moved := cluster.Input{Name: "Home", Nodes: []cluster.NodeInput{{URL: other.URL(), Fingerprint: other.Fingerprint()}}}
	if _, dropped, err := e.m.Update(ctx, "home", moved); err != nil || !dropped {
		t.Fatalf("new address: dropped %v %v", dropped, err)
	}
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); !errors.Is(err, cluster.ErrNoCredential) {
		t.Fatalf("login kept for a new address: %v", err)
	}
	if n := len(other.Requests()); n != 0 {
		t.Fatalf("the new address received %d requests", n)
	}
}

func TestNodeWithoutPinNeedsSystemTrust(t *testing.T) {
	e := setup(t)
	// The manager's root pool trusts the fake, so no pin is fine.
	if _, err := e.m.Create(ctx, cluster.Input{ID: "trusted", Name: "T", Nodes: []cluster.NodeInput{{URL: e.fake.URL()}}}); err != nil {
		t.Fatalf("trusted node: %v", err)
	}
	// A manager using the real system roots refuses the self-signed node.
	strict, _ := cluster.New(ctx, storetest.New(t), cluster.Options{})
	_, err := strict.Create(ctx, cluster.Input{ID: "x", Name: "X", Nodes: []cluster.NodeInput{{URL: e.fake.URL()}}})
	if fieldOf(err) != "nodes.0.fingerprint" {
		t.Fatalf("untrusted node without pin: %v", err)
	}
}

func TestLoginStoresEncryptedTicket(t *testing.T) {
	e := setup(t)
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); !errors.Is(err, cluster.ErrNoCredential) {
		t.Fatalf("before login: %v", err)
	}
	out, err := e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret")
	if err != nil || out.NeedTFA || out.Credential == nil || out.Credential.PVEUser != "root@pam" {
		t.Fatalf("login: %+v %v", out, err)
	}
	c, err := e.m.Credential(ctx, e.user.ID, "home")
	if err != nil || c.Mode != cluster.ModeTicket {
		t.Fatalf("credential: %+v %v", c, err)
	}
	if !c.Expires().Equal(e.clock.Now().Add(2 * time.Hour)) {
		t.Fatalf("expires %v", c.Expires())
	}
	views, _ := e.m.Views(ctx, e.user.ID)
	if len(views) != 1 || views[0].Version == nil || views[0].Version.Release != "9.1" || *views[0].Credential.Mode != "ticket" || !views[0].Reachable {
		b, _ := json.Marshal(views)
		t.Fatalf("views: %s", b)
	}
	if _, err := e.m.Login(ctx, e.user.ID, "home", "root", "pam", "bad"); !strings.Contains(cluster.HTTPError(err).Error(), "pve_auth_failed") {
		t.Fatalf("bad password: %v", cluster.HTTPError(err))
	}
}

func TestTFALogin(t *testing.T) {
	e := setup(t)
	e.fake.SetTOTP("root@pam", "654321")
	if _, err := e.m.CompleteTFA(ctx, e.user.ID, "home", "totp", "654321"); !errors.Is(err, cluster.ErrNoTFAPending) {
		t.Fatalf("tfa without login: %v", err)
	}
	out, err := e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret")
	if err != nil || !out.NeedTFA || string(out.Challenge["totp"]) != "true" {
		t.Fatalf("login: %+v %v", out, err)
	}
	if _, ok := out.Challenge["user"]; ok {
		t.Fatal("unfiltered challenge keys leaked")
	}
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); !errors.Is(err, cluster.ErrNoCredential) {
		t.Fatal("half ticket stored as credential")
	}
	if _, err := e.m.CompleteTFA(ctx, e.user.ID, "home", "totp", "000000"); err == nil {
		t.Fatal("wrong code accepted")
	}
	// The challenge survives a wrong code.
	out, err = e.m.CompleteTFA(ctx, e.user.ID, "home", "totp", "654321")
	if err != nil || out.Credential == nil {
		t.Fatalf("complete: %+v %v", out, err)
	}
	if _, err := e.m.CompleteTFA(ctx, e.user.ID, "home", "totp", "654321"); !errors.Is(err, cluster.ErrNoTFAPending) {
		t.Fatal("challenge reusable after success")
	}
}

func TestTFAYubico(t *testing.T) {
	e := setup(t)
	e.fake.SetTOTP("root@pam", "654321")
	e.fake.SetYubico("root@pam", "ccccccbcgujhingjrdejhgfnuetrgigvejhhgbkugded")
	if _, err := e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.CompleteTFA(ctx, e.user.ID, "home", "yubico", "cccccc-wrong"); err == nil {
		t.Fatal("wrong OTP accepted")
	}
	out, err := e.m.CompleteTFA(ctx, e.user.ID, "home", "yubico", "ccccccbcgujhingjrdejhgfnuetrgigvejhhgbkugded")
	if err != nil || out.Credential == nil {
		t.Fatalf("yubico: %+v %v", out, err)
	}
}

func TestTFAPendingExpires(t *testing.T) {
	e := setup(t)
	e.fake.SetTOTP("root@pam", "1")
	_, _ = e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret")
	e.clock.Add(6 * time.Minute)
	if _, err := e.m.CompleteTFA(ctx, e.user.ID, "home", "totp", "1"); !errors.Is(err, cluster.ErrNoTFAPending) {
		t.Fatalf("expired challenge: %v", err)
	}
}

func TestTicketRenewal(t *testing.T) {
	e := setup(t)
	out, _ := e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret")
	first := out.Credential.Auth.(pve.Ticket).Ticket

	// Not yet due: unchanged.
	e.clock.Add(59 * time.Minute)
	e.m.RenewDue(ctx)
	c, _ := e.m.Credential(ctx, e.user.ID, "home")
	if c.Auth.(pve.Ticket).Ticket != first {
		t.Fatal("renewed before 60 min")
	}
	// Due at 60 min: background pass renews it.
	e.clock.Add(time.Minute)
	e.m.RenewDue(ctx)
	sc, _ := e.st.GetCredential(ctx, e.user.ID, "home")
	if !sc.IssuedAt.Equal(e.clock.Now()) {
		t.Fatalf("not renewed at 60 min (issued %v)", sc.IssuedAt)
	}
	c, _ = e.m.Credential(ctx, e.user.ID, "home")
	if c.Auth.(pve.Ticket).Ticket == first {
		t.Fatal("ticket unchanged after renewal")
	}
	req, _ := e.fake.LastRequest("/api2/json/access/ticket")
	if req.Method != http.MethodPost {
		t.Fatal("renewal did not post to /access/ticket")
	}
}

func TestLazyRenewalOnUse(t *testing.T) {
	e := setup(t)
	out, _ := e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret")
	first := out.Credential.Auth.(pve.Ticket).Ticket
	e.clock.Add(61 * time.Minute)
	c, err := e.m.Credential(ctx, e.user.ID, "home")
	if err != nil || c.Auth.(pve.Ticket).Ticket == first {
		t.Fatalf("lazy renewal: %v", err)
	}
}

func TestRenewalRefusedDropsTicket(t *testing.T) {
	e := setup(t)
	_, _ = e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret")
	e.fake.InvalidateTickets()
	e.clock.Add(time.Hour)
	e.m.RenewDue(ctx)
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); !errors.Is(err, cluster.ErrNoCredential) {
		t.Fatalf("refused ticket kept: %v", err)
	}
}

func TestExpiredTicketDropped(t *testing.T) {
	e := setup(t)
	_, _ = e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret")
	e.clock.Add(2 * time.Hour)
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); !errors.Is(err, cluster.ErrNoCredential) {
		t.Fatalf("expired ticket kept: %v", err)
	}
}

func TestInvalidateOnlyTickets(t *testing.T) {
	e := setup(t)
	e.fake.AddToken("root@pam!hub", "s3cret")
	if _, err := e.m.StoreToken(ctx, e.user.ID, "home", "root@pam!hub", "wrong"); err == nil {
		t.Fatal("wrong token stored")
	}
	c, err := e.m.StoreToken(ctx, e.user.ID, "home", "root@pam!hub", "s3cret")
	if err != nil || c.Mode != cluster.ModeToken || c.PVEUser != "root@pam" {
		t.Fatalf("token: %+v %v", c, err)
	}
	e.m.Invalidate(ctx, c)
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); err != nil {
		t.Fatal("token dropped by Invalidate")
	}
	if err := e.m.Forget(ctx, e.user.ID, "home"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); !errors.Is(err, cluster.ErrNoCredential) {
		t.Fatal("forget did not remove token")
	}
}

func TestTFAResponseString(t *testing.T) {
	for in, want := range map[string]string{`"123456"`: "123456", `{"id": "x", "a": 1}`: `{"id":"x","a":1}`} {
		got, err := cluster.TFAResponseString(json.RawMessage(in))
		if err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{``, `null`, `""`, `12`, `[1]`} {
		if _, err := cluster.TFAResponseString(json.RawMessage(in)); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestDeleteRemovesClient(t *testing.T) {
	e := setup(t)
	_, _ = e.m.Login(ctx, e.user.ID, "home", "root", "pam", "secret")
	if err := e.m.Delete(ctx, "home"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.m.Client("home"); ok {
		t.Fatal("client survived delete")
	}
	if _, err := e.m.Credential(ctx, e.user.ID, "home"); !errors.Is(err, cluster.ErrUnknownCluster) {
		t.Fatalf("credential after delete: %v", err)
	}
}

func TestWrongPinRejectedAtAdd(t *testing.T) {
	e := setup(t)
	wrong := strings.Repeat("00:", 31) + "00"
	_, err := e.m.Create(ctx, cluster.Input{ID: "bad", Name: "Bad", Nodes: []cluster.NodeInput{{URL: e.fake.URL(), Fingerprint: wrong}}})
	if fieldOf(err) != "nodes.0.fingerprint" {
		t.Fatalf("wrong pin accepted: %v", err)
	}
	if !strings.Contains(cluster.HTTPError(err).Error(), e.fake.Fingerprint()) && !strings.Contains(err.Error(), e.fake.Fingerprint()) {
		var he *httpx.Error
		if !errors.As(err, &he) || !strings.Contains(he.Fields["nodes.0.fingerprint"], e.fake.Fingerprint()) {
			t.Fatalf("error does not name the presented fingerprint: %v", err)
		}
	}
	// A pinned node that is offline right now can still be added.
	if _, err := e.m.Create(ctx, cluster.Input{ID: "off", Name: "Off", Nodes: []cluster.NodeInput{{URL: "https://127.0.0.1:1", Fingerprint: wrong}}}); err != nil {
		t.Fatalf("offline pinned node: %v", err)
	}
}

func TestCertificateMismatchError(t *testing.T) {
	err := &pve.UnreachableError{Last: &pve.FingerprintError{Want: "AA", Got: "BB"}}
	he := cluster.HTTPError(err)
	if !strings.Contains(he.Error(), "pve_certificate_mismatch") && !strings.Contains(he.Error(), "does not match") {
		t.Fatalf("got %v", he)
	}
}
