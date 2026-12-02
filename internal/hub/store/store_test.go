package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/store"
	"github.com/yniverz/pve-multicluster/internal/hub/store/storetest"
)

var ctx = context.Background()

func TestFirstUserOnlyOnce(t *testing.T) {
	s := storetest.New(t)
	u, err := s.CreateFirstUser(ctx, "admin", "hash", time.Now())
	if err != nil || !u.Admin || u.ID == 0 {
		t.Fatalf("first user: %+v %v", u, err)
	}
	if _, err := s.CreateFirstUser(ctx, "other", "hash", time.Now()); !errors.Is(err, store.ErrSetupDone) {
		t.Fatalf("second first user: %v", err)
	}
	if _, err := s.CreateUser(ctx, "admin", "x", false, time.Now()); !errors.Is(err, store.ErrExists) {
		t.Fatalf("duplicate username: %v", err)
	}
	got, err := s.UserByUsername(ctx, "admin")
	if err != nil || got.ID != u.ID {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	if _, err := s.UserByID(ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
}

func TestClusterCRUDAndCascade(t *testing.T) {
	s := storetest.New(t)
	u, _ := s.CreateUser(ctx, "u", "h", false, time.Now())
	c := store.Cluster{ID: "home", Name: "Home", Nodes: []store.Node{
		{URL: "https://a:8006", Fingerprint: "AA"}, {URL: "https://b:8006"},
	}}
	if err := s.CreateCluster(ctx, c, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateCluster(ctx, c, time.Now()); !errors.Is(err, store.ErrExists) {
		t.Fatalf("duplicate cluster: %v", err)
	}
	c.Name = "Home 2"
	c.Nodes = c.Nodes[1:]
	if err := s.UpdateCluster(ctx, c, false); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCluster(ctx, "home")
	if err != nil || got.Name != "Home 2" || len(got.Nodes) != 1 || got.Nodes[0].URL != "https://b:8006" {
		t.Fatalf("get: %+v %v", got, err)
	}
	if err := s.SetClusterVersion(ctx, "home", []byte(`{"release":"9.1"}`)); err != nil {
		t.Fatal(err)
	}
	list, _ := s.ListClusters(ctx)
	if len(list) != 1 || string(list[0].Version) != `{"release":"9.1"}` || len(list[0].Nodes) != 1 {
		t.Fatalf("list: %+v", list)
	}

	if err := s.PutCredential(ctx, store.Credential{UserID: u.ID, ClusterID: "home", Mode: "ticket", PVEUser: "root@pam", Secret: []byte("s"), IssuedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCluster(ctx, "home"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetCredential(ctx, u.ID, "home"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("credential survived cluster delete: %v", err)
	}
	if err := s.DeleteCluster(ctx, "home"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestCredentialEncryptedAtRest(t *testing.T) {
	s := storetest.New(t)
	u, _ := s.CreateUser(ctx, "u", "h", false, time.Now())
	_ = s.CreateCluster(ctx, store.Cluster{ID: "c", Name: "c", Nodes: []store.Node{{URL: "https://a:8006"}}}, time.Now())
	secret := []byte(`{"ticket":"PVE:root@pam:SUPERSECRETTICKET"}`)
	issued := time.Now()
	if err := s.PutCredential(ctx, store.Credential{UserID: u.ID, ClusterID: "c", Mode: "ticket", PVEUser: "root@pam", Secret: secret, IssuedAt: issued}); err != nil {
		t.Fatal(err)
	}
	raw := store.RawSecretForTest(t, s)
	if bytes.Contains(raw, []byte("SUPERSECRETTICKET")) {
		t.Fatal("secret stored in plaintext")
	}
	got, err := s.GetCredential(ctx, u.ID, "c")
	if err != nil || !bytes.Equal(got.Secret, secret) || !got.IssuedAt.Equal(issued) {
		t.Fatalf("get: %+v %v", got, err)
	}

	old, _ := s.CredentialsIssuedBefore(ctx, "ticket", issued.Add(time.Second))
	if len(old) != 1 {
		t.Fatalf("issued before: %d", len(old))
	}
	// Conditional delete only removes the credential it was issued for.
	if err := s.DeleteCredentialIssuedAt(ctx, u.ID, "c", issued.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetCredential(ctx, u.ID, "c"); err != nil {
		t.Fatal("conditional delete removed a newer credential")
	}
	if err := s.DeleteCredentialIssuedAt(ctx, u.ID, "c", issued); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetCredential(ctx, u.ID, "c"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("conditional delete did not remove")
	}
}

func TestSessions(t *testing.T) {
	s := storetest.New(t)
	u, _ := s.CreateUser(ctx, "u", "h", false, time.Now())
	now := time.Now()
	sess := store.Session{IDHash: "h1", UserID: u.ID, CSRF: "c", CreatedAt: now, LastSeen: now}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchSession(ctx, "h1", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := s.SessionByHash(ctx, "h1")
	if err != nil || !got.LastSeen.Equal(now.Add(time.Hour)) {
		t.Fatalf("%+v %v", got, err)
	}
	n, err := s.DeleteExpiredSessions(ctx, now.Add(2*time.Hour), now.Add(-time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("expire: %d %v", n, err)
	}
}

func TestOIDCLinks(t *testing.T) {
	s := storetest.New(t)
	admin, _ := s.CreateFirstUser(ctx, "admin", "hash", time.Now())
	if _, err := s.UserByOIDC(ctx, "https://idp", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("empty subject must not match unlinked users: %v", err)
	}
	if err := s.LinkOIDC(ctx, admin.ID, "https://idp", "sub-1"); err != nil {
		t.Fatal(err)
	}
	got, err := s.UserByOIDC(ctx, "https://idp", "sub-1")
	if err != nil || got.ID != admin.ID || !got.Linked() || !got.HasPassword() {
		t.Fatalf("linked lookup: %+v %v", got, err)
	}
	if _, err := s.UserByOIDC(ctx, "https://other", "sub-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("same subject at another issuer: %v", err)
	}
	// a second user for the same identity is refused, a new one is fine
	if _, err := s.CreateOIDCUser(ctx, "dup", "https://idp", "sub-1", false, time.Now()); !errors.Is(err, store.ErrExists) {
		t.Fatalf("duplicate identity: %v", err)
	}
	if _, err := s.CreateOIDCUser(ctx, "admin", "https://idp", "sub-9", false, time.Now()); !errors.Is(err, store.ErrExists) {
		t.Fatalf("taken username: %v", err)
	}
	bob, err := s.CreateOIDCUser(ctx, "bob", "https://idp", "sub-2", true, time.Now())
	if err != nil || bob.HasPassword() || !bob.Admin || bob.OIDCSubject != "sub-2" {
		t.Fatalf("oidc user: %+v %v", bob, err)
	}
	if err := s.LinkOIDC(ctx, bob.ID, "https://idp", "sub-1"); !errors.Is(err, store.ErrExists) {
		t.Fatalf("link to a taken identity: %v", err)
	}
	if err := s.SetAdmin(ctx, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := s.UnlinkOIDC(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.UserByID(ctx, admin.ID); got.Linked() {
		t.Fatal("still linked")
	}
	if first, _ := s.FirstUser(ctx); first.ID != admin.ID {
		t.Fatalf("first user %+v", first)
	}
	if err := s.SetAdmin(ctx, 999, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
}
