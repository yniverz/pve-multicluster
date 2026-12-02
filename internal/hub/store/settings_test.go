package store_test

import (
	"testing"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/store"
	"github.com/yniverz/pve-multicluster/internal/hub/store/storetest"
)

func TestSettings(t *testing.T) {
	s := storetest.New(t)
	if err := s.SetSetting(ctx, "consent", "Be nice"); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Setting(ctx, "consent"); v != "Be nice" {
		t.Fatalf("setting: %q", v)
	}
	_ = s.SetSetting(ctx, "consent", "")
	if v, _ := s.Setting(ctx, "consent"); v != "" {
		t.Fatalf("cleared setting: %q", v)
	}
}

func TestAuditLog(t *testing.T) {
	s := storetest.New(t)
	base := time.Unix(1_800_000_000, 0)
	add := func(i int, e store.AuditEntry) {
		e.At = base.Add(time.Duration(i) * time.Minute)
		if err := s.AddAudit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	add(0, store.AuditEntry{Username: "admin", Action: "login", Client: "10.0.0.1"})
	add(1, store.AuditEntry{UserID: 1, Username: "admin", Action: "pve", Cluster: "lab", Method: "POST", Path: "/api2/json/nodes/pve1/qemu/100/status/start", Status: 200})
	add(2, store.AuditEntry{Username: "eve", Action: "login_failed"})
	add(3, store.AuditEntry{UserID: 1, Username: "admin", Action: "pve", Cluster: "home", Method: "DELETE", Path: "/api2/json/nodes/x/qemu/101", Status: 500})

	all, err := s.ListAudit(ctx, store.AuditFilter{})
	if err != nil || len(all) != 4 || all[0].Path != "/api2/json/nodes/x/qemu/101" || all[3].Action != "login" {
		t.Fatalf("list: %+v %v", all, err)
	}
	if page, _ := s.ListAudit(ctx, store.AuditFilter{Before: all[1].ID, Limit: 1}); len(page) != 1 || page[0].ID != all[2].ID {
		t.Fatalf("paging: %+v", page)
	}
	if l, _ := s.ListAudit(ctx, store.AuditFilter{Cluster: "lab"}); len(l) != 1 || l[0].Status != 200 {
		t.Fatalf("cluster filter: %+v", l)
	}
	if l, _ := s.ListAudit(ctx, store.AuditFilter{Failed: true}); len(l) != 2 {
		t.Fatalf("failed filter: %+v", l)
	}
	if l, _ := s.ListAudit(ctx, store.AuditFilter{Query: "STATUS/start"}); len(l) != 1 {
		t.Fatalf("query: %+v", l)
	}
	if l, _ := s.ListAudit(ctx, store.AuditFilter{Query: "%"}); len(l) != 0 {
		t.Fatalf("wildcards are literal: %+v", l)
	}
	if n, _ := s.PruneAudit(ctx, base.Add(90*time.Second)); n != 2 {
		t.Fatalf("pruned %d", n)
	}
}
