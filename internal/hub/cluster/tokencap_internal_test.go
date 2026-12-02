// SPDX-License-Identifier: AGPL-3.0-or-later

package cluster

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestCapFromPermissions(t *testing.T) {
	raw := `{
		"/": {"Sys.Audit": 1, "Sys.Console": 0, "VM.Allocate": 1, "Mapping.Audit": 1},
		"/vms": {"VM.Allocate": 1, "VM.Console": 1, "Sys.Audit": 1},
		"/storage/local": {"Datastore.Audit": 1, "VM.Audit": 1},
		"/access/groups": {"Group.Allocate": 1, "User.Modify": 1, "Sys.Audit": 1},
		"/nodes": {"Sys.Console": 1, "Sys.Audit": 1, "Permissions.Modify": 1},
		"/pool/prod": {"VM.PowerMgmt": 1, "Datastore.AllocateSpace": 1, "SDN.Use": 1, "Permissions.Modify": 1, "Sys.Audit": 1},
		"/sdn/zones/z": {"SDN.Audit": 1},
		"/mapping/pci": {"Mapping.Use": 1},
		"/unknown": {"Sys.Audit": 1}
	}`
	var perms map[string]map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &perms); err != nil {
		t.Fatal(err)
	}
	got := capFromPermissions(perms)
	want := map[string]map[string]int{
		// "/" counts as "dc": only Sys.Audit, Sys.Modify and SDN.* (the "Sys.Console": 0 means
		// "not propagated", it still counts, but dc does not take it)
		"dc":      {"Sys.Audit": 1},
		"vms":     {"VM.Allocate": 1, "VM.Console": 1, "VM.PowerMgmt": 1, "Permissions.Modify": 1},
		"storage": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1, "Permissions.Modify": 1},
		"access":  {"Group.Allocate": 1, "User.Modify": 1},
		"nodes":   {"Sys.Console": 1, "Sys.Audit": 1, "Permissions.Modify": 1},
		"sdn":     {"SDN.Audit": 1, "SDN.Use": 1, "Permissions.Modify": 1},
		"mapping": {"Mapping.Use": 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cap:\n got %v\nwant %v", got, want)
	}
	// nothing readable: every category, empty
	empty := capFromPermissions(nil)
	if len(empty) != 7 || len(empty["vms"]) != 0 {
		t.Fatalf("empty: %v", empty)
	}
}
