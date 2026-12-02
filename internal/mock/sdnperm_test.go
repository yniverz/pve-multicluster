package mock

import (
	"net/url"
	"strings"
	"testing"
)

// 9.3: SDN.Allocate on an SDN path lets a user change that path's ACL, with roles inside their own
// privileges only; VNets as pool members must be applied.
func TestSDNAllocateACLAndVNetMembers(t *testing.T) {
	e := newEnv(t, Options{})
	root := e.login("root@pam", RootPassword)
	e.mustOK(e.do("POST", "/access/roles", root, url.Values{"roleid": {"SdnOwn"}, "privs": {"SDN.Allocate,SDN.Audit"}}))
	e.mustOK(e.do("POST", "/access/roles", root, url.Values{"roleid": {"SdnLook"}, "privs": {"SDN.Audit"}}))
	e.mustOK(e.do("POST", "/access/users", root, url.Values{"userid": {"sdnu@pve"}, "password": {"sdnpass123"}}))
	e.mustOK(e.do("PUT", "/access/acl", root, url.Values{"path": {"/sdn/zones/dmz"}, "roles": {"SdnOwn"}, "users": {"sdnu@pve"}}))
	u := e.login("sdnu@pve", "sdnpass123")

	if l := e.mustOK(e.do("GET", "/access/acl", u, nil)).dataList(t); len(l) != 1 || l[0]["path"] != "/sdn/zones/dmz" {
		t.Fatalf("acl list %v", l)
	}
	wantErr(t, e.do("PUT", "/access/acl", u, url.Values{"path": {"/sdn/zones/dmz"}, "roles": {"PVEAuditor"}, "users": {"sdnu@pve"}}), 500,
		"Cannot add role 'PVEAuditor' - requires 'Permissions.Modify' or superset of privileges.")
	wantErr(t, e.do("PUT", "/access/acl", u, url.Values{"path": {"/sdn/zones/vlans"}, "roles": {"SdnLook"}, "users": {"sdnu@pve"}}), 403,
		"Permission check failed (/sdn/zones/vlans, Permissions.Modify|SDN.Allocate)")
	e.mustOK(e.do("PUT", "/access/acl", u, url.Values{"path": {"/sdn/zones/dmz/dmznet"}, "roles": {"SdnLook"}, "users": {"sdnu@pve"}}))
	wantErr(t, e.do("PUT", "/access/acl", u, url.Values{"path": {"/vms/100"}, "roles": {"SdnLook"}, "users": {"sdnu@pve"}}), 403, "Permissions.Modify)")

	// VNet members
	e.mustOK(e.do("POST", "/pools", root, url.Values{"poolid": {"net"}}))
	wantErr(t, e.do("PUT", "/pools", root, url.Values{"poolid": {"net"}, "network": {"dmznet"}}), 400, "is not a valid network resource")
	wantErr(t, e.do("PUT", "/pools", root, url.Values{"poolid": {"net"}, "network": {"vnet/nope/x"}}), 500, "SDN zone 'nope' does not exist or is not applied")
	e.mustOK(e.do("PUT", "/pools", root, url.Values{"poolid": {"net"}, "network": {"vnet/dmz/dmznet,vnet/vlans/vlan30/*"}}))
	p := e.mustOK(e.do("GET", "/pools/net", root, nil)).dataMap(t)
	m := p["members"].([]any)
	if len(m) != 2 || m[0].(map[string]any)["network-type"] != "vnet" || !strings.Contains(m[1].(map[string]any)["text"].(string), "any VLAN tag") {
		t.Fatalf("members %v", m)
	}
	e.mustOK(e.do("PUT", "/pools", root, url.Values{"poolid": {"net"}, "network": {"vnet/dmz/dmznet,vnet/vlans/vlan30/*"}, "delete": {"1"}}))
	if m := e.mustOK(e.do("GET", "/pools/net", root, nil)).dataMap(t)["members"].([]any); len(m) != 0 {
		t.Fatalf("after delete %v", m)
	}
	old := newEnv(t, Options{Version: "9.1"})
	r := old.login("root@pam", RootPassword)
	old.mustOK(old.do("POST", "/pools", r, url.Values{"poolid": {"net"}}))
	wantErr(t, old.do("PUT", "/pools", r, url.Values{"poolid": {"net"}, "network": {"vnet/dmz/dmznet"}}), 400, "not defined in schema")
}
