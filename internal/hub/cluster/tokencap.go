// SPDX-License-Identifier: AGPL-3.0-or-later

package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/yniverz/pve-multicluster/internal/hub/pve"
)

// A ticket login answers with PVE's capability summary ("cap"), which the stock UI uses to show
// or hide buttons and tabs; an API token login has none. For tokens the hub builds the same
// summary from PVE's own permission report (GET /access/permissions) with PVE's own mapping
// (PVE::RPCEnvironment::compute_api_permission, 9.3). It only steers what the UI shows: PVE
// checks every request (hard rule 3).

var capRegex = map[string]*regexp.Regexp{
	"vms":     regexp.MustCompile(`^(VM\.|Permissions\.Modify)`),
	"access":  regexp.MustCompile(`^((User|Group)\.|Permissions\.Modify)`),
	"storage": regexp.MustCompile(`^(Datastore\.|Permissions\.Modify)`),
	"nodes":   regexp.MustCompile(`^(Sys\.|Permissions\.Modify)`),
	"sdn":     regexp.MustCompile(`^(SDN\.|Permissions\.Modify)`),
	"dc":      regexp.MustCompile(`^(Sys\.Audit|Sys\.Modify|SDN\.)`),
	"mapping": regexp.MustCompile(`^(Mapping\.|Permissions.Modify)`),
}

var capRequiredPaths = []string{"/", "/nodes", "/access/groups", "/vms", "/storage", "/sdn", "/mapping"}

var topLevelRe = regexp.MustCompile(`^/(\w+)`)

// capFromPermissions maps per-path privileges (path → privilege → anything) to PVE's capability
// summary.
func capFromPermissions(perms map[string]map[string]json.RawMessage) map[string]map[string]int {
	res := map[string]map[string]int{}
	for k := range capRegex {
		res[k] = map[string]int{}
	}
	paths := make([]string, 0, len(perms))
	for p := range perms {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		top := "dc"
		if m := topLevelRe.FindStringSubmatch(path); m != nil {
			top = m[1]
		}
		for priv := range perms[path] {
			if top == "pool" {
				switch {
				case strings.HasPrefix(priv, "VM."):
					res["vms"][priv] = 1
				case strings.HasPrefix(priv, "Datastore."):
					res["storage"][priv] = 1
				case strings.HasPrefix(priv, "SDN."):
					res["sdn"][priv] = 1
				case priv == "Permissions.Modify":
					res["storage"][priv], res["vms"][priv], res["sdn"][priv] = 1, 1, 1
				}
				continue
			}
			if re, ok := capRegex[top]; ok && re.MatchString(priv) {
				res[top][priv] = 1
			}
		}
	}
	return res
}

// tokenCap builds the capability summary of an API token login.
func (m *Manager) tokenCap(ctx context.Context, client *pve.Client, auth pve.Auth) json.RawMessage {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	perms := map[string]map[string]json.RawMessage{}
	// the paths with ACLs (and their parents) …
	if err := client.Call(ctx, http.MethodGet, "/access/permissions", nil, auth, &perms); err != nil {
		m.log.Info("token permissions not readable", "err", err)
		return nil
	}
	// … and the paths compute_api_permission always checks
	for _, p := range capRequiredPaths {
		if _, ok := perms[p]; ok {
			continue
		}
		var one map[string]map[string]json.RawMessage
		if err := client.Call(ctx, http.MethodGet, "/access/permissions", url.Values{"path": {p}}, auth, &one); err == nil {
			for k, v := range one {
				perms[k] = v
			}
		}
	}
	b, err := json.Marshal(capFromPermissions(perms))
	if err != nil {
		return nil
	}
	return b
}
