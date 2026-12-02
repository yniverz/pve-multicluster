package mock

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// APT on a node with the shapes of PVE 9.3.1 (probed 2026-11-29): pending updates, changelogs,
// the APT history with terminal logs (9.3+), and the repository files.
//
//   - POST apt/update runs task aptupdate ("starting apt-get update", one line per source).
//   - GET apt/changelog of an unknown package answers 200 with apt's error text ("E: Unable to
//     locate package x"); installed-changelog answers 404 "no changelog found for package 'x'",
//     termlog 404 "no terminal output found for the APT transaction started at T with index I".
//   - Repositories: one digest over all files; POST (path, index, enabled) toggles an entry (an
//     unknown path is 500 "invalid path - p", an unknown index 500 "invalid index - n", a stale
//     digest 500 "detected modified configuration"; without `enabled` nothing changes). PUT handle
//     enables a configured standard repository or appends it (PVE repositories to the file that
//     holds them, Ceph to ceph.sources); an unknown handle is 500 "no standard repository for handle
//     'x' on host product 'pve' and suite 's'". `infos` carry the origin of every entry; warnings
//     about missing or unsuitable repositories are not in the answer (the UI works them out).

type aptPkg struct {
	Package, Source, Title, Desc, Origin, Section, Old, New string
}

type txPkg struct {
	Package, Action, Old, New string
	Auto                      bool
}

type aptTx struct {
	Start      int64
	Index      int
	End        int64
	Cmd, ReqBy string
	Err        string
	Pkgs       []txPkg
	Term       string
}

type aptRepo struct {
	Types, URIs, Suites, Components []string
	Enabled                         bool
	EnabledOpt                      string // deb822 "Enabled:" value as written ("" = not written)
	Comment                         string
}

type aptFile struct {
	Path, Type string // type: list | sources
	Repos      []*aptRepo
}

type nodeApt struct {
	Updates []aptPkg
	History []aptTx // oldest first, as APT logs them
	Files   []*aptFile
}

const (
	pveURI   = "http://download.proxmox.com/debian/pve"
	pveEnt   = "https://enterprise.proxmox.com/debian/pve"
	maintPVE = "Proxmox Support Team <support@proxmox.com>"
)

func (s *Server) cephInstalled() bool {
	for _, st := range s.st.storages {
		if st.Type == "rbd" || st.Type == "cephfs" {
			return true
		}
	}
	return false
}

func (s *Server) aptSuite() string {
	if s.major >= 9 {
		return "trixie"
	}
	return "bookworm"
}

func (s *Server) aptOf(n *node) *nodeApt {
	if s.st.apt == nil {
		s.st.apt = map[string]*nodeApt{}
	}
	if a := s.st.apt[n.Name]; a != nil {
		return a
	}
	suite := s.aptSuite()
	a := &nodeApt{}
	deb := func(uri string, suites []string, comps ...string) *aptRepo {
		return &aptRepo{Types: []string{"deb"}, URIs: []string{uri}, Suites: suites, Components: comps, Enabled: true}
	}
	if s.major >= 9 {
		ent := deb(pveEnt, []string{suite}, "pve-enterprise")
		ent.Enabled, ent.EnabledOpt = false, "no"
		a.Files = []*aptFile{
			{Path: "/etc/apt/sources.list.d/debian.sources", Type: "sources", Repos: []*aptRepo{
				deb("http://deb.debian.org/debian/", []string{suite, suite + "-updates"}, "main", "contrib", "non-free-firmware"),
				deb("http://security.debian.org/debian-security/", []string{suite + "-security"}, "main", "contrib", "non-free-firmware"),
			}},
			{Path: "/etc/apt/sources.list.d/proxmox.sources", Type: "sources", Repos: []*aptRepo{deb(pveURI, []string{suite}, "pve-no-subscription")}},
			{Path: "/etc/apt/sources.list.d/pve-enterprise.sources", Type: "sources", Repos: []*aptRepo{ent}},
		}
		if s.cephInstalled() {
			a.Files = append([]*aptFile{{Path: "/etc/apt/sources.list.d/ceph.sources", Type: "sources",
				Repos: []*aptRepo{deb("http://download.proxmox.com/debian/ceph-tentacle", []string{suite}, "no-subscription")}}}, a.Files...)
		}
	} else {
		ent := deb(pveEnt, []string{suite}, "pve-enterprise")
		ent.Enabled = false
		nosub := deb(pveURI, []string{suite}, "pve-no-subscription")
		nosub.Comment = " Proxmox VE no-subscription repository"
		a.Files = []*aptFile{
			{Path: "/etc/apt/sources.list", Type: "list", Repos: []*aptRepo{
				deb("http://deb.debian.org/debian", []string{suite}, "main", "contrib"),
				deb("http://deb.debian.org/debian", []string{suite + "-updates"}, "main", "contrib"),
				deb("http://security.debian.org", []string{suite + "-security"}, "main", "contrib"),
				nosub,
			}},
			{Path: "/etc/apt/sources.list.d/pve-enterprise.list", Type: "list", Repos: []*aptRepo{ent}},
		}
	}
	mgr := s.ver.version
	next := mgr[:strings.LastIndex(mgr, ".")+1] + strconv.Itoa(atoiDef(mgr[strings.LastIndex(mgr, ".")+1:], 0)+1)
	a.Updates = []aptPkg{
		{"pve-manager", "pve-manager", "Proxmox Virtual Environment Management Tools", "The Proxmox VE management tools.", "Proxmox", "admin", mgr, next},
		{"pve-container", "pve-container", "Proxmox VE Container management tool", "Tool to manage Linux containers on Proxmox VE.", "Proxmox", "perl", "6.1.28", "6.1.29"},
		{"libpve-access-control", "libpve-access-control", "Proxmox VE access control library", "User and permission management for Proxmox VE.", "Proxmox", "perl", "9.2.3", "9.2.4"},
		{"proxmox-kernel-7.0", "proxmox-kernel-7.0", "Latest Proxmox Kernel Image", "Metapackage for the latest Proxmox kernel of the 7.0 series.", "Proxmox", "admin", "7.0.14-30", "7.0.14-31"},
		{"libsubid5", "shadow", "subordinate id handling library -- shared library", "subordinate id handling library -- shared library", "Debian", "libs", "1:4.17.4-2", "1:4.17.4-2+deb13u1"},
		{"passwd", "shadow", "change and administer password and group data", "This package includes passwd, chsh, chfn, and many other programs to maintain password and group data.", "Debian", "admin", "1:4.17.4-2", "1:4.17.4-2+deb13u1"},
		{"tzdata", "tzdata", "time zone and daylight-saving time data", "This package contains data required for the implementation of standard local time for many representative locations around the globe.", "Debian", "localization", "2026a-1", "2026b-0+deb13u1"},
	}
	boot := n.BootTime.Unix()
	a.History = []aptTx{
		{Start: boot - 30*86400, End: boot - 30*86400 + 20, Cmd: "apt-get --no-install-recommends -o Dpkg::Options::=--force-confnew install -- ceph ceph-common ceph-fuse",
			Pkgs: []txPkg{{"ceph", "install", "", "20.2.0-pve1", false}, {"ceph-common", "install", "", "20.2.0-pve1", false},
				{"ceph-fuse", "install", "", "20.2.0-pve1", false}, {"ceph-base", "install", "", "20.2.0-pve1", true}, {"python3-dateutil", "install", "", "2.9.0-4", true}},
			Term: "Selecting previously unselected package ceph-base.\nPreparing to unpack .../ceph-base_20.2.0-pve1_amd64.deb ...\nUnpacking ceph-base (20.2.0-pve1) ...\nSetting up ceph-base (20.2.0-pve1) ...\nSetting up ceph (20.2.0-pve1) ...\nProcessing triggers for man-db (2.13.1-1) ...\n"},
		{Start: boot - 9*86400, End: boot - 9*86400 + 95, Cmd: "apt-get dist-upgrade", ReqBy: "root",
			Pkgs: []txPkg{{"pve-qemu-kvm", "upgrade", "10.1.2-3", "10.1.2-4", false}, {"zfsutils-linux", "upgrade", "2.4.0-pve1", "2.4.1-pve1", false},
				{"libzfs6linux", "upgrade", "2.4.0-pve1", "2.4.1-pve1", true}, {"proxmox-kernel-7.0.14-30-pve-signed", "install", "", "7.0.14-30", true}},
			Term: "Preparing to unpack .../pve-qemu-kvm_10.1.2-4_amd64.deb ...\nUnpacking pve-qemu-kvm (10.1.2-4) over (10.1.2-3) ...\n\x1b[1mSetting up zfsutils-linux (2.4.1-pve1) ...\x1b[0m\nSetting up proxmox-kernel-7.0.14-30-pve-signed (7.0.14-30) ...\nupdate-initramfs: Generating /boot/initrd.img-7.0.14-30-pve\n"},
		{Start: boot - 2*86400, End: boot - 2*86400 + 4, Cmd: "apt-get install -- htop", ReqBy: "root", Err: "Sub-process /usr/bin/dpkg returned an error code (1)",
			Pkgs: []txPkg{{"htop", "install", "", "3.4.1-5", false}}, Term: "Setting up htop (3.4.1-5) ...\ndpkg: error processing package htop (--configure):\n installed htop package post-installation script subprocess returned error exit status 1\n"},
	}
	s.st.apt[n.Name] = a
	return a
}

func atoiDef(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func (c *ctx) aptNode(privs ...string) (*node, *nodeApt, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, nil, err
	}
	if err := c.require("/nodes/"+n.Name, privs...); err != nil {
		return nil, nil, err
	}
	return n, c.s.aptOf(n), nil
}

func handleAptUpdateList(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Audit", "Sys.Modify")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(a.Updates))
	for _, p := range a.Updates {
		out = append(out, map[string]any{"Package": p.Package, "Title": p.Title, "Description": p.Desc, "Origin": p.Origin,
			"Section": p.Section, "Priority": "optional", "Arch": "amd64", "OldVersion": p.Old, "Version": p.New})
	}
	return out, nil
}

func handleAptUpdateRun(c *ctx) (any, *apiError) {
	n, a, err := c.aptNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"notify", "quiet"} {
		if _, err := c.boolParam(k); err != nil {
			return nil, err
		}
	}
	lines := []taskLine{{0, "starting apt-get update"}}
	failed := false
	i := 0
	sub := c.s.subscription(n)["status"] == "active"
	for _, f := range a.Files {
		for _, r := range f.Repos {
			if !r.Enabled {
				continue
			}
			for _, u := range r.URIs {
				for _, su := range r.Suites {
					i++
					at := time.Duration(i) * 100 * time.Millisecond
					if strings.Contains(u, "enterprise.proxmox.com") && !sub {
						lines = append(lines, taskLine{at, fmt.Sprintf("Err:%d %s %s InRelease\n  401  Unauthorized [IP: 203.0.113.10 443]", i, u, su)})
						failed = true
						continue
					}
					lines = append(lines, taskLine{at, fmt.Sprintf("Hit:%d %s %s InRelease", i, strings.TrimSuffix(u, "/"), su)})
				}
			}
		}
	}
	end := time.Duration(i+1) * 100 * time.Millisecond
	lines = append(lines, taskLine{end, "Reading package lists..."})
	if failed {
		lines = append(lines, taskLine{end, "E: Failed to fetch https://enterprise.proxmox.com/debian/pve/dists/" + c.s.aptSuite() + "/InRelease  401  Unauthorized [IP: 203.0.113.10 443]"},
			taskLine{end, "E: The repository 'https://enterprise.proxmox.com/debian/pve " + c.s.aptSuite() + " InRelease' is not signed."})
	}
	t := c.s.startTask(n.Name, "aptupdate", "", c.who.authID(), end+200*time.Millisecond, lines, func() string {
		if failed {
			return "command 'apt-get update' failed: exit code 100"
		}
		return "OK"
	})
	return t.UPID, nil
}

// changelogOf makes up the newest entries of a source package's changelog, newest first.
func changelogOf(source, version, origin string) []map[string]any {
	maint := maintPVE
	dist := "trixie"
	if origin == "Debian" {
		maint, dist = "Debian Maintainers <debian@lists.example>", "trixie-security"
	}
	prev := version + "~prev"
	if i := strings.LastIndexAny(version, ".-"); i > 0 {
		if n, err := strconv.Atoi(version[i+1:]); err == nil && n > 0 {
			prev = version[:i+1] + strconv.Itoa(n-1)
		}
	}
	return []map[string]any{
		{"package": source, "version": version, "distributions": dist, "urgency": "medium", "maintainer": maint,
			"date":    "Wed, 25 Nov 2026 12:37:47 +0100",
			"changes": "  * fix an issue where " + source + " could report a stale state after a\n    failed operation.\n\n  * improve the error message shown when a configuration file cannot be\n    parsed."},
		{"package": source, "version": prev, "distributions": dist, "urgency": "medium", "maintainer": maint,
			"date": "Tue, 10 Nov 2026 09:12:03 +0100", "changes": "  * update translations and documentation."},
	}
}

func changelogText(entries []map[string]any) string {
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "%s (%s) %s; urgency=%s\n\n%s\n\n -- %s  %s\n\n", e["package"], e["version"], e["distributions"],
			e["urgency"], e["changes"], e["maintainer"], e["date"])
	}
	return b.String()
}

func handleAptChangelog(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	name := c.str("name")
	if name == "" {
		return nil, paramErr1("name", "property is missing and it is not optional")
	}
	for _, p := range a.Updates {
		if p.Package == name {
			v := c.str("version")
			if v == "" {
				v = p.New
			}
			return changelogText(changelogOf(p.Source, v, p.Origin)), nil
		}
	}
	return "E: Unable to locate package " + name + "\nE: No packages found\nRC: 100", nil
}

var actionOrder = map[string]int{"upgrade": 0, "downgrade": 1, "install": 2}

// groupChangelogs groups package changes by source package: upgrades first, then downgrades,
// installs and other changes, each sorted by name.
func groupChangelogs(pkgs []txPkg, sourceOf func(string) (string, string)) []any {
	type grp struct {
		source, origin string
		pkgs           []txPkg
	}
	by := map[string]*grp{}
	var order []string
	for _, p := range pkgs {
		src, origin := sourceOf(p.Package)
		g := by[src]
		if g == nil {
			g = &grp{source: src, origin: origin}
			by[src] = g
			order = append(order, src)
		}
		g.pkgs = append(g.pkgs, p)
	}
	rank := func(g *grp) int {
		if r, ok := actionOrder[g.pkgs[0].Action]; ok {
			return r
		}
		return 3
	}
	sort.SliceStable(order, func(i, j int) bool {
		gi, gj := by[order[i]], by[order[j]]
		if rank(gi) != rank(gj) {
			return rank(gi) < rank(gj)
		}
		return order[i] < order[j]
	})
	out := make([]any, 0, len(order))
	for _, src := range order {
		g := by[src]
		ps := make([]any, 0, len(g.pkgs))
		for _, p := range g.pkgs {
			m := map[string]any{"package": p.Package, "action": p.Action, "arch": "amd64"}
			if p.Old != "" {
				m["old-version"] = p.Old
			}
			if p.New != "" {
				m["new-version"] = p.New
			}
			if p.Auto {
				m["automatic"] = 1
			}
			ps = append(ps, m)
		}
		e := map[string]any{"source": src, "packages": ps, "entries": changelogOf(src, g.pkgs[0].New, g.origin)}
		if strings.HasSuffix(g.pkgs[0].Package, "-signed") {
			e["unlisted-version"] = 1
			e["entries"] = changelogOf(src, g.pkgs[0].New, g.origin)[:1]
		}
		if g.pkgs[0].Action == "install" {
			e["entries"] = changelogOf(src, g.pkgs[0].New, g.origin)[:1]
		}
		out = append(out, e)
	}
	return out
}

func handleAptUpdateChangelogs(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	src := map[string][2]string{}
	pkgs := make([]txPkg, 0, len(a.Updates))
	for _, p := range a.Updates {
		src[p.Package] = [2]string{p.Source, p.Origin}
		pkgs = append(pkgs, txPkg{Package: p.Package, Action: "upgrade", Old: p.Old, New: p.New})
	}
	return groupChangelogs(pkgs, func(p string) (string, string) { return src[p][0], src[p][1] }), nil
}

func txJSON(t aptTx, newest bool) map[string]any {
	ps := make([]any, 0, len(t.Pkgs))
	for _, p := range t.Pkgs {
		m := map[string]any{"package": p.Package, "action": p.Action, "arch": "amd64"}
		if p.Old != "" {
			m["old-version"] = p.Old
		}
		if p.New != "" {
			m["new-version"] = p.New
		}
		if p.Auto {
			m["automatic"] = 1
		}
		ps = append(ps, m)
	}
	m := map[string]any{"start-time": t.Start, "command-line": t.Cmd, "packages": ps}
	if t.Index > 0 {
		m["start-index"] = t.Index
	}
	if t.End != 0 {
		m["end-time"] = t.End
	} else if newest {
		m["running"] = 0
	}
	if t.ReqBy != "" {
		m["requested-by"] = t.ReqBy
		m["requested-by-uid"] = 0
	}
	if t.Err != "" {
		m["error"] = t.Err
	}
	return m
}

func handleAptHistory(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	limit, err := c.intParam("limit", 0)
	if err != nil {
		return nil, err
	}
	since, err := c.intParam("since", 0)
	if err != nil {
		return nil, err
	}
	until, err := c.intParam("until", 0)
	if err != nil {
		return nil, err
	}
	pkg := c.str("package")
	var sel []aptTx
	for _, t := range a.History {
		if since != 0 && t.Start < int64(since) || until != 0 && t.Start > int64(until) {
			continue
		}
		if pkg != "" {
			hit := false
			for _, p := range t.Pkgs {
				hit = hit || p.Package == pkg
			}
			if !hit {
				continue
			}
		}
		sel = append(sel, t)
	}
	if limit > 0 && len(sel) > limit {
		sel = sel[len(sel)-limit:]
	}
	out := make([]any, 0, len(sel))
	for i, t := range sel {
		out = append(out, txJSON(t, i == len(sel)-1))
	}
	return out, nil
}

func (c *ctx) aptTx(a *nodeApt) (*aptTx, int64, int, *apiError) {
	st, err := c.intParam("start-time", -1)
	if err != nil {
		return nil, 0, 0, err
	}
	if st < 0 {
		return nil, 0, 0, paramErr1("start-time", "property is missing and it is not optional")
	}
	idx, err := c.intParam("start-index", 0)
	if err != nil {
		return nil, 0, 0, err
	}
	for i := range a.History {
		if a.History[i].Start == int64(st) && a.History[i].Index == idx {
			return &a.History[i], int64(st), idx, nil
		}
	}
	return nil, int64(st), idx, nil
}

func handleAptTermlog(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Syslog")
	if err != nil {
		return nil, err
	}
	f, err := c.enumParam("format", "plain", "plain", "styled")
	if err != nil {
		return nil, err
	}
	t, st, idx, err := c.aptTx(a)
	if err != nil {
		return nil, err
	}
	if t == nil || t.Term == "" {
		return nil, errf(http.StatusNotFound, "no terminal output found for the APT transaction started at %d with index %d", st, idx)
	}
	if f == "plain" {
		return strings.NewReplacer("\x1b[1m", "", "\x1b[0m", "").Replace(t.Term), nil
	}
	return t.Term, nil
}

func handleAptTxChangelogs(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	t, st, idx, err := c.aptTx(a)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, errf(http.StatusNotFound, "no APT transaction started at %d with index %d", st, idx)
	}
	return groupChangelogs(t.Pkgs, func(p string) (string, string) {
		return strings.TrimSuffix(strings.TrimSuffix(p, "-signed"), "linux"), "Proxmox"
	}), nil
}

func handleAptInstalledChangelog(c *ctx) (any, *apiError) {
	n, _, err := c.aptNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	name := c.str("name")
	ver := ""
	for _, p := range c.s.installedPackages() {
		if p[0] == name {
			ver = p[1]
		}
	}
	if ver == "" {
		return nil, errf(http.StatusNotFound, "no changelog found for package '%s'", name)
	}
	_ = n
	entries := changelogOf(name, ver, "Proxmox")
	if since := c.str("since-version"); since != "" {
		for i, e := range entries {
			if e["version"] == since {
				entries = entries[:i]
				break
			}
		}
	}
	if to := c.str("to-version"); to != "" {
		cut := -1
		for i, e := range entries {
			if e["version"] == to {
				cut = i
			}
		}
		if cut >= 0 {
			entries = entries[cut:]
		} else if len(entries) > 0 {
			entries = entries[:1]
		}
	}
	out := make([]any, 0, len(entries))
	for _, e := range entries {
		out = append(out, e)
	}
	return out, nil
}

// installedPackages are the packages apt/versions lists, [name, version].
func (s *Server) installedPackages() [][2]string {
	mgr := s.ver.version
	return [][2]string{
		{"proxmox-ve", mgr}, {"pve-manager", mgr}, {"proxmox-kernel-helper", "9.2.2"}, {"pve-qemu-kvm", "10.1.2-4"},
		{"qemu-server", "9.1.3"}, {"pve-container", "6.0.18"}, {"lxc-pve", "6.0.5-3"}, {"proxmox-backup-client", "4.1.2-1"},
		{"zfsutils-linux", "2.4.1-pve1"}, {"ceph-common", "20.2.0-pve1"},
	}
}

// --- repositories ---

type stdRepo struct {
	handle, name, desc, uri, comp string
	ceph                          bool
}

func (s *Server) standardRepos() []stdRepo {
	out := []stdRepo{
		{"enterprise", "Enterprise", "The stable repository for production systems with a subscription.", pveEnt, "pve-enterprise", false},
		{"no-subscription", "No-Subscription", "Packages for testing and non-production use; no subscription needed.", pveURI, "pve-no-subscription", false},
		{"test", "Test", "The newest packages, for test labs and development.", pveURI, "pve-test", false},
	}
	cephs := []string{"squid", "tentacle"}
	if s.major < 9 {
		cephs = []string{"quincy", "reef", "squid"}
	}
	for _, v := range cephs {
		title := strings.ToUpper(v[:1]) + v[1:]
		out = append(out,
			stdRepo{"ceph-" + v + "-enterprise", "Ceph " + title + " Enterprise", "Production Ceph " + title + " packages for subscription users.", "https://enterprise.proxmox.com/debian/ceph-" + v, "enterprise", true},
			stdRepo{"ceph-" + v + "-no-subscription", "Ceph " + title + " No-Subscription", "Ceph " + title + " packages for non-production use.", "http://download.proxmox.com/debian/ceph-" + v, "no-subscription", true},
			stdRepo{"ceph-" + v + "-test", "Ceph " + title + " Test", "Ceph " + title + " packages before they reach the main repository.", "http://download.proxmox.com/debian/ceph-" + v, "test", true})
	}
	return out
}

func repoMatches(r *aptRepo, uri, comp string) bool {
	for _, u := range r.URIs {
		if strings.TrimSuffix(u, "/") == uri {
			for _, c := range r.Components {
				if c == comp {
					return true
				}
			}
		}
	}
	return false
}

func fileText(f *aptFile) string {
	var b strings.Builder
	for _, r := range f.Repos {
		if f.Type == "list" {
			if r.Comment != "" {
				fmt.Fprintf(&b, "#%s\n", r.Comment)
			}
			if !r.Enabled {
				b.WriteString("# ")
			}
			fmt.Fprintf(&b, "%s %s %s %s\n", strings.Join(r.Types, " "), r.URIs[0], r.Suites[0], strings.Join(r.Components, " "))
			continue
		}
		fmt.Fprintf(&b, "Types: %s\nURIs: %s\nSuites: %s\nComponents: %s\n", strings.Join(r.Types, " "), strings.Join(r.URIs, " "),
			strings.Join(r.Suites, " "), strings.Join(r.Components, " "))
		if r.EnabledOpt != "" {
			fmt.Fprintf(&b, "Enabled: %s\n", r.EnabledOpt)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (a *nodeApt) digest() string {
	h := sha256.New()
	for _, f := range a.Files {
		fmt.Fprintf(h, "%s\n%s", f.Path, fileText(f))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func handleAptRepositories(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Audit")
	if err != nil {
		return nil, err
	}
	files := make([]any, 0, len(a.Files))
	infos := []any{}
	for _, f := range a.Files {
		sum := sha256.Sum256([]byte(fileText(f)))
		dg := make([]int, len(sum))
		for i, b := range sum {
			dg[i] = int(b)
		}
		repos := make([]any, 0, len(f.Repos))
		ft := f.Type
		for i, r := range f.Repos {
			keyring := "/usr/share/keyrings/proxmox-archive-keyring.gpg"
			origin := "Proxmox"
			if strings.Contains(r.URIs[0], "debian.org") {
				keyring, origin = "/usr/share/keyrings/debian-archive-keyring.gpg", "Debian"
			}
			opts := []any{}
			if ft == "sources" {
				opts = append(opts, map[string]any{"Key": "Signed-By", "Values": []string{keyring}})
				if r.EnabledOpt != "" {
					v := "true"
					if !r.Enabled {
						v = "false"
					}
					opts = append(opts, map[string]any{"Key": "Enabled", "Values": []string{v}})
				}
			}
			m := map[string]any{"Types": r.Types, "URIs": r.URIs, "Suites": r.Suites, "Components": r.Components,
				"Enabled": boolInt(r.Enabled), "FileType": ft, "Options": opts}
			if r.Comment != "" {
				m["Comment"] = r.Comment
			}
			repos = append(repos, m)
			infos = append(infos, map[string]any{"path": f.Path, "index": i, "kind": "origin", "message": origin})
		}
		files = append(files, map[string]any{"path": f.Path, "file-type": ft, "digest": dg, "repositories": repos})
	}
	std := []any{}
	for _, sr := range c.s.standardRepos() {
		m := map[string]any{"handle": sr.handle, "name": sr.name, "description": sr.desc}
		for _, f := range a.Files {
			for _, r := range f.Repos {
				if repoMatches(r, sr.uri, sr.comp) {
					m["status"] = boolInt(r.Enabled)
				}
			}
		}
		std = append(std, m)
	}
	return map[string]any{"digest": a.digest(), "files": files, "errors": []any{}, "infos": infos, "standard-repos": std}, nil
}

func (c *ctx) aptDigest(a *nodeApt) *apiError {
	if d := c.str("digest"); d != "" && d != a.digest() {
		return internalErr("detected modified configuration - file changed by other user? Try again.")
	}
	return nil
}

func handleAptRepoToggle(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	if err := c.aptDigest(a); err != nil {
		return nil, err
	}
	path := c.str("path")
	var f *aptFile
	for _, x := range a.Files {
		if x.Path == path {
			f = x
		}
	}
	if f == nil {
		return nil, internalErr("invalid path - %s", path)
	}
	idx, err := c.intParam("index", -1)
	if err != nil {
		return nil, err
	}
	if idx < 0 || idx >= len(f.Repos) {
		return nil, internalErr("invalid index - %d", idx)
	}
	if _, set := c.params["enabled"]; set {
		on, err := c.boolParam("enabled")
		if err != nil {
			return nil, err
		}
		r := f.Repos[idx]
		r.Enabled = on
		if f.Type == "sources" {
			r.EnabledOpt = map[bool]string{true: "true", false: "false"}[on]
		}
	}
	return nil, nil
}

func handleAptRepoAdd(c *ctx) (any, *apiError) {
	_, a, err := c.aptNode("Sys.Modify")
	if err != nil {
		return nil, err
	}
	if err := c.aptDigest(a); err != nil {
		return nil, err
	}
	h := c.str("handle")
	var sr *stdRepo
	for _, x := range c.s.standardRepos() {
		if x.handle == h {
			x := x
			sr = &x
		}
	}
	if sr == nil {
		return nil, internalErr("no standard repository for handle '%s' on host product 'pve' and suite '%s'", h, c.s.aptSuite())
	}
	for _, f := range a.Files {
		for _, r := range f.Repos {
			if repoMatches(r, sr.uri, sr.comp) {
				if !r.Enabled {
					r.Enabled = true
					if f.Type == "sources" {
						r.EnabledOpt = "true"
					}
				}
				return nil, nil
			}
		}
	}
	var target *aptFile
	for _, f := range a.Files {
		for _, r := range f.Repos {
			hit := strings.Contains(r.URIs[0], "/debian/pve")
			if sr.ceph {
				hit = strings.Contains(r.URIs[0], "/debian/ceph-")
			}
			if hit && target == nil {
				target = f
			}
		}
	}
	if target == nil {
		path, ft := "/etc/apt/sources.list.d/proxmox.sources", "sources"
		if sr.ceph {
			path = "/etc/apt/sources.list.d/ceph.sources"
		}
		if c.s.major < 9 {
			path, ft = strings.TrimSuffix(path, ".sources")+".list", "list"
		}
		target = &aptFile{Path: path, Type: ft}
		a.Files = append(a.Files, target)
	}
	target.Repos = append(target.Repos, &aptRepo{Types: []string{"deb"}, URIs: []string{sr.uri}, Suites: []string{c.s.aptSuite()},
		Components: []string{sr.comp}, Enabled: true})
	return nil, nil
}

func (s *Server) aptRoutes(r *router) {
	r.add("GET", "/nodes/{node}/apt", func(c *ctx) (any, *apiError) {
		if _, err := c.node(); err != nil {
			return nil, err
		}
		ids := []string{"changelog", "repositories", "update", "versions"}
		if s.major >= 9 && s.ver.release >= "9.3" {
			ids = append(ids, "history", "installed-changelog", "termlog", "transaction-changelogs", "update-changelogs")
		}
		out := make([]any, 0, len(ids))
		for _, id := range ids {
			out = append(out, map[string]any{"id": id})
		}
		return out, nil
	})
	r.add("GET", "/nodes/{node}/apt/update", handleAptUpdateList)
	r.add("POST", "/nodes/{node}/apt/update", handleAptUpdateRun)
	r.add("GET", "/nodes/{node}/apt/changelog", handleAptChangelog)
	r.add("GET", "/nodes/{node}/apt/repositories", handleAptRepositories)
	r.add("POST", "/nodes/{node}/apt/repositories", handleAptRepoToggle)
	r.add("PUT", "/nodes/{node}/apt/repositories", handleAptRepoAdd)
	// 9.3+
	for _, rt := range []struct {
		path string
		h    handlerFunc
	}{
		{"/nodes/{node}/apt/update-changelogs", handleAptUpdateChangelogs},
		{"/nodes/{node}/apt/history", handleAptHistory},
		{"/nodes/{node}/apt/termlog", handleAptTermlog},
		{"/nodes/{node}/apt/transaction-changelogs", handleAptTxChangelogs},
		{"/nodes/{node}/apt/installed-changelog", handleAptInstalledChangelog},
	} {
		h := rt.h
		r.add("GET", rt.path, func(c *ctx) (any, *apiError) {
			if s.ver.release < "9.3" {
				return nil, errf(http.StatusNotImplemented, "Method 'GET %s' not implemented", strings.Replace(rt.path, "{node}", c.vars["node"], 1))
			}
			return h(c)
		})
	}
}
