package mock

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Cluster configuration (Datacenter → Cluster): the corosync node list, totem and the join
// information as PVE 9.3.1 returns them (numbers as strings), and cluster create/join for a
// standalone node. Create and join are root@pam's (with a ticket). After a join the node takes the
// cluster's auth key, so every ticket it issued before stops working, as on a real node; the mock
// cannot learn the peer's cluster name and calls the cluster "joined".
//
// Not observed (the demo cluster cannot leave its cluster): the standalone answers, the task logs
// and the join checks. They are modelled on the admin guide.

const noCorosync = "Corosync config '/etc/pve/corosync.conf' does not exist - is this node part of a cluster?"

// coroPeer is a cluster member the mock only knows from corosync (the peer of a join).
type coroPeer struct {
	Name  string
	ID    int
	Votes int
	Links map[int]string
	FP    string
}

func nodeLinks(n *node) map[int]string {
	if len(n.Links) > 0 {
		return n.Links
	}
	return map[int]string{0: n.IP}
}

func nodeVotes(n *node) int {
	if n.Votes > 0 {
		return n.Votes
	}
	return 1
}

func linkNumbers(l map[int]string) []int {
	out := make([]int, 0, len(l))
	for k := range l {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

type coroEntry struct {
	name  string
	id    int
	votes int
	links map[int]string
	ip    string
	fp    string
}

func (s *Server) coroNodes() []coroEntry {
	var out []coroEntry
	for _, n := range s.st.nodes {
		out = append(out, coroEntry{n.Name, n.ID, nodeVotes(n), nodeLinks(n), n.IP, n.SSLFP})
	}
	for _, p := range s.st.coroPeers {
		out = append(out, coroEntry{p.Name, p.ID, p.Votes, p.Links, p.Links[0], p.FP})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

func handleClusterConfigIndex(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	return index("name", "nodes", "totem", "join", "qdevice", "apiversion"), nil
}

func handleClusterConfigNodes(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	if c.s.st.clusterName == "" {
		return nil, internalErr(noCorosync)
	}
	out := []map[string]any{}
	for _, n := range c.s.coroNodes() {
		e := map[string]any{"node": n.name, "name": n.name, "nodeid": strconv.Itoa(n.id), "quorum_votes": strconv.Itoa(n.votes)}
		for _, k := range linkNumbers(n.links) {
			e[fmt.Sprintf("ring%d_addr", k)] = n.links[k]
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *Server) totem() map[string]any {
	if s.st.clusterName == "" {
		return map[string]any{}
	}
	ifaces := map[string]any{}
	for _, k := range linkNumbers(nodeLinks(s.st.nodes[0])) {
		ifaces[strconv.Itoa(k)] = map[string]any{"linknumber": strconv.Itoa(k)}
	}
	t := map[string]any{
		"cluster_name": s.st.clusterName, "config_version": strconv.Itoa(s.st.configVer), "interface": ifaces,
		"ip_version": "ipv4-6", "link_mode": "passive", "secauth": "on", "version": "2",
	}
	if s.major >= 9 {
		t["token_coefficient"] = "125"
	}
	return t
}

func handleClusterTotem(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	return c.s.totem(), nil
}

func handleClusterQDevice(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	return map[string]any{}, nil
}

func handleClusterAPIVersion(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	return "1", nil
}

func handleClusterJoinInfo(c *ctx) (any, *apiError) {
	if err := c.require("/", "Sys.Audit"); err != nil {
		return nil, err
	}
	st := c.s.st
	if st.clusterName == "" {
		return nil, internalErr(noCorosync)
	}
	pref := st.nodes[0].Name
	if n := c.str("node"); n != "" {
		if st.nodeByName[n] == nil {
			return nil, internalErr("unknown node '%s'", n)
		}
		pref = n
	}
	list := []map[string]any{}
	for _, n := range c.s.coroNodes() {
		e := map[string]any{"name": n.name, "nodeid": strconv.Itoa(n.id), "quorum_votes": strconv.Itoa(n.votes),
			"pve_addr": n.ip, "pve_fp": n.fp}
		for _, k := range linkNumbers(n.links) {
			e[fmt.Sprintf("ring%d_addr", k)] = n.links[k]
		}
		list = append(list, e)
	}
	sum := sha1.Sum([]byte(fmt.Sprintf("%s/%d/%d", st.clusterName, st.configVer, len(list))))
	out := map[string]any{"totem": c.s.totem(), "config_digest": hex.EncodeToString(sum[:]), "nodelist": list, "preferred_node": pref}
	if c.s.major >= 9 {
		out["pve-version"] = c.s.ver.version
	}
	return out, nil
}

var (
	clusterNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9\-]*$`)
	fingerprintRe = regexp.MustCompile(`^([A-Fa-f0-9]{2}:){31}[A-Fa-f0-9]{2}$`)
)

// rootTicket: create and join have no permission entry in the schema, so only root@pam may call
// them, and not through an API token.
func (c *ctx) rootTicket() *apiError {
	if c.who.UserID != "root@pam" || c.who.TokenName != "" {
		return errf(http.StatusForbidden, "Permission check failed (user != root@pam)")
	}
	return nil
}

// linkParams reads link0..link7 ("<address>[,priority=<n>]").
func (c *ctx) linkParams() (map[int]string, map[int]int, *apiError) {
	addrs, prios := map[int]string{}, map[int]int{}
	for k := 0; k < 8; k++ {
		v := c.str(fmt.Sprintf("link%d", k))
		if v == "" {
			continue
		}
		for _, it := range strings.Split(v, ",") {
			key, val, ok := strings.Cut(it, "=")
			if !ok {
				key, val = "address", it
			}
			switch key {
			case "address":
				addrs[k] = val
			case "priority":
				p, err := strconv.Atoi(val)
				if err != nil || p < 0 || p > 255 {
					return nil, nil, paramErr1(fmt.Sprintf("link%d", k), "invalid format - priority must be between 0 and 255")
				}
				prios[k] = p
			default:
				return nil, nil, paramErr1(fmt.Sprintf("link%d", k), fmt.Sprintf("invalid format - property '%s' not allowed", key))
			}
		}
		if addrs[k] == "" {
			return nil, nil, paramErr1(fmt.Sprintf("link%d", k), "invalid format - missing address")
		}
	}
	return addrs, prios, nil
}

func (c *ctx) standaloneNode() (*node, *apiError) {
	if err := c.rootTicket(); err != nil {
		return nil, err
	}
	if c.s.st.clusterName != "" {
		return nil, internalErr("cluster config '/etc/pve/corosync.conf' already exists")
	}
	return c.s.st.nodes[0], nil
}

func handleClusterCreate(c *ctx) (any, *apiError) {
	n, err := c.standaloneNode()
	if err != nil {
		return nil, err
	}
	name := c.str("clustername")
	if name == "" {
		return nil, paramErr1("clustername", "property is missing and it is not optional")
	}
	if len(name) > 15 || !clusterNameRe.MatchString(name) {
		return nil, paramErr1("clustername", "value does not match the regex pattern")
	}
	links, _, err := c.linkParams()
	if err != nil {
		return nil, err
	}
	if len(links) == 0 {
		links = map[int]string{0: n.IP}
	}
	id, err := c.intParam("nodeid", 1)
	if err != nil {
		return nil, err
	}
	votes, err := c.intParam("votes", 1)
	if err != nil {
		return nil, err
	}
	lines := []taskLine{
		{0, "Writing corosync key to /etc/corosync/authkey"},
		{100 * time.Millisecond, "Writing corosync config to /etc/pve/corosync.conf"},
		{200 * time.Millisecond, "Restart corosync and cluster filesystem"},
	}
	gen := c.s.st.clusterGen
	t := c.s.startTask(n.Name, "clustercreate", name, c.who.authID(), 600*time.Millisecond, lines, func() string {
		st := c.s.st
		if st.clusterGen != gen { // reset in between (tests)
			return "OK"
		}
		st.clusterName, st.configVer = name, 1
		n.ID, n.Votes, n.Links = id, votes, links
		return "OK"
	})
	return t.UPID, nil
}

func handleClusterJoin(c *ctx) (any, *apiError) {
	n, err := c.standaloneNode()
	if err != nil {
		return nil, err
	}
	errs := map[string]string{}
	for _, k := range []string{"hostname", "fingerprint", "password"} {
		if c.str(k) == "" {
			errs[k] = "property is missing and it is not optional"
		}
	}
	if fp := c.str("fingerprint"); fp != "" && !fingerprintRe.MatchString(fp) {
		errs["fingerprint"] = "value does not match the regex pattern"
	}
	if len(errs) > 0 {
		return nil, paramErr(errs)
	}
	links, _, err := c.linkParams()
	if err != nil {
		return nil, err
	}
	if len(links) == 0 {
		links = map[int]string{0: n.IP}
	}
	if len(c.s.st.guests) > 0 {
		return nil, internalErr("detected the following error(s):\n* this host already contains virtual guests")
	}
	id, err := c.intParam("nodeid", 0)
	if err != nil {
		return nil, err
	}
	votes, err := c.intParam("votes", 1)
	if err != nil {
		return nil, err
	}
	host := c.str("hostname")
	lines := []taskLine{{0, fmt.Sprintf("Establishing API connection with host '%s'", host)}}
	if c.str("password") != RootPassword {
		lines = append(lines, taskLine{100 * time.Millisecond, "401 authentication failure"})
		t := c.s.startTask(n.Name, "clusterjoin", "", c.who.authID(), 200*time.Millisecond, lines, func() string {
			return "401 authentication failure"
		})
		return t.UPID, nil
	}
	lines = append(lines,
		taskLine{100 * time.Millisecond, "Login succeeded."},
		taskLine{150 * time.Millisecond, "Request addition of this node"},
		taskLine{300 * time.Millisecond, "Join request OK, finishing setup locally"},
		taskLine{400 * time.Millisecond, "stopping pve-cluster service"},
		taskLine{500 * time.Millisecond, "updated cluster certificates and keys"},
		taskLine{700 * time.Millisecond, fmt.Sprintf("successfully added node '%s' to cluster.", n.Name)},
	)
	gen := c.s.st.clusterGen
	t := c.s.startTask(n.Name, "clusterjoin", "", c.who.authID(), 800*time.Millisecond, lines, func() string {
		st := c.s.st
		if st.clusterGen != gen { // reset in between (tests)
			return "OK"
		}
		if id == 0 {
			id = 2
		}
		st.clusterName, st.configVer = "joined", 2
		n.ID, n.Votes, n.Links = id, votes, links
		peer := strings.NewReplacer(".", "-", ":", "-").Replace(host)
		st.coroPeers = []*coroPeer{{Name: "peer-" + peer, ID: 1, Votes: 1, Links: map[int]string{0: host}, FP: c.str("fingerprint")}}
		// the cluster's auth key replaces the node's: earlier tickets no longer verify
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		c.s.key = key
		return "OK"
	})
	return t.UPID, nil
}

// serveResetCluster (POST /mock/reset-cluster, no login) turns a node that started standalone
// back into one, for tests that create or join a cluster and must leave the mock as they found it.
func (s *Server) serveResetCluster(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.st.standalone {
		http.Error(w, "this scenario did not start standalone", http.StatusConflict)
		return
	}
	s.st.clusterName, s.st.configVer, s.st.coroPeers = "", 0, nil
	s.st.clusterGen++
	for _, n := range s.st.nodes {
		n.ID, n.Votes, n.Links = 1, 0, nil
	}
	// a scenario that started without Ceph forgets an installed and set up Ceph too
	if !s.cephInstalled() {
		s.st.ceph, s.st.cephPkgs = nil, nil
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveSetVersion (POST /mock/set-version, form "version=9.3.2") changes the patch version the
// mock reports, as after a package upgrade; the release (feature set) stays. Tests use it for the
// hub's upgrade notice.
func (s *Server) serveSetVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	v := r.FormValue("version")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !strings.HasPrefix(v, s.ver.release+".") {
		http.Error(w, "version must start with "+s.ver.release+".", http.StatusBadRequest)
		return
	}
	s.ver.version = v
	w.WriteHeader(http.StatusNoContent)
}
