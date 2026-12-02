package mock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Remote migration (POST /nodes/{node}/{qemu,lxc}/{vmid}/remote_migrate, "EXPERIMENTAL" in PVE).
// Real PVE opens a migration tunnel on the target cluster with the API token from
// target-endpoint and streams the disks through it. The mock keeps the parts a client can
// observe: the parameter checks, the TLS check against the endpoint's fingerprint, the token
// (it must authenticate on the target and carry the target's permissions), the storage and
// bridge mappings, a migration task on the source, and the guest appearing on the target. The
// transfer itself is one mock-only call, POST /mock/receive-guest on the target mock.

// remoteEndpoint is a parsed proxmox-remote property string.
type remoteEndpoint struct {
	host, port, fingerprint string
	token                   string // "user@realm!name=secret"
}

func parseRemoteEndpoint(s string) (remoteEndpoint, error) {
	var e remoteEndpoint
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return e, fmt.Errorf("invalid format - missing key in '%s'", part)
		}
		switch k {
		case "apitoken":
			t, ok := strings.CutPrefix(v, "PVEAPIToken=")
			if !ok {
				return e, errors.New("apitoken: value must start with 'PVEAPIToken='")
			}
			e.token = t
		case "host":
			e.host = v
		case "port":
			if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 65535 {
				return e, fmt.Errorf("port: invalid port '%s'", v)
			}
			e.port = v
		case "fingerprint":
			e.fingerprint = v
		default:
			return e, fmt.Errorf("invalid format - unknown key '%s'", k)
		}
	}
	if e.token == "" {
		return e, errors.New("missing property - 'apitoken'")
	}
	if e.host == "" {
		return e, errors.New("missing property - 'host'")
	}
	if e.port == "" {
		e.port = "8006"
	}
	return e, nil
}

// pairMap is a storage or bridge mapping: "src:dst,..." pairs, a single ID that maps
// everything, or "1" for "same name".
type pairMap struct {
	all   string
	same  bool
	pairs map[string]string
}

func parsePairMap(s string) pairMap {
	m := pairMap{pairs: map[string]string{}}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if src, dst, ok := strings.Cut(p, ":"); ok {
			m.pairs[src] = dst
		} else if p == "1" {
			m.same = true
		} else {
			m.all = p
		}
	}
	return m
}

func (m pairMap) of(src string) (string, bool) {
	if d, ok := m.pairs[src]; ok {
		return d, true
	}
	if m.all != "" {
		return m.all, true
	}
	if m.same {
		return src, true
	}
	return "", false
}

// remoteGuest is what the source mock sends to the target mock.
type remoteGuest struct {
	Type     string            `json:"type"`
	VMID     int               `json:"vmid"`
	Config   map[string]string `json:"config"`
	Sizes    map[string]int64  `json:"sizes"`    // disk key -> size in bytes
	Storages map[string]string `json:"storages"` // disk key -> target storage
	Bridges  map[string]string `json:"bridges"`  // net key -> target bridge
	Running  bool              `json:"running"`
	NewUID   bool              `json:"allowNewUid"`
}

func handleRemoteMigrate(typ string) handlerFunc {
	return func(c *ctx) (any, *apiError) {
		if _, err := c.node(); err != nil {
			return nil, err
		}
		vmid, err := parseVMID(c.vars["vmid"])
		if err != nil {
			return nil, err
		}
		privs := []string{"VM.Audit", "VM.Config.Disk", "VM.Migrate"}
		del, _ := c.boolParam("delete")
		if del {
			privs = append(privs, "VM.Allocate")
		}
		if err := c.require("/vms/"+strconv.Itoa(vmid), privs...); err != nil {
			return nil, err
		}
		g, err := c.guest(typ)
		if err != nil {
			return nil, err
		}
		ep, perr := parseRemoteEndpoint(c.str("target-endpoint"))
		if perr != nil {
			return nil, paramErr1("target-endpoint", perr.Error())
		}
		if err := c.checkLock(g); err != nil {
			return nil, err
		}
		online, _ := c.boolParam("online")
		restart, _ := c.boolParam("restart")
		if g.running() {
			if typ == "qemu" && !online {
				return nil, internalErr("can't migrate running VM without --online")
			}
			if typ == "lxc" && !restart {
				return nil, internalErr("lxc live migration is currently not implemented")
			}
		}
		target := vmid
		if c.has("target-vmid") {
			if target, err = parseVMID(c.str("target-vmid")); err != nil {
				return nil, paramErr1("target-vmid", "invalid VMID")
			}
		}
		s := c.s
		stores, bridges := parsePairMap(c.str("target-storage")), parsePairMap(c.str("target-bridge"))
		rg := remoteGuest{Type: typ, VMID: target, Config: copyMap(g.Config), Sizes: map[string]int64{},
			Storages: map[string]string{}, Bridges: map[string]string{}, Running: g.running()}
		rg.NewUID, _ = c.boolParam("allow-new-uid")
		delete(rg.Config, "lock")
		var problems []string
		for _, k := range guestDisks(g, g.Config) {
			vol := diskVolume(g.Config[k])
			src := strings.SplitN(vol, ":", 2)[0]
			dst, ok := stores.of(src)
			if !ok {
				problems = append(problems, fmt.Sprintf("no target storage mapping for source storage '%s'", src))
				continue
			}
			rg.Storages[k] = dst
			size := parseSize(parseProp(g.Config[k]).get("size"))
			if v := s.findVolume(vol); v != nil && v.Size > 0 {
				size = v.Size
			}
			rg.Sizes[k] = size
		}
		for _, k := range sortedKeys(g.Config) {
			if !strings.HasPrefix(k, "net") || !idxRe.MatchString(k) {
				continue
			}
			br := parseProp(g.Config[k]).get("bridge")
			if br == "" {
				continue
			}
			dst, ok := bridges.of(br)
			if !ok {
				problems = append(problems, fmt.Sprintf("no target bridge mapping for source bridge '%s'", br))
				continue
			}
			rg.Bridges[k] = dst
		}
		if typ == "qemu" {
			for _, k := range sortedKeys(g.Config) {
				if (strings.HasPrefix(k, "hostpci") || strings.HasPrefix(k, "usb")) && !strings.Contains(g.Config[k], "mapping=") {
					return nil, internalErr("can't migrate VM which uses local devices: %s", k)
				}
			}
		}

		kind := guestKind(g)
		ttype := map[string]string{"qemu": "qmigrate", "lxc": "vzmigrate"}[typ]
		g.Config["lock"] = "migrate"
		lines := []taskLine{
			{50 * time.Millisecond, fmt.Sprintf("starting remote migration of %s %d to %s:%s (target VMID %d)", kind, g.VMID, ep.host, ep.port, target)},
		}
		t := s.startTask(g.Node, ttype, strconv.Itoa(g.VMID), c.who.authID(), time.Hour, lines, nil)
		if len(problems) > 0 {
			s.endRemote(t, g, false, false, nil, "ERROR: "+problems[0])
			return t.UPID, nil
		}
		// the transfer runs outside the lock; its outcome ends the task
		go func() {
			res, sendErr := sendRemoteGuest(ep, rg)
			s.mu.Lock()
			defer s.mu.Unlock()
			if sendErr != nil {
				s.endRemote(t, g, false, false, nil, "ERROR: "+sendErr.Error())
				return
			}
			var log []string
			for _, k := range sortedKeys(rg.Storages) {
				log = append(log, fmt.Sprintf("%s: transferred to storage '%s' on %s", k, rg.Storages[k], res.Node))
			}
			for _, k := range sortedKeys(rg.Bridges) {
				log = append(log, fmt.Sprintf("%s: mapped to bridge '%s'", k, rg.Bridges[k]))
			}
			if rg.Running {
				log = append(log, fmt.Sprintf("%s %d started on the target node '%s'", kind, target, res.Node))
			}
			s.endRemote(t, g, true, del, log, "")
		}()
		return t.UPID, nil
	}
}

// endRemote finishes a remote migration task shortly after now: on success the source guest is
// stopped (and removed with delete); a failure leaves it as it was.
func (s *Server) endRemote(t *task, g *guest, ok, del bool, log []string, fail string) {
	at := s.clock.Now().Sub(t.Start)
	for i, l := range log {
		t.lines = append(t.lines, taskLine{at + time.Duration(i+1)*50*time.Millisecond, l})
	}
	if ok {
		t.lines = append(t.lines, taskLine{at + 400*time.Millisecond, "migration finished successfully"})
	} else {
		t.lines = append(t.lines, taskLine{at + 100*time.Millisecond, fail})
	}
	t.End = s.clock.Now().Add(500 * time.Millisecond)
	t.finish = func() string {
		delete(g.Config, "lock")
		if !ok {
			return "migration aborted"
		}
		if g.running() {
			s.doStop(g)
		}
		if del {
			for _, k := range guestDisks(g, g.Config) {
				s.deleteVolume(diskVolume(g.Config[k]))
			}
			delete(s.st.guests, g.VMID)
			delete(s.st.firewall, "vm/"+strconv.Itoa(g.VMID))
		}
		return "OK"
	}
}

type receiveResult struct {
	Node string `json:"node"`
}

// sendRemoteGuest hands the guest to the target mock, checking its certificate against the
// endpoint's fingerprint (or the system roots without one), like PVE's remote connection.
func sendRemoteGuest(ep remoteEndpoint, rg remoteGuest) (receiveResult, error) {
	var out receiveResult
	tc := &tls.Config{}
	if ep.fingerprint != "" {
		want := strings.ToUpper(strings.ReplaceAll(ep.fingerprint, ":", ""))
		tc.InsecureSkipVerify = true // checked against the fingerprint below
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if fmt.Sprintf("%X", sum[:]) != want {
				return errors.New("certificate fingerprint mismatch")
			}
			return nil
		}
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
	defer client.CloseIdleConnections()
	body, _ := json.Marshal(rg)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	u := "https://" + net.JoinHostPort(ep.host, ep.port) + "/mock/receive-guest"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+ep.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return out, fmt.Errorf("failed to connect to the remote endpoint: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var env struct {
		Data    *receiveResult `json:"data"`
		Message string         `json:"message"`
	}
	_ = json.Unmarshal(raw, &env)
	if resp.StatusCode != http.StatusOK || env.Data == nil {
		msg := strings.TrimSpace(env.Message)
		if msg == "" {
			msg = resp.Status
		}
		return out, fmt.Errorf("remote: %s", msg)
	}
	return *env.Data, nil
}

// serveReceiveGuest: POST /mock/receive-guest on the target mock. It checks what the migration
// tunnel needs on the target (VM.Allocate on the new guest, Sys.Incoming on /, space on the
// target storages, the bridges) and creates the guest on the node that answered.
func (s *Server) serveReceiveGuest(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "message": msg})
	}
	if r.Method != http.MethodPost {
		fail(http.StatusMethodNotAllowed, "POST only")
		return
	}
	var rg remoteGuest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rg); err != nil {
		fail(http.StatusBadRequest, "bad request")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tick()
	now := s.clock.Now()
	who, aerr := s.authenticate(r, now)
	if aerr != nil {
		fail(aerr.Status, aerr.Message)
		return
	}
	c := &ctx{s: s, r: r, who: who}
	if err := c.require("/vms/"+strconv.Itoa(rg.VMID), "VM.Allocate"); err != nil {
		fail(err.Status, err.Message)
		return
	}
	if err := c.require("/", "Sys.Incoming"); err != nil {
		fail(err.Status, err.Message)
		return
	}
	if len(s.st.nodes) == 0 {
		fail(http.StatusInternalServerError, "no node")
		return
	}
	n := s.st.nodes[0]
	if s.st.guests[rg.VMID] != nil {
		fail(http.StatusInternalServerError, fmt.Sprintf("unable to create VM %d: config file already exists", rg.VMID))
		return
	}
	var stores []string
	for _, st := range rg.Storages {
		if !slices.Contains(stores, st) {
			stores = append(stores, st)
		}
	}
	slices.Sort(stores)
	for _, st := range stores {
		if err := c.require("/storage/"+st, "Datastore.AllocateSpace"); err != nil {
			fail(err.Status, err.Message)
			return
		}
	}
	for _, k := range sortedKeys(rg.Bridges) {
		br := rg.Bridges[k]
		if _, x := findIface(n.Network, br); x == nil {
			fail(http.StatusInternalServerError, fmt.Sprintf("bridge '%s' does not exist on node '%s'", br, n.Name))
			return
		}
		if err := c.require("/sdn/zones/localnetwork/"+br, "SDN.Use"); err != nil {
			fail(err.Status, err.Message)
			return
		}
	}
	g := &guest{VMID: rg.VMID, Type: rg.Type, Node: n.Name, Status: "stopped", Config: map[string]string{},
		Snapshots: map[string]*snapshot{}, Load: 0.05, MemFrac: 0.4}
	if rg.Type == "qemu" {
		g.QMPStatus = "stopped"
	}
	var made []string
	for _, k := range sortedKeys(rg.Config) {
		v := rg.Config[k]
		if dst, ok := rg.Storages[k]; ok {
			nv, err := s.allocVolume(dst, n.Name, rg.VMID, rg.Type, rg.Sizes[k], now.Unix())
			if err != nil {
				for _, m := range made {
					s.deleteVolume(m)
				}
				fail(err.Status, err.Message)
				return
			}
			made = append(made, nv.VolID)
			p := parseProp(v)
			if p.first != "" {
				p.first = nv.VolID
			} else {
				p.set("volume", nv.VolID)
			}
			v = p.String()
		}
		if br, ok := rg.Bridges[k]; ok {
			p := parseProp(v)
			p.set("bridge", br)
			v = p.String()
		}
		g.Config[k] = v
	}
	if rg.NewUID && rg.Type == "qemu" {
		g.Config["vmgenid"] = s.randomUUID()
	}
	s.st.guests[rg.VMID] = g
	if rg.Running {
		s.doStart(g, now)
	}
	s.addLog(n.Name, who.authID(), 6, "pvedaemon", fmt.Sprintf("<%s> received %s %d through a remote migration", who.authID(), guestKind(g), rg.VMID))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": receiveResult{Node: n.Name}})
}
