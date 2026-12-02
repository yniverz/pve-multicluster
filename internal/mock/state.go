package mock

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// state holds everything the mock cluster knows. It is guarded by Server.mu.
type state struct {
	clusterName string // "" for a standalone node
	clusterID   string
	configVer   int
	// standalone: the scenario started without a cluster (POST /mock/reset-cluster restores that);
	// coroPeers are corosync members the mock only knows from a join.
	standalone bool
	coroPeers  []*coroPeer
	clusterGen int // counts resets; a create/join task started before one changes nothing

	nodes      []*node
	nodeByName map[string]*node

	guests map[int]*guest

	storages []*storage
	volumes  []*volume

	pools map[string]*pool

	users  map[string]*user
	groups map[string]*group
	roles  map[string]*role
	acl    []*aclEntry
	realms map[string]*realmConf

	// webauthnReg holds pending WebAuthn registrations by challenge; openid the pending OpenID
	// logins by state and the issued authorization codes.
	webauthnReg  map[string]*webauthnPending
	openidStates map[string]*openidPending
	openidCodes  map[string]*openidPending
	realmSync    map[string]*realmSyncJob

	haGroups []*haGroup
	haRules  []*haRule
	haArm    *haArm

	sdn *sdnState

	backupJobs []*backupJob
	replJobs   []*replJob
	// replKept marks "vmid/target" pairs whose replicated volumes were kept when a job was removed;
	// a new job to that target finds them and fails until they are gone.
	replKept map[string]bool

	san sanState

	// firewall holds the firewall files by scope: "cluster", "node/<name>", "vm/<vmid>".
	firewall map[string]*fwConf

	options map[string]any

	acmeAccounts map[string]*acmeAccount
	acmePlugins  []*acmePlugin
	metrics      []*metricServer
	mappings     map[string][]*hwMapping // by kind: pci, usb, dir
	cpuModels    []*cpuModel
	subKeys      map[string]string // node → subscription key set through the API
	notif        []*notifEntity    // notification targets and matchers, built-ins included
	notifSent    []string          // targets a test notification went to

	tasks      []*task
	taskByID   map[string]*task
	clusterLog []*logEntry
	logUID     int

	nextPID int

	nodeSys    map[string]*nodeSys   // DNS, hosts, time zone, services and journal additions by node
	access     []accessRec           // the API access log, oldest first
	certs      map[string]*nodeCerts // node certificates (lazy)
	rootCA     *certCA               // the cluster CA (lazy)
	acmeIssuer *certCA               // signs ACME certificates (lazy)
	apt        map[string]*nodeApt   // APT updates, history and repositories by node (lazy)
	ceph       *cephState            // hyper-converged Ceph (lazy; nil without Ceph storage)
	cephPkgs   map[string]string     // Ceph installed on a node before `pveceph init` (node → version)
	disks      map[string]*nodeDisks // disks, VGs, thin pools, directories and ZFS pools by node (lazy)
	accessSeq  int

	// events are timed state changes (a node going down or coming back); tick runs them.
	events []timedEvent
}

type timedEvent struct {
	at time.Time
	fn func()
}

type node struct {
	Name      string
	ID        int
	IP        string
	Online    bool
	CPUModel  string
	Sockets   int
	Cores     int // physical per node
	Threads   int // logical CPUs
	MemTotal  int64
	SwapTotal int64
	RootTotal int64
	BootTime  time.Time
	Load      float64 // base load factor 0..1
	Network   []map[string]any
	// NetPending is /etc/network/interfaces.new: changes not yet applied (nil: none).
	NetPending []map[string]any
	SSLFP      string
	Config     map[string]string // node config (location, description, …)
	Waking     bool              // a wake-up (Wake-on-LAN, reboot) is scheduled
	// Maintenance is the requested HA node maintenance mode (PUT /nodes/{node}/maintenance, 9.3+).
	Maintenance bool
	// MaintQueued: the request waits for the HA manager's next round (a few seconds on 9.3.1).
	MaintQueued bool
	// Votes and Links (corosync link number → address) default to 1 and link0 = IP.
	Votes int
	Links map[int]string
}

type guest struct {
	VMID      int
	Type      string // qemu | lxc
	Node      string
	Status    string // running | stopped
	QMPStatus string // running | paused | stopped (qemu)
	StartedAt time.Time
	Config    map[string]string
	Pending   map[string]string
	PendDel   []string
	// CIImage holds the Cloud-Init values the drive image was built from, once they differ from
	// the config (nil: the image matches the config).
	CIImage   map[string]string
	Snapshots map[string]*snapshot
	Pool      string
	HA        *haResource
	// IgnoreACPI makes shutdown requests time out (a guest without ACPI
	// handling), to exercise failed tasks.
	IgnoreACPI bool
	Load       float64 // base cpu load 0..1
	MemFrac    float64 // fraction of memory in use while running
}

type snapshot struct {
	Name        string
	Parent      string
	Description string
	SnapTime    int64
	VMState     bool
	Config      map[string]string
}

type storage struct {
	ID       string
	Type     string
	Content  string
	Shared   bool
	Nodes    []string // nil = all nodes
	Total    int64
	BaseUsed int64 // space used by things that are not modelled volumes
	Disabled bool
	Extra    map[string]any // path, vgname, thinpool, server, export, pool, ...
}

func (st *storage) onNode(n string) bool {
	if st.Nodes == nil {
		return true
	}
	for _, x := range st.Nodes {
		if x == n {
			return true
		}
	}
	return false
}

type volume struct {
	VolID   string
	Storage string
	Node    string // "" for shared storage
	Format  string
	Size    int64
	Used    int64
	VMID    int
	Content string // images | rootdir | iso | vztmpl | backup | snippets
	CTime   int64
	Notes   string
	Protect bool
	// backups only
	Conf      map[string]string // the guest config at backup time
	Encrypted string            // PBS: key fingerprint of an encrypted backup
	Verified  string            // PBS: last verify result (ok | failed), "" = never verified
	// import sources (OVA/OVF files, ESXi guests)
	Import *importMeta
}

type pool struct {
	ID       string
	Comment  string
	Storages []string
	Networks []string // SDN entries ('vnet/<zone>/<vnet>[/<tag>|/*]'), 9.3+
}

type user struct {
	ID        string
	Password  string
	Email     string
	FirstName string
	LastName  string
	Comment   string
	Keys      string // Yubico key IDs
	Enable    bool
	Expire    int64
	Groups    []string
	Tokens    map[string]*token
	TFA       []*tfaEntry
	// TOTPFails counts failed TOTP logins; at tfaTOTPLimit the user is TOTP-locked until unlocked.
	TOTPFails      int
	TOTPLocked     bool
	TFALockedUntil int64
}

type token struct {
	ID      string // token name without user part
	Secret  string
	Privsep bool
	Expire  int64
	Comment string
}

type group struct {
	ID      string
	Comment string
}

type role struct {
	ID      string
	Privs   []string
	Special bool
}

type aclEntry struct {
	Path      string
	Type      string // user | group | token
	UGID      string
	Role      string
	Propagate bool
}

type logEntry struct {
	UID  int
	Time int64
	Pri  int
	Tag  string
	PID  int
	Node string
	User string
	Msg  string
}

// configDigest returns a SHA-1 over the serialized guest config, like the
// digest PVE computes over the config file. Any change, including pending
// changes and snapshots, alters it.
func (g *guest) configDigest() string {
	var b strings.Builder
	writeConf(&b, g.Config)
	if len(g.Pending) > 0 || len(g.PendDel) > 0 {
		b.WriteString("[PENDING]\n")
		writeConf(&b, g.Pending)
		if len(g.PendDel) > 0 {
			fmt.Fprintf(&b, "delete: %s\n", strings.Join(g.PendDel, ","))
		}
	}
	for _, name := range sortedKeys(g.Snapshots) {
		fmt.Fprintf(&b, "[%s]\n", name)
		writeConf(&b, g.Snapshots[name].Config)
	}
	sum := sha1.Sum([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func writeConf(b *strings.Builder, m map[string]string) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "%s: %s\n", k, m[k])
	}
}

func (g *guest) name() string {
	if g.Type == "lxc" {
		return g.Config["hostname"]
	}
	return g.Config["name"]
}

func (g *guest) isTemplate() bool { return g.Config["template"] == "1" }

func (g *guest) running() bool { return g.Status == "running" }

// confPath is the pmxcfs path PVE names in "does not exist" errors.
func confPath(nodeName, typ string, vmid int) string {
	dir := "qemu-server"
	if typ == "lxc" {
		dir = "lxc"
	}
	return fmt.Sprintf("nodes/%s/%s/%d.conf", nodeName, dir, vmid)
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
