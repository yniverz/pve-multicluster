// Package mock implements a stateful fake of the Proxmox VE HTTP API for
// development and tests. It is written from the public API schema and
// observed API behaviour only.
package mock

import (
	"bufio"
	"crypto/rand"
	"fmt"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options configure a mock server.
type Options struct {
	Scenario   string        // cluster (default), single, big
	Version    string        // 9.1 (default) or 8.4
	Latency    time.Duration // artificial delay per request
	Seed       int64         // seed for generated data (default 1)
	Clock      Clock         // defaults to the wall clock
	SchemaPath string        // optional schema.json enabling the generic fallback and parameter checks
	SchemaJSON []byte        // alternative to SchemaPath (tests)
	Logf       func(format string, args ...any)
	// ClusterName renames the scenario's cluster (two mocks of one scenario side by side).
	ClusterName string
}

type versionInfo struct {
	version, release, repoid, kernel string
}

var versions = map[string]versionInfo{
	"9.3": {"9.3.1", "9.3", "4cbab754", "7.0.14-30-pve"},
	"9.1": {"9.1.1", "9.1", "42a7e1f3", "6.17.2-1-pve"},
	"8.4": {"8.4.14", "8.4", "b502d23c", "6.8.12-16-pve"},
}

// Server is the mock PVE API. It implements http.Handler.
type Server struct {
	opts  Options
	clock Clock
	key   []byte
	// servingCert is the PEM certificate the mock serves over TLS (cmd/pve-mock), shown as the
	// API node's pve-ssl.pem.
	servingCert string
	// tls is the certificate the mock serves (cmd/pve-mock), rotatable by tests.
	tls     *tlsState
	ver     versionInfo
	major   int
	seedStr string
	schema  *apiSchema
	rt      router

	mu       sync.Mutex
	st       *state
	rnd      *mrand.Rand
	consoles map[int]*consoleTicket // by port

	reqlog requestLog
	outage atomic.Bool // API connections are dropped without an answer (node down)
}

// New builds a mock server with the scenario's initial state.
func New(opts Options) (*Server, error) {
	if opts.Scenario == "" {
		opts.Scenario = "cluster"
	}
	if opts.Version == "" {
		opts.Version = "9.3"
	}
	if opts.Seed == 0 {
		opts.Seed = 1
	}
	if opts.Clock == nil {
		opts.Clock = realClock{}
	}
	v, ok := versions[opts.Version]
	if !ok {
		return nil, fmt.Errorf("unsupported version %q (want 9.1 or 8.4)", opts.Version)
	}
	major, _ := strconv.Atoi(strings.SplitN(opts.Version, ".", 2)[0])
	s := &Server{
		opts:    opts,
		clock:   opts.Clock,
		key:     make([]byte, 32),
		ver:     v,
		major:   major,
		seedStr: strconv.FormatInt(opts.Seed, 10),
		rnd:     mrand.New(mrand.NewSource(opts.Seed)),
	}
	if _, err := rand.Read(s.key); err != nil {
		return nil, err
	}
	switch {
	case opts.SchemaJSON != nil:
		sc, err := parseSchema(opts.SchemaJSON)
		if err != nil {
			return nil, err
		}
		s.schema = sc
	case opts.SchemaPath != "":
		sc, err := loadSchemaFile(opts.SchemaPath)
		if err != nil {
			return nil, err
		}
		s.schema = sc
	}
	st, err := buildScenario(s, opts.Scenario)
	if err != nil {
		return nil, err
	}
	s.st = st
	s.registerRoutes()
	return s, nil
}

func (s *Server) logf(format string, args ...any) {
	if s.opts.Logf != nil {
		s.opts.Logf(format, args...)
	}
}

// ClusterName returns the scenario's cluster name ("" for a standalone node).
func (s *Server) ClusterName() string { return s.st.clusterName }

// NodeNames returns the scenario's node names.
func (s *Server) NodeNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, n := range s.st.nodes {
		out = append(out, n.Name)
	}
	return out
}

// GuestCount returns the number of guests in the current state.
func (s *Server) GuestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.st.guests)
}

// SetNodeFingerprint sets the certificate fingerprint reported for all nodes.
func (s *Server) SetNodeFingerprint(fp string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.st.nodes {
		n.SSLFP = fp
	}
}

func (s *Server) registerRoutes() {
	r := &s.rt
	pub := func(rt *route) { rt.public = true }

	r.add("GET", "/", handleRootIndex)
	r.add("GET", "/version", handleVersion)

	// access
	r.add("GET", "/access", handleAccessIndex)
	pub(r.add("GET", "/access/domains", handleDomains))
	pub(r.add("GET", "/access/ticket", func(c *ctx) (any, *apiError) { return nil, nil }))
	pub(r.add("POST", "/access/ticket", handleTicket))
	r.add("GET", "/access/permissions", handlePermissions)
	r.add("GET", "/access/users", handleUsers)
	r.add("GET", "/access/users/{userid}", handleUserGet)
	r.add("GET", "/access/users/{userid}/token", handleUserTokens)
	r.add("POST", "/access/users", handleUserCreate)
	r.add("PUT", "/access/users/{userid}", handleUserUpdate)
	r.add("DELETE", "/access/users/{userid}", handleUserDelete)
	r.add("GET", "/access/users/{userid}/token/{tokenid}", handleTokenGet)
	r.add("POST", "/access/users/{userid}/token/{tokenid}", handleTokenCreate)
	r.add("PUT", "/access/users/{userid}/token/{tokenid}", handleTokenUpdate)
	r.add("DELETE", "/access/users/{userid}/token/{tokenid}", handleTokenDelete)
	r.add("PUT", "/access/password", handlePassword)
	r.add("POST", "/access/groups", handleGroupCreate)
	r.add("GET", "/access/groups/{groupid}", handleGroupGet)
	r.add("PUT", "/access/groups/{groupid}", handleGroupUpdate)
	r.add("DELETE", "/access/groups/{groupid}", handleGroupDelete)
	r.add("POST", "/access/roles", handleRoleCreate)
	r.add("PUT", "/access/roles/{roleid}", handleRoleUpdate)
	r.add("DELETE", "/access/roles/{roleid}", handleRoleDelete)
	r.add("PUT", "/access/acl", handleACLUpdate)
	r.add("GET", "/access/groups", handleGroups)
	r.add("GET", "/access/roles", handleRoles)
	r.add("GET", "/access/roles/{roleid}", handleRoleGet)
	r.add("GET", "/access/acl", handleACL)
	r.add("GET", "/access/tfa", handleTFAList)
	r.add("GET", "/access/tfa/{userid}", handleTFAUser)
	r.add("POST", "/access/tfa/{userid}", handleTFACreate)
	r.add("GET", "/access/tfa/{userid}/{id}", handleTFAEntryGet)
	r.add("PUT", "/access/tfa/{userid}/{id}", handleTFAEntryUpdate)
	r.add("DELETE", "/access/tfa/{userid}/{id}", handleTFAEntryDelete)
	r.add("GET", "/access/users/{userid}/tfa", handleUserTFAInfo)
	r.add("PUT", "/access/users/{userid}/unlock-tfa", handleUnlockTFA)
	r.add("POST", "/access/domains", handleDomainCreate)
	r.add("GET", "/access/domains/{realm}", handleDomainGet)
	r.add("PUT", "/access/domains/{realm}", handleDomainUpdate)
	r.add("DELETE", "/access/domains/{realm}", handleDomainDelete)
	r.add("POST", "/access/domains/{realm}/sync", handleDomainSync)
	pub(r.add("POST", "/access/openid/auth-url", handleOpenIDAuthURL))
	pub(r.add("POST", "/access/openid/login", handleOpenIDLogin))
	r.add("GET", "/cluster/jobs/realm-sync", handleRealmSyncList)
	r.add("GET", "/cluster/jobs/realm-sync/{id}", handleRealmSyncGet)
	r.add("POST", "/cluster/jobs/realm-sync/{id}", handleRealmSyncCreate)
	r.add("PUT", "/cluster/jobs/realm-sync/{id}", handleRealmSyncUpdate)
	r.add("DELETE", "/cluster/jobs/realm-sync/{id}", handleRealmSyncDelete)

	// cluster
	r.add("GET", "/cluster", handleClusterIndex)
	r.add("GET", "/cluster/status", handleClusterStatus)
	r.add("GET", "/cluster/config", handleClusterConfigIndex)
	r.add("POST", "/cluster/config", handleClusterCreate)
	r.add("GET", "/cluster/config/nodes", handleClusterConfigNodes)
	r.add("GET", "/cluster/config/totem", handleClusterTotem)
	r.add("GET", "/cluster/config/qdevice", handleClusterQDevice)
	r.add("GET", "/cluster/config/apiversion", handleClusterAPIVersion)
	r.add("GET", "/cluster/config/join", handleClusterJoinInfo)
	r.add("POST", "/cluster/config/join", handleClusterJoin)
	r.add("GET", "/cluster/resources", handleClusterResources)
	r.add("GET", "/cluster/tasks", handleClusterTasks)
	r.add("GET", "/cluster/log", handleClusterLog)
	r.add("GET", "/cluster/options", handleClusterOptionsGet)
	r.add("PUT", "/cluster/options", handleClusterOptionsPut)
	r.add("GET", "/cluster/nextid", handleNextID)
	r.add("GET", "/cluster/backup", handleBackupJobList)
	r.add("POST", "/cluster/backup", handleBackupJobCreate)
	r.add("GET", "/cluster/backup/{id}", handleBackupJobGet)
	r.add("PUT", "/cluster/backup/{id}", handleBackupJobUpdate)
	r.add("DELETE", "/cluster/backup/{id}", handleBackupJobDelete)
	r.add("GET", "/cluster/backup/{id}/included_volumes", handleBackupJobVolumes)
	r.add("GET", "/cluster/backup-info", handleBackupInfoIndex)
	r.add("GET", "/cluster/backup-info/not-backed-up", handleNotBackedUp)
	r.add("GET", "/cluster/jobs", handleJobsIndex)
	r.add("GET", "/cluster/jobs/schedule-analyze", handleScheduleAnalyze)
	r.add("GET", "/cluster/replication", handleReplList)
	r.add("POST", "/cluster/replication", handleReplCreate)
	r.add("GET", "/cluster/replication/{id}", handleReplGet)
	r.add("PUT", "/cluster/replication/{id}", handleReplUpdate)
	r.add("DELETE", "/cluster/replication/{id}", handleReplDelete)
	r.add("GET", "/nodes/{node}/replication", handleNodeReplList)
	r.add("GET", "/nodes/{node}/replication/{id}", handleNodeReplIndex)
	r.add("GET", "/nodes/{node}/replication/{id}/status", handleNodeReplStatus)
	r.add("GET", "/nodes/{node}/replication/{id}/log", handleNodeReplLog)
	r.add("POST", "/nodes/{node}/replication/{id}/schedule_now", handleNodeReplScheduleNow)
	s.haRoutes(r)
	s.acmeRoutes(r)
	s.metricRoutes(r)
	s.mappingRoutes(r)
	s.cpuModelRoutes(r)
	s.notifRoutes(r)
	s.nodeSysRoutes(r)
	s.netRoutes(r)
	s.certRoutes(r)
	s.aptRoutes(r)
	s.diskRoutes(r)
	s.sdnRoutes(r)
	r.add("GET", "/cluster/sdn/fabrics", handleSDNFabrics).minVer = 9
	r.add("GET", "/cluster/sdn/fabrics/fabric", handleSDNFabricList).minVer = 9
	r.add("GET", "/cluster/sdn/fabrics/all", handleSDNFabricAll).minVer = 9

	s.firewallRoutes(r)

	// pools, storage config
	r.add("GET", "/pools", handlePools)
	r.add("GET", "/pools/{poolid}", handlePoolGet)
	r.add("POST", "/pools", handlePoolCreate)
	r.add("PUT", "/pools", handlePoolUpdate)
	r.add("PUT", "/pools/{poolid}", handlePoolUpdate)
	r.add("DELETE", "/pools", handlePoolDelete)
	r.add("DELETE", "/pools/{poolid}", handlePoolDelete)
	r.add("GET", "/storage", handleStorageList)
	r.add("GET", "/storage/{storage}", handleStorageGet)
	r.add("POST", "/storage", handleStorageCreate)
	r.add("PUT", "/storage/{storage}", handleStorageUpdate)
	r.add("DELETE", "/storage/{storage}", handleStorageDelete)
	r.add("GET", "/plugins/storage/plugin", handlePluginList).minVer = 9
	r.add("GET", "/plugins/storage/plugin/{type}", handlePluginGet).minVer = 9
	r.add("GET", "/nodes/{node}/scan", handleScanIndex)
	r.add("GET", "/nodes/{node}/scan/nfs", handleScanNFS)
	r.add("GET", "/nodes/{node}/scan/cifs", handleScanCIFS)
	r.add("GET", "/nodes/{node}/scan/iscsi", handleScanISCSI)
	r.add("GET", "/nodes/{node}/scan/lvm", handleScanLVM)
	r.add("GET", "/nodes/{node}/scan/lvmthin", handleScanLVMThin)
	r.add("GET", "/nodes/{node}/scan/zfs", handleScanZFS)
	r.add("GET", "/nodes/{node}/scan/pbs", handleScanPBS)
	r.add("GET", "/nodes/{node}/scan/nvmeof", handleScanNVMeoF).minVer = 9
	r.add("GET", "/nodes/{node}/scan/glusterfs", handleScanGluster)
	s.cephRoutes(r)

	// nodes
	r.add("GET", "/nodes", handleNodes)
	r.add("GET", "/nodes/{node}", handleNodeIndex)
	r.add("GET", "/nodes/{node}/status", handleNodeStatus)
	r.add("GET", "/nodes/{node}/version", handleNodeVersion)
	r.add("GET", "/nodes/{node}/rrddata", handleNodeRRD)
	r.add("GET", "/nodes/{node}/disks", handleNodeDisksIndex)
	r.add("GET", "/nodes/{node}/tasks", handleNodeTasks)
	r.add("GET", "/nodes/{node}/tasks/{upid}", handleTaskIndex)
	r.add("DELETE", "/nodes/{node}/tasks/{upid}", handleTaskStop)
	r.add("GET", "/nodes/{node}/tasks/{upid}/status", handleTaskStatus)
	r.add("GET", "/nodes/{node}/tasks/{upid}/log", handleTaskLog)
	r.add("GET", "/nodes/{node}/storage", handleNodeStorage)
	r.add("GET", "/nodes/{node}/storage/{storage}", handleNodeStorageIndex)
	r.add("GET", "/nodes/{node}/storage/{storage}/status", handleNodeStorageStatus)
	r.add("GET", "/nodes/{node}/storage/{storage}/content", handleNodeStorageContent)
	r.add("GET", "/nodes/{node}/storage/{storage}/import-metadata", handleImportMetadata)
	r.add("GET", "/cluster/san/status", handleSanStatus)
	r.add("GET", "/cluster/multipath", handleMultipathIndex)
	r.add("GET", "/cluster/multipath/overrides", handleMPOverridesGet)
	r.add("PUT", "/cluster/multipath/overrides", handleMPOverridesPut)
	r.add("GET", "/cluster/multipath/wwid", handleMPList)
	r.add("POST", "/cluster/multipath/wwid", handleMPCreate)
	r.add("GET", "/cluster/multipath/wwid/{wwid}", handleMPGet)
	r.add("PUT", "/cluster/multipath/wwid/{wwid}", handleMPUpdate)
	r.add("DELETE", "/cluster/multipath/wwid/{wwid}", handleMPDelete)
	r.add("GET", "/nodes/{node}/san", handleNodeSanIndex)
	r.add("GET", "/nodes/{node}/san/iscsi/status", handleIscsiStatus)
	r.add("GET", "/nodes/{node}/san/iscsi/target", handleIscsiTargets)
	r.add("GET", "/nodes/{node}/san/nvmeof/status", handleNvmeStatus)
	r.add("GET", "/nodes/{node}/san/nvmeof/controller", handleNvmeControllers)
	r.add("DELETE", "/nodes/{node}/san/nvmeof/controller/{controller}", handleNvmeDisconnect)
	r.add("GET", "/nodes/{node}/san/luns", handleNodeLUNs)
	r.add("GET", "/nodes/{node}/storage/{storage}/rrddata", handleNodeStorageRRD)
	r.add("POST", "/nodes/{node}/storage/{storage}/content", handleVolumeAlloc)
	r.add("POST", "/nodes/{node}/storage/{storage}/upload", handleUpload)
	r.add("POST", "/nodes/{node}/storage/{storage}/download-url", handleDownloadURL)
	r.add("GET", "/nodes/{node}/storage/{storage}/content/{volume}", handleVolumeGet)
	r.add("PUT", "/nodes/{node}/storage/{storage}/content/{volume}", handleVolumePut)
	r.add("DELETE", "/nodes/{node}/storage/{storage}/content/{volume}", handleVolumeDelete)
	r.add("GET", "/nodes/{node}/storage/{storage}/prunebackups", handlePruneList)
	r.add("DELETE", "/nodes/{node}/storage/{storage}/prunebackups", handlePruneRun)
	r.add("GET", "/nodes/{node}/storage/{storage}/file-restore/list", handleFileRestoreList)
	r.add("GET", "/nodes/{node}/storage/{storage}/file-restore/download", handleFileRestoreDownload)
	r.add("GET", "/nodes/{node}/storage/{storage}/identity", handleStorageIdentity).minVer = 9
	r.add("POST", "/nodes/{node}/vzdump", handleVzdump)
	r.add("GET", "/nodes/{node}/vzdump/defaults", handleVzdumpDefaults)
	r.add("GET", "/nodes/{node}/vzdump/extractconfig", handleExtractConfig)
	r.add("POST", "/nodes/{node}/storage/{storage}/oci-registry-pull", handleOCIPull).minVer = 9
	r.add("GET", "/nodes/{node}/query-oci-repo-tags", handleOCITags).minVer = 9
	r.add("GET", "/nodes/{node}/query-url-metadata", handleQueryURLMetadata)
	r.add("GET", "/nodes/{node}/aplinfo", handleAplinfo)
	r.add("POST", "/nodes/{node}/aplinfo", handleAplDownload)

	for _, typ := range []string{"qemu", "lxc"} {
		base := "/nodes/{node}/" + typ
		g := base + "/{vmid}"
		r.add("GET", base, handleGuestList(typ))
		r.add("GET", g, handleGuestIndex(typ))
		r.add("GET", g+"/config", handleGuestConfigGet(typ))
		r.add("PUT", g+"/config", handleGuestConfigPut(typ))
		r.add("GET", g+"/pending", handleGuestPending(typ))
		r.add("GET", g+"/status", handleGuestStatusIndex(typ))
		r.add("GET", g+"/status/current", handleGuestStatusCurrent(typ))
		for name, pa := range powerActions {
			if typ == "lxc" && pa.lxcType == "" {
				continue
			}
			r.add("POST", g+"/status/"+name, handlePower(typ, name))
		}
		r.add("GET", g+"/rrddata", handleGuestRRD(typ))
		r.add("PUT", g+"/resize", handleResize(typ))
		r.add("DELETE", g, handleDestroy(typ))
		r.add("POST", g+"/clone", handleClone(typ))
		r.add("POST", g+"/template", handleTemplate(typ))
		r.add("POST", g+"/migrate", handleMigrate(typ))
		r.add("POST", g+"/remote_migrate", handleRemoteMigrate(typ))
		r.add("GET", g+"/feature", handleFeature(typ))
		pre := r.add("GET", g+"/migrate", handleMigratePrecondition(typ))
		if typ == "lxc" {
			pre.minVer = 9
		}
		r.add("GET", g+"/snapshot", handleSnapshotList(typ))
		r.add("POST", g+"/snapshot", handleSnapshotCreate(typ))
		r.add("GET", g+"/snapshot/{snapname}", handleSnapshotIndex(typ))
		r.add("DELETE", g+"/snapshot/{snapname}", handleSnapshotDelete(typ))
		r.add("POST", g+"/snapshot/{snapname}/rollback", handleSnapshotRollback(typ))
		r.add("GET", g+"/snapshot/{snapname}/config", handleSnapshotConfigGet(typ))
		r.add("PUT", g+"/snapshot/{snapname}/config", handleSnapshotConfigPut(typ))
	}
	r.add("POST", "/nodes/{node}/qemu", handleQemuCreate)
	r.add("POST", "/nodes/{node}/lxc", handleLxcCreate)
	r.add("POST", "/nodes/{node}/qemu/{vmid}/config", handleQemuConfigPost)
	r.add("POST", "/nodes/{node}/qemu/{vmid}/move_disk", handleMoveDisk("qemu"))
	r.add("GET", "/nodes/{node}/qemu/{vmid}/cloudinit", handleCloudInitGet)
	r.add("PUT", "/nodes/{node}/qemu/{vmid}/cloudinit", handleCloudInitRegenerate)
	r.add("POST", "/nodes/{node}/qemu/{vmid}/monitor", handleMonitor)
	r.add("POST", "/nodes/{node}/lxc/{vmid}/move_volume", handleMoveDisk("lxc"))
	r.add("PUT", "/nodes/{node}/qemu/{vmid}/unlink", handleUnlink)
	r.add("GET", "/nodes/{node}/capabilities/qemu/machines", handleQemuMachines)
	r.add("GET", "/nodes/{node}/capabilities/qemu/cpu", handleQemuCPUModels)
	r.add("GET", "/nodes/{node}/capabilities/qemu/cpu-flags", handleCPUFlags)
	r.add("GET", "/cluster/qemu/cpu-flags", handleClusterCPUFlags).minVer = 9
	r.add("GET", "/nodes/{node}/hardware/usb", handleNodeUSB)
	r.add("GET", "/nodes/{node}/hardware/pci", handleNodePCI)
	r.add("GET", "/nodes/{node}/hardware/pci/{pci-id-or-mapping}/mdev", handleNodePCIMdev)
	r.add("GET", "/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces", handleAgentNetwork)
	r.add("GET", "/nodes/{node}/lxc/{vmid}/interfaces", handleCTInterfaces)
	for _, k := range []string{"qemu", "lxc"} {
		r.add("POST", "/nodes/{node}/"+k+"/{vmid}/termproxy", handleTermproxy(k))
		r.add("POST", "/nodes/{node}/"+k+"/{vmid}/vncproxy", handleVncproxy(k))
		r.add("POST", "/nodes/{node}/"+k+"/{vmid}/spiceproxy", handleSpice(k))
	}
	r.add("GET", "/nodes/{node}/config", handleNodeConfigGet)
	r.add("PUT", "/nodes/{node}/config", handleNodeConfigPut)
	r.add("GET", "/nodes/{node}/subscription", handleNodeSubscription)
	r.add("PUT", "/nodes/{node}/subscription", handleNodeSubscriptionSet)
	r.add("POST", "/nodes/{node}/subscription", handleNodeSubscriptionCheck)
	r.add("DELETE", "/nodes/{node}/subscription", handleNodeSubscriptionDelete)
	r.add("GET", "/nodes/{node}/apt/versions", handleAptVersions)
	r.add("GET", "/nodes/{node}/report", handleNodeReport)
	r.add("GET", "/nodes/{node}/qemu/{vmid}/agent/get-osinfo", handleAgentOSInfo)
	for _, a := range []string{"start", "shutdown", "suspend", "migrate"} {
		r.add("POST", "/nodes/{node}/"+nodeBulkType[a], handleNodeBulk(a))
		r.add("POST", "/cluster/bulk-action/guest/"+a, handleClusterBulk(a)).minVer = 9
	}
	r.add("GET", "/cluster/bulk-action", handleBulkIndex).minVer = 9
	r.add("GET", "/cluster/bulk-action/guest", handleBulkGuestIndex).minVer = 9
	r.add("POST", "/nodes/{node}/wakeonlan", handleWakeOnLAN)
	r.add("POST", "/nodes/{node}/status", handleNodePower)
	r.add("PUT", "/nodes/{node}/maintenance", handleNodeMaintenance)
	r.add("POST", "/nodes/{node}/termproxy", handleTermproxy("node"))
	r.add("POST", "/nodes/{node}/vncshell", handleVncproxy("node"))
	r.add("POST", "/nodes/{node}/spiceshell", handleSpice("node"))
}

// ServeHTTP implements http.Handler for /api2/json/... and /api2/extjs/...
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api2/") {
		if s.outage.Load() {
			dropConnection(w)
			return
		}
		s.reqlog.add(r)
	}
	var f format
	switch {
	case r.URL.Path == "/mock/requests":
		s.reqlog.serve(w, r)
		return
	case r.URL.Path == "/mock/outage":
		s.serveOutage(w, r)
		return
	case strings.HasPrefix(r.URL.Path, "/api2/json/") || r.URL.Path == "/api2/json":
		f = formatJSON
	case strings.HasPrefix(r.URL.Path, "/api2/extjs/") || r.URL.Path == "/api2/extjs":
		f = formatExtJS
	case strings.HasPrefix(r.URL.Path, "/mock-openid/"):
		s.serveOpenIDProvider(w, r)
		return
	case r.URL.Path == "/mock/reset-cluster":
		s.serveResetCluster(w, r)
		return
	case r.URL.Path == "/mock/rotate-cert":
		s.serveRotateCert(w, r)
		return
	case r.URL.Path == "/mock/receive-guest":
		s.serveReceiveGuest(w, r)
		return
	case r.URL.Path == "/mock/set-version":
		s.serveSetVersion(w, r)
		return
	case r.URL.Path == "/":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "pve-mock (PVE %s, scenario %s): API at /api2/json/\n", s.ver.version, s.opts.Scenario)
		return
	default:
		writeWithReason(w, r, http.StatusNotImplemented, "Not Implemented", []byte(`{"data":null}`))
		return
	}

	if s.opts.Latency > 0 {
		select {
		case <-time.After(s.opts.Latency):
		case <-r.Context().Done():
			return
		}
	}

	if f == formatJSON && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/vncwebsocket") && isWebSocketUpgrade(r) {
		s.serveConsoleWS(w, r)
		return
	}

	var authID string
	data, total, aerr := s.handle(r, &authID)
	rec := &recordWriter{ResponseWriter: w, status: http.StatusOK}
	writeResult(rec, r, f, data, total, aerr)
	if aerr != nil {
		rec.status = aerr.Status
	}
	client, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.logAccess(accessRec{Method: r.Method, URI: r.URL.RequestURI(), Client: client, AuthID: authID,
		Status: rec.status, Size: rec.size, Version: fmt.Sprintf("%d.%d", r.ProtoMajor, r.ProtoMinor)})
}

func (s *Server) handle(r *http.Request, authID *string) (any, *int, *apiError) {
	segs, err := splitEscaped(r.URL.EscapedPath())
	if err != nil {
		return nil, nil, errf(http.StatusBadRequest, "invalid path")
	}
	apiPath := "/" + strings.Join(segs, "/")
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}

	params, lists, up, aerr := parseParams(r)
	if aerr != nil {
		return nil, nil, aerr
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.tick()

	hidden := hiddenForVersion(s.major, apiPath, segs)
	var rt *route
	var vars map[string]string
	if !hidden {
		rt, _, vars = s.rt.match(method, segs, s.major)
	}
	// PVE resolves the node name "localhost" to the node that answers (the stock UI uses it,
	// e.g. /nodes/localhost/subscription); here that is the first node, the one /cluster/status
	// marks as local
	if vars["node"] == "localhost" && len(s.st.nodes) > 0 {
		vars["node"] = s.st.nodes[0].Name
	}

	c := &ctx{s: s, r: r, method: method, path: apiPath, vars: vars, params: params, lists: lists, upload: up}
	if rt == nil || !rt.public {
		now := s.clock.Now()
		who, aerr := s.authenticate(r, now)
		if aerr != nil {
			return nil, nil, aerr
		}
		if method != http.MethodGet && who.ViaCookie {
			if !s.verifyCSRF(r.Header.Get("CSRFPreventionToken"), who.UserID, now) {
				return nil, nil, errf(http.StatusUnauthorized, "Permission denied - invalid csrf token")
			}
		}
		c.who = who
		*authID = who.authID()
	}
	if hidden {
		return nil, nil, notImplemented(method, apiPath)
	}
	if rt == nil {
		data, aerr := s.fallback(method, apiPath, segs)
		return data, nil, aerr
	}
	if s.schema != nil {
		if n, _ := s.schema.lookup(segs); n != nil {
			if err := validateParams(n.Info[method], params, vars); err != nil {
				return nil, nil, err
			}
		}
	}
	data, aerr := rt.h(c)
	return data, c.total, aerr
}

// splitEscaped splits the API part of the escaped request path into
// unescaped segments, so values containing encoded slashes stay intact.
func splitEscaped(escaped string) ([]string, error) {
	// Find the API part in the escaped path by stripping the format prefix.
	for _, pfx := range []string{"/api2/json", "/api2/extjs"} {
		if strings.HasPrefix(escaped, pfx) {
			escaped = strings.TrimPrefix(escaped, pfx)
			break
		}
	}
	raw := splitPath(escaped)
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		u, err := url.PathUnescape(seg)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

// recordWriter notes the status and body size of a response for the access log.
type recordWriter struct {
	http.ResponseWriter
	status, size int
}

func (w *recordWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Hijack keeps writeWithReason's custom status phrases working; the status is noted from the
// result instead.
func (w *recordWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hj.Hijack()
}

func (w *recordWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.size += n
	return n, err
}
