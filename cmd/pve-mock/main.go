// Command pve-mock serves a stateful fake Proxmox VE API for development and
// tests of pve-multicluster.
//
// Credentials in every scenario:
//
//	root@pam    / mockpass   full access
//	alice@pve   / alicepass  TOTP enabled (code 123456), two recovery keys left (a1ce-0000-0000-0003 and
//	                         a1ce-0000-0000-0008); PVEAuditor on /, PVEVMAdmin on pool "prod" via group "ops"
//	auditor@pve / auditpass  PVEAuditor on /
//	API token root@pam!ci = 00000000-0000-0000-0000-000000000000 (privilege separation off)
//
// With --oidc it also serves a fake OpenID provider over plain HTTP for the
// hub's single sign-on (client "pvemc", secret "pvemc-secret"), with
// the users of oidctest.DefaultUsers.
package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/yniverz/pve-multicluster/internal/mock"
	"github.com/yniverz/pve-multicluster/internal/oidctest"
)

// serveOIDC starts the fake OpenID provider in the background.
func serveOIDC(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	idp := oidctest.New("pvemc", "pvemc-secret", oidctest.DefaultUsers)
	idp.Issuer = "http://" + ln.Addr().String()
	fmt.Printf("fake OpenID provider: issuer %s, client pvemc / pvemc-secret\n", idp.Issuer)
	go func() {
		hs := &http.Server{Handler: idp, ReadHeaderTimeout: 10 * time.Second}
		if err := hs.Serve(ln); err != nil {
			log.Printf("oidc: %v", err)
		}
	}()
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pve-mock:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("pve-mock", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18006", "address to listen on")
	useTLS := fs.Bool("tls", true, "serve HTTPS with an in-memory self-signed certificate")
	scenario := fs.String("scenario", "cluster", "initial state: cluster, single, fresh or big")
	version := fs.String("version", "9.3", "PVE version to imitate: 9.3, 9.1 or 8.4")
	schema := fs.String("schema", "", "path to the PVE API schema.json; enables the generic fallback and parameter checks")
	latency := fs.Duration("latency", 0, "artificial delay added to every request (e.g. 150ms)")
	seed := fs.Int64("seed", 1, "seed for generated data")
	verbose := fs.Bool("v", false, "log every request")
	oidcAddr := fs.String("oidc", "", "also serve a fake OpenID provider on this address (plain HTTP), e.g. 127.0.0.1:18090")
	clusterName := fs.String("cluster-name", "", "rename the scenario's cluster (two mocks of one scenario side by side)")
	certFile := fs.String("cert-file", "", "keep the self-signed certificate (PEM, certificate and key) in this file, so a restart keeps the fingerprint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *oidcAddr != "" {
		if err := serveOIDC(*oidcAddr); err != nil {
			return err
		}
	}

	srv, err := mock.New(mock.Options{
		Scenario:   *scenario,
		Version:    *version,
		Latency:    *latency,
		Seed:       *seed,
		SchemaPath: *schema,
		Logf:       log.Printf,

		ClusterName: *clusterName,
	})
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	var handler http.Handler = srv
	if *verbose {
		handler = logRequests(srv)
	}
	hs := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// pveproxy speaks HTTP/1.1 only; disabling h2 also keeps custom
		// status-line reason phrases working.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}

	scheme := "http"
	if *useTLS {
		host, _, _ := net.SplitHostPort(*listen)
		cert, fp, err := loadOrCreateCert(*certFile, host)
		if err != nil {
			return err
		}
		srv.ServeTLSCert(cert, fp, []string{host})
		hs.TLSConfig = &tls.Config{GetCertificate: srv.GetCertificate, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
		ln = tls.NewListener(ln, hs.TLSConfig)
		scheme = "https"
		fmt.Printf("TLS certificate SHA-256 fingerprint: %s\n", fp)
	}
	name := srv.ClusterName()
	if name == "" {
		name = "(standalone)"
	}
	fmt.Printf("pve-mock PVE %s, scenario %s, cluster %s, nodes %v, %d guests\n", *version, *scenario, name, srv.NodeNames(), srv.GuestCount())
	fmt.Printf("listening on %s://%s/api2/json/\n", scheme, ln.Addr())
	fmt.Println("users: root@pam/mockpass, alice@pve/alicepass (TOTP 123456), auditor@pve/auditpass; token root@pam!ci=" + mock.CITokenSecret)

	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-sig:
		return hs.Close()
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Hijack passes through so error responses can carry PVE's reason phrases.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacking not supported")
	}
	r.status = 0 // written raw; status unknown to the recorder
	return hj.Hijack()
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		h.ServeHTTP(rec, r)
		status := fmt.Sprint(rec.status)
		if rec.status == 0 {
			status = "error" // written raw with a PVE reason phrase
		}
		log.Printf("%s %s %s %s", r.Method, r.URL.RequestURI(), status, time.Since(start).Round(time.Millisecond))
	})
}

// loadOrCreateCert returns the mock's certificate: from file when it exists, else a new
// self-signed one (saved to file when a file is named).
func loadOrCreateCert(file, host string) (tls.Certificate, string, error) {
	if file != "" {
		if cert, err := tls.LoadX509KeyPair(file, file); err == nil {
			sum := sha256.Sum256(cert.Certificate[0])
			return cert, fingerprint(sum[:]), nil
		}
	}
	cert, fp, err := mock.SelfSignedCert([]string{host})
	if err != nil || file == "" {
		return cert, fp, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return cert, fp, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...)
	return cert, fp, os.WriteFile(file, out, 0o600)
}

// fingerprint formats a SHA-256 sum as PVE shows fingerprints (AA:BB:…).
func fingerprint(sum []byte) string {
	h := strings.ToUpper(hex.EncodeToString(sum))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}
