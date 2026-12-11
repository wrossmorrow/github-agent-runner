package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/cert"
)

// TestServeConnectRotatesCertWithoutRestart stands up serveConnect
// against a temp cert dir, completes a TLS handshake, rewrites the cert
// files in place, and asserts a subsequent handshake presents the new
// leaf (different serial) without restarting the server.
func TestServeConnectRotatesCertWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	mintAndSerial := func(t *testing.T) *big.Int {
		t.Helper()
		res, err := cert.Generate(cert.Options{
			OutDir:      dir,
			DNSNames:    []string{"egress-gate.egress-gate.svc"},
			IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			Validity:    time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		certPEM, err := os.ReadFile(res.Cert)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(certPEM)
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return leaf.SerialNumber
	}

	oldSerial := mintAndSerial(t)
	pair, err := cert.NewDynamicFilePair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}

	// Pick a free port without holding the listener.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- serveConnect(ctx, addr, pair, handler) }()

	dial := func(t *testing.T) *big.Int {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		var conn *tls.Conn
		var err error
		for {
			conn, err = tls.Dial("tcp", addr, &tls.Config{
				ServerName:         "egress-gate.egress-gate.svc",
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
			})
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("tls dial: %v", err)
		}
		defer conn.Close()
		if err := conn.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		chain := conn.ConnectionState().PeerCertificates
		if len(chain) == 0 {
			t.Fatal("empty peer certificate chain")
		}
		return chain[0].SerialNumber
	}

	if got := dial(t); got.Cmp(oldSerial) != 0 {
		t.Fatalf("initial handshake serial = %s, want %s", got, oldSerial)
	}

	// Rotate the leaf in place; no server restart.
	time.Sleep(20 * time.Millisecond)
	newSerial := mintAndSerial(t)
	if newSerial.Cmp(oldSerial) == 0 {
		t.Fatal("regenerated leaf reused the old serial")
	}
	if got := dial(t); got.Cmp(newSerial) != 0 {
		t.Fatalf("post-rotation handshake serial = %s, want %s", got, newSerial)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("serveConnect: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveConnect did not return after ctx cancel")
	}
}

func TestParsePorts(t *testing.T) {
	got, err := parsePorts("443,8443")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != 443 || got[1] != 8443 {
		t.Fatalf("parsePorts = %v", got)
	}
	if _, err := parsePorts("443,http"); err == nil {
		t.Fatal("expected error for non-numeric port")
	}
	if _, err := parsePorts("0"); err == nil {
		t.Fatal("expected error for port 0")
	}
}

func TestEnvOr(t *testing.T) {
	t.Setenv("EGRESS_GATE_TEST_FLAG", "from-env")
	if got := envOr("EGRESS_GATE_TEST_FLAG", "default"); got != "from-env" {
		t.Fatalf("envOr = %q", got)
	}
	if got := envOr("EGRESS_GATE_TEST_FLAG_UNSET", "default"); got != "default" {
		t.Fatalf("envOr = %q", got)
	}
}

func TestEnvDurationAndInt(t *testing.T) {
	t.Setenv("EGRESS_GATE_TEST_DUR", "90s")
	if d := envDuration("EGRESS_GATE_TEST_DUR", time.Minute); d != 90*time.Second {
		t.Fatalf("envDuration = %v", d)
	}
	if d := envDuration("EGRESS_GATE_TEST_DUR_UNSET", time.Minute); d != time.Minute {
		t.Fatalf("envDuration default = %v", d)
	}
	t.Setenv("EGRESS_GATE_TEST_INT", "42")
	if n := envInt("EGRESS_GATE_TEST_INT", 7); n != 42 {
		t.Fatalf("envInt = %v", n)
	}
	if n := envInt("EGRESS_GATE_TEST_INT_UNSET", 7); n != 7 {
		t.Fatalf("envInt default = %v", n)
	}
}

// TestGenCertSubcommand end-to-end: runGenCert writes files the server can
// load and the leaf chains to the emitted CA.
func TestGenCertSubcommand(t *testing.T) {
	out := t.TempDir()
	args := []string{"--out-dir=" + out, "--san=egress-gate.egress-gate.svc", "--ip=127.0.0.1"}
	if err := runGenCert(args); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(out, "tls.crt"), filepath.Join(out, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "egress-gate.egress-gate.svc" {
		t.Errorf("DNS SANs = %v", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("IP SANs = %v", leaf.IPAddresses)
	}
	caPEM, err := os.ReadFile(filepath.Join(out, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "egress-gate.egress-gate.svc",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf verification failed: %v", err)
	}
}
