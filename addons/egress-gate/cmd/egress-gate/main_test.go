package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
