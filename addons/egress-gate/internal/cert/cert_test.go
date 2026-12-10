package cert

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGenerateChainsToCAAndCarriesSANs(t *testing.T) {
	out := t.TempDir()
	res, err := Generate(Options{
		OutDir:      out,
		DNSNames:    []string{"egress-gate.egress-gate.svc", "egress-gate.egress-gate.svc.cluster.local"},
		IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Validity:    time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{res.CAFile, res.Cert, res.Key} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}

	caPEM, err := os.ReadFile(res.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		t.Fatal("ca.crt is not a PEM certificate")
	}
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.IsCA {
		t.Fatal("generated CA is not a CA")
	}

	certPEM, err := os.ReadFile(res.Cert)
	if err != nil {
		t.Fatal(err)
	}
	certBlock, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(certBlock.Bytes)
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
		t.Fatalf("leaf does not verify against generated CA: %v", err)
	}
	wantDNS := map[string]bool{
		"egress-gate.egress-gate.svc": true, "egress-gate.egress-gate.svc.cluster.local": true,
	}
	for _, dns := range leaf.DNSNames {
		if !wantDNS[dns] {
			t.Errorf("unexpected SAN DNS %q", dns)
		}
		delete(wantDNS, dns)
	}
	if len(wantDNS) != 0 {
		t.Errorf("missing SAN DNS names: %v", wantDNS)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("IP SANs = %v", leaf.IPAddresses)
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Error("leaf missing digital signature usage")
	}
}

func TestGenerateRejectsMissingSANs(t *testing.T) {
	if _, err := Generate(Options{OutDir: t.TempDir()}); err == nil {
		t.Fatal("expected error with no SANs")
	}
	if _, err := Generate(Options{DNSNames: []string{"x"}}); err == nil {
		t.Fatal("expected error with no out dir")
	}
}

func TestGenerateIPSANOnlyUsesIPAsCommonName(t *testing.T) {
	// IP-only input must not panic: the leaf CommonName falls back to the
	// first IP SAN.
	out := t.TempDir()
	res, err := Generate(Options{
		OutDir:      out,
		IPAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
	})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(res.Cert)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("tls.crt is not a PEM certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "192.0.2.1" {
		t.Errorf("CommonName = %q, want 192.0.2.1", leaf.Subject.CommonName)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("192.0.2.1")) {
		t.Errorf("IP SANs = %v", leaf.IPAddresses)
	}
}

func TestGenerateKeyFilePermissions(t *testing.T) {
	out := t.TempDir()
	res, err := Generate(Options{OutDir: out, DNSNames: []string{"localhost"}})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(res.Key)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("key file mode = %o, want 600", perm)
	}
	if _, err := os.Stat(filepath.Join(out, "tls.crt")); err != nil {
		t.Errorf("tls.crt missing: %v", err)
	}
}
