package cert

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// mintLeaf generates a fresh self-signed cert/key pair into dir and
// returns the leaf serial number.
func mintLeaf(t *testing.T, dir string) *big.Int {
	t.Helper()
	res, err := Generate(Options{
		OutDir:      dir,
		DNSNames:    []string{"egress-gate.egress-gate.svc"},
		IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Validity:    24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	certPEM, err := os.ReadFile(res.Cert)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no PEM block in generated cert")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf.SerialNumber
}

func servedSerial(t *testing.T, pair *DynamicFilePair) *big.Int {
	t.Helper()
	c, err := pair.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if c == nil || len(c.Certificate) == 0 {
		t.Fatal("GetCertificate returned nil certificate chain")
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.SerialNumber
}

func TestDynamicCertPairFreshLoad(t *testing.T) {
	dir := t.TempDir()
	want := mintLeaf(t, dir)
	pair, err := NewDynamicFilePair(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatalf("NewDynamicFilePair: %v", err)
	}
	if got := servedSerial(t, pair); got.Cmp(want) != 0 {
		t.Fatalf("serial = %s, want %s", got, want)
	}
}

func TestDynamicCertPairStartupFailsOnMissingFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewDynamicFilePair(filepath.Join(dir, "missing.crt"), filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("expected error for missing cert files")
	}
	if _, err := NewDynamicFilePair("", ""); err == nil {
		t.Fatal("expected error for empty paths")
	}
	// Existing cert, missing key.
	res, err := Generate(Options{OutDir: dir, DNSNames: []string{"x"}, IPAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(res.Key); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDynamicFilePair(res.Cert, res.Key); err == nil {
		t.Fatal("expected error for missing key file")
	}
}

func TestDynamicCertPairRereadAfterRewrite(t *testing.T) {
	dir := t.TempDir()
	old := mintLeaf(t, dir)
	pair, err := NewDynamicFilePair(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if got := servedSerial(t, pair); got.Cmp(old) != 0 {
		t.Fatalf("initial serial = %s, want %s", got, old)
	}
	// Rewrite cert material in place (same paths, new serial).
	fresh := mintLeaf(t, dir)
	if fresh.Cmp(old) == 0 {
		t.Fatal("regenerated leaf reused the old serial")
	}
	// Ensure mtime advances even on coarse-grained filesystems.
	time.Sleep(20 * time.Millisecond)
	got := servedSerial(t, pair)
	if got.Cmp(fresh) != 0 {
		t.Fatalf("post-rewrite serial = %s, want %s", got, fresh)
	}
}

func TestDynamicCertPairTornWriteKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	old := mintLeaf(t, dir)
	pair, err := NewDynamicFilePair(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, CertFile)
	// Simulate cert-manager/kubelet non-atomic rotation: garbage lands in
	// tls.crt first while tls.key is still old.
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := servedSerial(t, pair)
	if got.Cmp(old) != 0 {
		t.Fatalf("torn-write serial = %s, want last-good %s", got, old)
	}
	// Rotation completes: full new pair lands on disk and is served.
	fresh := mintLeaf(t, dir)
	time.Sleep(20 * time.Millisecond)
	got = servedSerial(t, pair)
	if got.Cmp(fresh) != 0 {
		t.Fatalf("post-rotation serial = %s, want %s", got, fresh)
	}
}

func TestDynamicCertPairStatCacheAvoidsReread(t *testing.T) {
	dir := t.TempDir()
	mintLeaf(t, dir)
	pair, err := NewDynamicFilePair(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	servedSerial(t, pair)
	before := pair.certStat
	servedSerial(t, pair)
	if pair.certStat != before {
		t.Fatal("cert stat changed across unchanged handshakes; re-read cache is not working")
	}
}
