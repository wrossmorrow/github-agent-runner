// Package cert mints a self-signed CA plus a server SAN certificate so
// egress-gate can bootstrap TLS without cert-manager.
package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// Filenames written by Generate.
const (
	CAFile   = "ca.crt"
	CertFile = "tls.crt"
	KeyFile  = "tls.key"
)

// Options configures Generate.
type Options struct {
	OutDir      string
	DNSNames    []string
	IPAddresses []netip.Addr
	Validity    time.Duration // leaf validity; default 8760h (1 year)
}

// Result lists the generated file paths.
type Result struct {
	OutDir string
	CAFile string
	Cert   string
	Key    string
}

// Generate mints a fresh CA and a leaf server certificate carrying the
// requested SANs, writing ca.crt, tls.crt, and tls.key into OutDir.
func Generate(opts Options) (Result, error) {
	if opts.OutDir == "" {
		return Result{}, fmt.Errorf("cert: OutDir required")
	}
	if len(opts.DNSNames) == 0 && len(opts.IPAddresses) == 0 {
		return Result{}, fmt.Errorf("cert: at least one SAN required")
	}
	if opts.Validity <= 0 {
		opts.Validity = 8760 * time.Hour
	}
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("cert: mkdir: %w", err)
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Result{}, fmt.Errorf("cert: ca key: %w", err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "agentrunner-egress-gate-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(opts.Validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return Result{}, fmt.Errorf("cert: ca self-sign: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return Result{}, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Result{}, fmt.Errorf("cert: leaf key: %w", err)
	}
	ips := make([]net.IP, 0, len(opts.IPAddresses))
	for _, ip := range opts.IPAddresses {
		ips = append(ips, net.IP(ip.AsSlice()))
	}
	commonName := ""
	if len(opts.DNSNames) > 0 {
		commonName = opts.DNSNames[0]
	} else {
		commonName = opts.IPAddresses[0].String()
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(opts.Validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     opts.DNSNames,
		IPAddresses:  ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return Result{}, fmt.Errorf("cert: leaf sign: %w", err)
	}

	res := Result{
		OutDir: opts.OutDir,
		CAFile: filepath.Join(opts.OutDir, CAFile),
		Cert:   filepath.Join(opts.OutDir, CertFile),
		Key:    filepath.Join(opts.OutDir, KeyFile),
	}
	writes := []struct {
		path string
		mode os.FileMode
		typ  string
		der  []byte
		key  *ecdsa.PrivateKey
	}{
		{res.CAFile, 0o644, "CERTIFICATE", caDER, nil},
		{res.Cert, 0o644, "CERTIFICATE", leafDER, nil},
		{res.Key, 0o600, "EC PRIVATE KEY", nil, leafKey},
	}
	for _, w := range writes {
		data := w.der
		if w.key != nil {
			k, err := x509.MarshalECPrivateKey(w.key)
			if err != nil {
				return Result{}, err
			}
			data = k
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: w.typ, Bytes: data})
		if err := os.WriteFile(w.path, pemBytes, w.mode); err != nil {
			return Result{}, fmt.Errorf("cert: write %s: %w", w.path, err)
		}
	}
	return res, nil
}

func serial() *big.Int {
	serialMax := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, serialMax)
	if err != nil {
		panic(err)
	}
	return n
}
