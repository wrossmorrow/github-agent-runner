package cert

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"
)

// DynamicFilePair is a tls.Config.GetCertificate-compatible certificate
// source backed by two PEM files on disk (typically a Kubernetes Secret
// volume mount). kubelet updates Secret-backed volumes in place, so a
// cert-manager-managed (or otherwise renewed) tls.crt/tls.key pair is
// picked up on the next TLS handshake without a pod restart.
//
// A stat-based cache avoids per-handshake disk churn: the PEM files are
// re-read only when either file's mtime or size changes. If a reload fails
// (e.g. the pair is mid-rotation and tls.crt/tls.key do not match yet),
// the last-good certificate keeps being served and the reload is retried
// on the next handshake.
type DynamicFilePair struct {
	CertFile string
	KeyFile  string

	mu       sync.Mutex
	cert     *tls.Certificate
	certStat fileStat
	keyStat  fileStat
}

type fileStat struct {
	modTime time.Time
	size    int64
}

func statPath(path string) (fileStat, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStat{}, err
	}
	return fileStat{modTime: fi.ModTime(), size: fi.Size()}, nil
}

// NewDynamicFilePair eagerly loads the key pair once so missing or
// unreadable cert material is a startup error, then serves the pair via
// GetCertificate with rotation-aware reloads.
func NewDynamicFilePair(certFile, keyFile string) (*DynamicFilePair, error) {
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("cert: DynamicFilePair requires both cert and key paths")
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("cert: load tls cert/key: %w", err)
	}
	cs, err := statPath(certFile)
	if err != nil {
		return nil, fmt.Errorf("cert: stat %s: %w", certFile, err)
	}
	ks, err := statPath(keyFile)
	if err != nil {
		return nil, fmt.Errorf("cert: stat %s: %w", keyFile, err)
	}
	return &DynamicFilePair{
		CertFile: certFile,
		KeyFile:  keyFile,
		cert:     &pair,
		certStat: cs,
		keyStat:  ks,
	}, nil
}

// GetCertificate implements tls.Config.GetCertificate. It re-reads the
// PEM files when their mtime/size changed since the last handshake and
// keeps serving the last-good pair when a reload fails, so in-flight
// handshakes never break during a non-atomic cert rotation.
func (d *DynamicFilePair) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	cs, cerr := statPath(d.CertFile)
	ks, kerr := statPath(d.KeyFile)
	if cerr != nil && d.cert != nil {
		// Files momentarily unreadable (e.g. kubelet swap): keep serving.
		return d.cert, nil
	}
	if kerr != nil && d.cert != nil {
		return d.cert, nil
	}
	if cerr != nil || kerr != nil {
		return nil, fmt.Errorf("cert: stat cert/key: %w", cerr)
	}
	if cs == d.certStat && ks == d.keyStat {
		return d.cert, nil
	}
	pair, err := tls.LoadX509KeyPair(d.CertFile, d.KeyFile)
	if err != nil {
		// Torn read mid-rotation: keep the last-good pair and retry on
		// the next handshake (stats intentionally not updated).
		return d.cert, nil
	}
	d.cert = &pair
	d.certStat, d.keyStat = cs, ks
	return d.cert, nil
}

var _ func(*tls.ClientHelloInfo) (*tls.Certificate, error) = (&DynamicFilePair{}).GetCertificate
