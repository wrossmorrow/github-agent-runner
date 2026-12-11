// Command egress-gate is a standalone, policy-free TLS CONNECT egress
// gatekeeper for agentrunner runner pods. It verifies the Envoy sidecar's
// projected service-account token via Kubernetes TokenReview, strips the
// Proxy-Authorization header, tunnels TCP bytes to allowed public IPv4 ports
// (443 by default) only, and emits structured JSON audit logs plus
// Prometheus metrics.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/auth"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/cert"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/dialer"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/metrics"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/proxy"
)

const defaultSAN = "egress-gate.egress-gate.svc"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "gen-cert" {
		if err := runGenCert(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "gen-cert:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "egress-gate:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listenAddr  = flag.String("listen-addr", envOr("EGRESS_GATE_LISTEN_ADDR", ":8443"), "TLS CONNECT listen address")
		healthAddr  = flag.String("health-addr", envOr("EGRESS_GATE_HEALTH_ADDR", ":9090"), "health/metrics listen address")
		tlsCert     = flag.String("tls-cert", envOr("EGRESS_GATE_TLS_CERT", ""), "TLS certificate PEM path")
		tlsKey      = flag.String("tls-key", envOr("EGRESS_GATE_TLS_KEY", ""), "TLS private key PEM path")
		audience    = flag.String("audience", envOr("EGRESS_GATE_AUDIENCE", "agentrunner-egress-gate"), "expected token audience")
		portsCSV    = flag.String("allowed-ports", envOr("EGRESS_GATE_ALLOWED_PORTS", "443"), "comma-separated allowed target ports")
		nsCSV       = flag.String("allowed-namespaces", envOr("EGRESS_GATE_ALLOWED_NAMESPACES", ""), "comma-separated allowed namespaces (empty = any)")
		cacheTTL    = flag.Duration("cache-ttl", envDuration("EGRESS_GATE_CACHE_TTL", 60*time.Second), "TokenReview cache TTL")
		maxTunnels  = flag.Int("max-tunnels", envInt("EGRESS_GATE_MAX_TUNNELS", 1024), "maximum concurrent tunnels")
		dialTimeout = flag.Duration("dial-timeout", envDuration("EGRESS_GATE_DIAL_TIMEOUT", 10*time.Second), "upstream dial timeout")
		idleTimeout = flag.Duration("idle-timeout", envDuration("EGRESS_GATE_IDLE_TIMEOUT", 5*time.Minute), "tunnel idle timeout")
		genCertFlag = flag.Bool("gen-cert", false, "mint a self-signed CA + server cert and exit (see gen-cert subcommand)")
	)
	flag.Parse()

	if *genCertFlag {
		return runGenCert(flag.Args())
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	m := metrics.New()

	ports, err := parsePorts(*portsCSV)
	if err != nil {
		return fmt.Errorf("parse allowed-ports: %w", err)
	}
	var allowedNS map[string]bool
	if *nsCSV != "" {
		allowedNS = map[string]bool{}
		for _, ns := range strings.Split(*nsCSV, ",") {
			if ns = strings.TrimSpace(ns); ns != "" {
				allowedNS[ns] = true
			}
		}
	}

	authn, err := auth.NewClient(auth.Options{
		Audience:          *audience,
		CacheTTL:          *cacheTTL,
		AllowedNamespaces: allowedNS,
		Metrics:           m,
	})
	if err != nil {
		return err
	}
	dial, err := dialer.New(ports, *dialTimeout)
	if err != nil {
		return err
	}
	p, err := proxy.New(proxy.Options{
		Auth:        authn,
		Dialer:      dial,
		MaxTunnels:  *maxTunnels,
		IdleTimeout: *idleTimeout,
		Metrics:     m,
		Logger:      logger,
	})
	if err != nil {
		return err
	}

	// Eager load: a missing/unreadable pair still fails fast at startup,
	// but rotation of the Secret-mounted files is picked up per handshake
	// (cert-manager-friendly, no pod restart needed).
	tlsCertPair, err := cert.NewDynamicFilePair(*tlsCert, *tlsKey)
	if err != nil {
		return fmt.Errorf("load tls cert/key: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go func() { errCh <- serveHealth(ctx, *healthAddr, m) }()
	go func() { errCh <- serveConnect(ctx, *listenAddr, tlsCertPair, p) }()

	logger.Info("egress-gate listening", "listen_addr", *listenAddr, "health_addr", *healthAddr, "allowed_ports", ports)
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return nil
	}
}

func serveConnect(ctx context.Context, addr string, certPair *cert.DynamicFilePair, h http.Handler) error {
	srv := &http.Server{
		Handler: h,
		TLSConfig: &tls.Config{
			GetCertificate: certPair.GetCertificate,
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"h2", "http/1.1"},
		},
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func serveHealth(ctx context.Context, addr string, m *metrics.Metrics) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m.Render(w)
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// runGenCert implements the `gen-cert` subcommand / --gen-cert flag.
func runGenCert(args []string) error {
	fs := flag.NewFlagSet("gen-cert", flag.ContinueOnError)
	out := fs.String("out-dir", envOr("EGRESS_GATE_CERT_DIR", "."), "directory to write ca.crt, tls.crt, tls.key")
	sans := fs.String("san", envOr("EGRESS_GATE_SAN", defaultSAN), "comma-separated DNS SANs")
	ips := fs.String("ip", "127.0.0.1", "comma-separated IP SANs (empty to omit)")
	days := fs.Int("days", 365, "certificate validity in days")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var dnsNames []string
	for _, s := range strings.Split(*sans, ",") {
		if s = strings.TrimSpace(s); s != "" {
			dnsNames = append(dnsNames, s)
		}
	}
	var ipAddrs []netip.Addr
	for _, s := range strings.Split(*ips, ",") {
		if s = strings.TrimSpace(s); s != "" {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return fmt.Errorf("invalid ip san %q: %w", s, err)
			}
			ipAddrs = append(ipAddrs, a)
		}
	}
	res, err := cert.Generate(cert.Options{
		OutDir:      *out,
		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,
		Validity:    time.Duration(*days) * 24 * time.Hour,
	})
	if err != nil {
		return err
	}
	fmt.Printf("wrote %s, %s, %s\n", res.CAFile, res.Cert, res.Key)
	return nil
}

func parsePorts(csv string) ([]int, error) {
	var ports []int
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		return nil, errors.New("no ports given")
	}
	return ports, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
