// Package proxy implements the egress-gate TLS CONNECT handler: it
// authenticates Envoy's Proxy-Authorization bearer token, strips proxy
// headers, dials a policy-checked upstream, and tunnels bytes for both
// HTTP/1.1 (hijack) and HTTP/2 (streamed CONNECT) downstream protocols.
package proxy

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/auth"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/dialer"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/metrics"
)

// Decision/reason values used in audit logs and metrics.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"

	ReasonTunnel        = "tunnel_established"
	ReasonMethod        = "method_not_allowed"
	ReasonNoCredentials = "missing_credentials"
	ReasonInvalidToken  = "invalid_token"
	ReasonNamespace     = "namespace_not_allowed"
	ReasonBackend       = "auth_backend_error"
	ReasonPort          = "port_not_allowed"
	ReasonAddress       = "address_blocked"
	ReasonDial          = "dial_error"
	ReasonLimit         = "tunnel_limit"
)

// Options configures a Proxy.
type Options struct {
	Auth        *auth.Client
	Dialer      *dialer.Dialer
	MaxTunnels  int
	IdleTimeout time.Duration
	Metrics     *metrics.Metrics
	Logger      *slog.Logger
	Now         func() time.Time // injectable for tests; default time.Now
}

// Proxy is the CONNECT tunnel handler.
type Proxy struct {
	auth        *auth.Client
	dialer      *dialer.Dialer
	idleTimeout time.Duration
	metrics     *metrics.Metrics
	logger      *slog.Logger
	sem         chan struct{}
}

// New validates Options and returns a Proxy.
func New(opts Options) (*Proxy, error) {
	if opts.Auth == nil {
		return nil, errors.New("proxy: Auth required")
	}
	if opts.Dialer == nil {
		return nil, errors.New("proxy: Dialer required")
	}
	if opts.MaxTunnels <= 0 {
		opts.MaxTunnels = 1024
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 5 * time.Minute
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.New()
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Proxy{
		auth:        opts.Auth,
		dialer:      opts.Dialer,
		idleTimeout: opts.IdleTimeout,
		metrics:     opts.Metrics,
		logger:      opts.Logger,
		sem:         make(chan struct{}, opts.MaxTunnels),
	}, nil
}

// auditRecord accumulates one structured log line per request.
type auditRecord struct {
	Decision       string
	Reason         string
	Namespace      string
	ServiceAccount string
	Pod            string
	Authority      string
	UpstreamAddr   string
	Proto          string
	Status         int
	BytesTx        int64
	BytesRx        int64
	TokenKeyPrefix string
	start          time.Time
}

// ServeHTTP handles a single downstream CONNECT request.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := auditRecord{
		Decision:  DecisionDeny,
		Authority: r.Host,
		Proto:     r.Proto,
		start:     time.Now(),
	}
	p.serve(w, r, &rec)
	p.metrics.AddBytes(rec.BytesTx, rec.BytesRx)
	p.logger.Info("egress-gate request",
		"decision", rec.Decision,
		"reason", rec.Reason,
		"namespace", rec.Namespace,
		"service_account", rec.ServiceAccount,
		"pod", rec.Pod,
		"authority", rec.Authority,
		"upstream_addr", rec.UpstreamAddr,
		"proto", rec.Proto,
		"status", rec.Status,
		"bytes_tx", rec.BytesTx,
		"bytes_rx", rec.BytesRx,
		"duration_ms", time.Since(rec.start).Milliseconds(),
		"token_key", rec.TokenKeyPrefix,
	)
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request, rec *auditRecord) {
	if r.Method != http.MethodConnect {
		rec.Reason, rec.Status = ReasonMethod, http.StatusMethodNotAllowed
		p.metrics.Deny(ReasonMethod)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	identity, aerr := p.auth.Authorize(r.Context(), r)
	switch {
	case errors.Is(aerr, auth.ErrNoCredentials):
		rec.Reason, rec.Status = ReasonNoCredentials, http.StatusProxyAuthRequired
		p.metrics.Deny(ReasonNoCredentials)
		w.Header().Set("Proxy-Authenticate", auth.ProxyAuthenticate)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	case errors.Is(aerr, auth.ErrInvalidToken):
		rec.Reason, rec.Status = ReasonInvalidToken, http.StatusProxyAuthRequired
		p.metrics.Deny(ReasonInvalidToken)
		w.Header().Set("Proxy-Authenticate", auth.ProxyAuthenticate)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	case errors.Is(aerr, auth.ErrNamespace):
		rec.Reason, rec.Status = ReasonNamespace, http.StatusForbidden
		p.metrics.Deny(ReasonNamespace)
		http.Error(w, "forbidden namespace", http.StatusForbidden)
		return
	case aerr != nil:
		rec.Reason, rec.Status = ReasonBackend, http.StatusBadGateway
		p.metrics.Deny(ReasonBackend)
		http.Error(w, "authentication backend error", http.StatusBadGateway)
		return
	}
	rec.Namespace = identity.Namespace
	rec.ServiceAccount = identity.ServiceAccount
	rec.Pod = identity.PodName
	if len(identity.TokenKey) >= 12 {
		rec.TokenKeyPrefix = identity.TokenKey[:12]
	}
	// Drop proxy credentials from the request so they can never leak into the
	// upstream tunnel or downstream error responses.
	stripProxyHeaders(r.Header)

	host, port, perr := dialer.ParsePort(r.Host)
	if perr != nil || !p.dialer.PortAllowed(port) {
		rec.Reason, rec.Status = ReasonPort, http.StatusForbidden
		p.metrics.Deny(ReasonPort)
		http.Error(w, "forbidden target port", http.StatusForbidden)
		return
	}

	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		rec.Reason, rec.Status = ReasonLimit, http.StatusServiceUnavailable
		p.metrics.Deny(ReasonLimit)
		http.Error(w, "tunnel limit reached", http.StatusServiceUnavailable)
		return
	}

	authority := net.JoinHostPort(host, itoa(port))
	upstream, err := p.dialer.DialContext(r.Context(), authority)
	if err != nil {
		switch {
		case dialer.IsBlocked(err):
			rec.Reason, rec.Status = ReasonAddress, http.StatusForbidden
			p.metrics.Deny(ReasonAddress)
			http.Error(w, "forbidden target address", http.StatusForbidden)
		default:
			rec.Reason, rec.Status = ReasonDial, http.StatusBadGateway
			p.metrics.Deny(ReasonDial)
			http.Error(w, "upstream dial failed", http.StatusBadGateway)
		}
		return
	}
	defer upstream.Close()

	rec.Decision, rec.Reason, rec.Status = DecisionAllow, ReasonTunnel, http.StatusOK
	rec.UpstreamAddr = authority
	p.metrics.Allow(ReasonTunnel)
	p.metrics.AddActive(1)
	defer p.metrics.AddActive(-1)

	if hj, ok := hijackerFor(w); ok {
		p.serveHijacked(hj, upstream, rec)
		return
	}
	p.serveStreamed(w, r, upstream, rec)
}

func hijackerFor(w http.ResponseWriter) (http.Hijacker, bool) {
	// HTTP/1.1 connections implement http.Hijacker; the HTTP/2 response
	// writer does not, in which case we fall back to streamed CONNECT.
	hj, ok := w.(http.Hijacker)
	return hj, ok
}

func itoa(i int) string { return fmt.Sprintf("%d", i) }

// stripProxyHeaders removes hop-by-hop proxy credentials so they can never be
// echoed to the upstream tunnel.
func stripProxyHeaders(h http.Header) {
	h.Del("Proxy-Authorization")
	h.Del("Proxy-Authenticate")
	h.Del("Proxy-Connection")
}
