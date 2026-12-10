package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/auth"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/cert"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/dialer"
	"github.com/wrossmorrow/github-agent-runner/addons/egress-gate/internal/metrics"
)

const testToken = "test-bearer-token-value"

// mockTokenReview is a fake Kubernetes TokenReview API.
type mockTokenReview struct {
	server        *httptest.Server
	hits          atomic.Int32
	authenticated bool
	namespace     string
}

func newMockTokenReview(t *testing.T, authenticated bool, namespace string) *mockTokenReview {
	m := &mockTokenReview{authenticated: authenticated, namespace: namespace}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.hits.Add(1)
		status := map[string]any{"authenticated": m.authenticated}
		if m.authenticated {
			status["user"] = map[string]any{
				"username": "system:serviceaccount:" + m.namespace + ":runner-sa",
				"uid":      "uid-test",
				"extra":    map[string][]string{"authentication.kubernetes.io/pod-name": {"runner-pod-0"}},
			}
		}
		w.Header().Set("Content-Type", "application/json")
		body, _ := json.Marshal(map[string]any{
			"apiVersion": "authentication.k8s.io/v1",
			"kind":       "TokenReview",
			"status":     status,
		})
		_, _ = w.Write(body)
	}))
	t.Cleanup(m.server.Close)
	return m
}

// lockedBuffer is a concurrency-safe bytes.Buffer for log capture.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type envOptions struct {
	allowedPorts []int
	maxTunnels   int
	idleTimeout  time.Duration
	dialTimeout  time.Duration
	namespaces   map[string]bool
	nextProtos   []string
	trAuth       *bool
}

type env struct {
	t       *testing.T
	proxy   *Proxy
	gateway *httptest.Server
	metrics *metrics.Metrics
	logs    *lockedBuffer
	tr      *mockTokenReview
	addr    string
}

func newEnv(t *testing.T, opts envOptions) *env {
	t.Helper()
	authed := true
	if opts.trAuth != nil {
		authed = *opts.trAuth
	}
	tr := newMockTokenReview(t, authed, "runner-ns")
	m := metrics.New()
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))

	authn, err := auth.NewClient(auth.Options{
		APIURL:            tr.server.URL,
		HTTPClient:        &http.Client{},
		CacheTTL:          time.Minute,
		AllowedNamespaces: opts.namespaces,
		Metrics:           m,
	})
	if err != nil {
		t.Fatal(err)
	}
	ports := opts.allowedPorts
	if len(ports) == 0 {
		ports = []int{443}
	}
	dialTimeout := opts.dialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 2 * time.Second
	}
	d, err := dialer.New(ports, dialTimeout, dialer.AllowLoopbackForTests())
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Options{
		Auth:        authn,
		Dialer:      d,
		MaxTunnels:  opts.maxTunnels,
		IdleTimeout: opts.idleTimeout,
		Metrics:     m,
		Logger:      logger,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := cert.Generate(cert.Options{
		OutDir:      t.TempDir(),
		DNSNames:    []string{"localhost"},
		IPAddresses: mustParseIPs(t, "127.0.0.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(res.Cert, res.Key)
	if err != nil {
		t.Fatal(err)
	}
	protos := opts.nextProtos
	if len(protos) == 0 {
		protos = []string{"http/1.1"}
	}
	srv := httptest.NewUnstartedServer(p)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: protos}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return &env{
		t:       t,
		proxy:   p,
		gateway: srv,
		metrics: m,
		logs:    logs,
		tr:      tr,
		addr:    srv.Listener.Addr().String(),
	}
}

// echoUpstream is a local TCP echo server standing in for a tunnel target.
type echoUpstream struct {
	Addr     string
	mu       sync.Mutex
	received []byte
}

func (e *echoUpstream) Bytes() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]byte(nil), e.received...)
}

func startEcho(t *testing.T) *echoUpstream {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &echoUpstream{Addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 32*1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						e.mu.Lock()
						e.received = append(e.received, buf[:n]...)
						e.mu.Unlock()
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return e
}

// startBlackhole accepts connections and holds them open forever.
func startBlackhole(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { <-make(chan struct{}) }(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// startBannerUpstream writes a banner to every accepted connection, then
// closes it: stands in for a target that replies with unsolicited data.
func startBannerUpstream(t *testing.T, banner string) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte(banner))
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// startStreamUpstream accepts connections and writes 8 KB chunks forever
// until a write fails; the returned channel is closed once when the first
// connection dies. It stands in for a chatty target whose data keeps
// flowing after the downstream client disappears.
func startStreamUpstream(t *testing.T) (string, chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	var once sync.Once
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				chunk := make([]byte, 8192)
				for {
					if _, werr := c.Write(chunk); werr != nil {
						once.Do(func() { close(closed) })
						return
					}
					time.Sleep(time.Millisecond)
				}
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), closed
}

// auditEntry returns the parsed "egress-gate request" JSON audit line.
func auditEntry(t *testing.T, e *env) map[string]any {
	t.Helper()
	for _, line := range strings.Split(e.logs.String(), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err == nil && m["msg"] == "egress-gate request" {
			return m
		}
	}
	t.Fatalf("no audit log line found in: %s", e.logs.String())
	return nil
}

func (e *env) tlsConfig(protos ...string) *tls.Config {
	if len(protos) == 0 {
		protos = []string{"http/1.1"}
	}
	return &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", NextProtos: protos}
}

func (e *env) dialH1(t *testing.T) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", e.addr, e.tlsConfig("http/1.1"))
	if err != nil {
		t.Fatalf("dial gateway: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// h1Connect sends a raw HTTP/1.1 CONNECT and parses the response.
func h1Connect(t *testing.T, conn net.Conn, authority, token string) *http.Response {
	t.Helper()
	var req strings.Builder
	req.WriteString("CONNECT " + authority + " HTTP/1.1\r\n")
	req.WriteString("Host: " + authority + "\r\n")
	if token != "" {
		req.WriteString("Proxy-Authorization: Bearer " + token + "\r\n")
	}
	req.WriteString("\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	return resp
}

func h1RawRequest(t *testing.T, conn net.Conn, raw string) *http.Response {
	t.Helper()
	if _, err := conn.Write([]byte(raw)); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read raw response: %v", err)
	}
	return resp
}

// portOf extracts the TCP port from a host:port address.
func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func mustParseIPs(t *testing.T, ips ...string) []netip.Addr {
	t.Helper()
	out := make([]netip.Addr, 0, len(ips))
	for _, s := range ips {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}
