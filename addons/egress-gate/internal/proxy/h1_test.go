package proxy

import (
	"strings"
	"testing"
	"time"
)

func TestCONNECTHTTP1RoundTrip(t *testing.T) {
	up := startEcho(t)
	e := newEnv(t, envOptions{allowedPorts: []int{443, portOf(t, up.Addr)}})
	conn := e.dialH1(t)

	resp := h1Connect(t, conn, up.Addr, testToken)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	payload := "ping-over-h1"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := readFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("echo = %q, want %q", buf, payload)
	}
	// Close the client side so the tunnel drains and the audit line lands.
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	waitForLogs(t, e, 3*time.Second)
	// Upstream must have seen only the payload: no CONNECT line and no
	// Proxy-Authorization material (header stripping).
	got := string(up.Bytes())
	if got != payload {
		t.Errorf("upstream received %q, want exactly %q", got, payload)
	}
	if strings.Contains(got, "Bearer") || strings.Contains(strings.ToLower(got), "proxy-authorization") {
		t.Errorf("proxy credentials leaked upstream: %q", got)
	}
	logs := e.logs.String()
	if strings.Contains(logs, testToken) {
		t.Error("raw token leaked into audit logs")
	}
	if !strings.Contains(logs, `"decision":"allow"`) || !strings.Contains(logs, `"token_key"`) {
		t.Errorf("audit log missing expected fields: %s", logs)
	}
}

func TestCONNECTHTTP1ByteCountersDirection(t *testing.T) {
	// The banner is sent target->client only, so bytes_tx must count it and
	// bytes_rx must stay zero (tx = target->client, rx = client->target).
	banner := strings.Repeat("T", 64)
	up := startBannerUpstream(t, banner)
	e := newEnv(t, envOptions{allowedPorts: []int{443, portOf(t, up)}})
	conn := e.dialH1(t)

	resp := h1Connect(t, conn, up, testToken)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	buf := make([]byte, len(banner))
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := readFull(conn, buf); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	// Close the client side so the tunnel drains and the audit line lands.
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	waitForLogs(t, e, 3*time.Second)
	entry := auditEntry(t, e)
	if got, _ := entry["bytes_tx"].(float64); got != float64(len(banner)) {
		t.Errorf("bytes_tx = %v, want %d (target->client)", entry["bytes_tx"], len(banner))
	}
	if got, _ := entry["bytes_rx"].(float64); got != 0 {
		t.Errorf("bytes_rx = %v, want 0 (client sent no tunnel bytes)", entry["bytes_rx"])
	}
}

func TestCONNECTMissingCredentials407(t *testing.T) {
	e := newEnv(t, envOptions{})
	conn := e.dialH1(t)
	resp := h1Connect(t, conn, "example.com:443", "")
	if resp.StatusCode != 407 {
		t.Fatalf("status = %d, want 407", resp.StatusCode)
	}
	if got := resp.Header.Get("Proxy-Authenticate"); !strings.Contains(got, "Bearer") {
		t.Errorf("Proxy-Authenticate = %q", got)
	}
	resp.Body.Close()
}

func TestCONNECTInvalidToken407(t *testing.T) {
	false_ := false
	e := newEnv(t, envOptions{trAuth: &false_})
	conn := e.dialH1(t)
	resp := h1Connect(t, conn, "example.com:443", "garbage-token")
	if resp.StatusCode != 407 {
		t.Fatalf("status = %d, want 407", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestCONNECTNamespaceForbidden403(t *testing.T) {
	e := newEnv(t, envOptions{namespaces: map[string]bool{"other-ns": true}})
	conn := e.dialH1(t)
	resp := h1Connect(t, conn, "example.com:443", testToken)
	if resp.StatusCode != 403 {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestCONNECTPortForbidden403(t *testing.T) {
	e := newEnv(t, envOptions{allowedPorts: []int{443}})
	conn := e.dialH1(t)
	resp := h1Connect(t, conn, "example.com:80", testToken)
	if resp.StatusCode != 403 {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestCONNECTBlockedAddress403(t *testing.T) {
	e := newEnv(t, envOptions{allowedPorts: []int{443}})
	conn := e.dialH1(t)
	// RFC1918 target: the dialer must reject at connect time.
	resp := h1Connect(t, conn, "10.0.0.1:443", testToken)
	if resp.StatusCode != 403 {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestCONNECTBadMethod405(t *testing.T) {
	e := newEnv(t, envOptions{})
	conn := e.dialH1(t)
	resp := h1RawRequest(t, conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if resp.StatusCode != 405 {
		t.Fatalf("status = %d, want 405", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestCONNECTTunnelLimit503(t *testing.T) {
	blackhole := startBlackhole(t)
	e := newEnv(t, envOptions{maxTunnels: 1, allowedPorts: []int{443, portOf(t, blackhole)}})

	first := e.dialH1(t)
	resp := h1Connect(t, first, blackhole, testToken)
	if resp.StatusCode != 200 {
		t.Fatalf("first status = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	// The first tunnel holds the only slot; a second CONNECT must be 503.
	second := e.dialH1(t)
	resp2 := h1Connect(t, second, blackhole, testToken)
	if resp2.StatusCode != 503 {
		t.Fatalf("second status = %d, want 503", resp2.StatusCode)
	}
	resp2.Body.Close()
}

func TestCONNECTIdleTimeoutTeardown(t *testing.T) {
	up := startEcho(t)
	e := newEnv(t, envOptions{idleTimeout: 150 * time.Millisecond, allowedPorts: []int{443, portOf(t, up.Addr)}})
	conn := e.dialH1(t)
	resp := h1Connect(t, conn, up.Addr, testToken)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	resp.Body.Close()

	// No traffic: the gateway must tear the tunnel down after the idle timeout.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	start := time.Now()
	n, err := conn.Read(buf)
	if err == nil {
		t.Fatalf("expected teardown, read %d bytes (%q)", n, buf[:n])
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Errorf("tunnel closed too early: %v", elapsed)
	}
	waitForLogs(t, e, 3*time.Second)
	logs := e.logs.String()
	if !strings.Contains(logs, `"bytes_tx"`) {
		t.Errorf("audit log missing byte counters: %s", logs)
	}
}

// waitForLogs polls until at least one audit line has been emitted.
func waitForLogs(t *testing.T, e *env, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(e.logs.String(), "egress-gate request") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("no audit log line within %v", timeout)
}

func readFull(conn interface {
	Read([]byte) (int, error)
	SetReadDeadline(time.Time) error
}, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
