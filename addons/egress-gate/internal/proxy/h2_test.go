package proxy

import (
	"strings"
	"testing"
	"time"
)

func TestCONNECTHTTP2RoundTrip(t *testing.T) {
	up := startEcho(t)
	e := newEnv(t, envOptions{nextProtos: []string{"h2", "http/1.1"}, allowedPorts: []int{443, portOf(t, up.Addr)}})
	c := e.dialH2(t)

	c.connect(t, up.Addr, testToken)
	if !c.awaitResponse(t) {
		t.Fatal("expected 200 response on HTTP/2 CONNECT")
	}

	payload := "ping-over-h2"
	c.sendData(t, []byte(payload), false)
	got := c.awaitData(t, 3*time.Second)
	if string(got) != payload {
		t.Fatalf("echo = %q, want %q", got, payload)
	}

	// Half-close the client stream; the gateway must CloseWrite the upstream
	// so the echo server observes EOF and completes cleanly.
	c.sendData(t, nil, true)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(up.Bytes()) >= len(payload) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := string(up.Bytes()); got != payload {
		t.Errorf("upstream received %q, want exactly %q (header stripping)", got, payload)
	}
	if strings.Contains(string(up.Bytes()), "Bearer") {
		t.Error("proxy credentials leaked upstream over HTTP/2")
	}
	waitForLogs(t, e, 3*time.Second)
	if logs := e.logs.String(); strings.Contains(logs, testToken) {
		t.Error("raw token leaked into audit logs over HTTP/2")
	} else if !strings.Contains(logs, `"proto":"HTTP/2.0"`) {
		t.Errorf("audit log missing HTTP/2 proto marker: %s", logs)
	}
}

func TestCONNECTHTTP2IdleTeardown(t *testing.T) {
	up := startEcho(t)
	e := newEnv(t, envOptions{
		nextProtos:   []string{"h2", "http/1.1"},
		idleTimeout:  150 * time.Millisecond,
		allowedPorts: []int{443, portOf(t, up.Addr)},
	})
	c := e.dialH2(t)

	c.connect(t, up.Addr, testToken)
	if !c.awaitResponse(t) {
		t.Fatal("expected 200 response on HTTP/2 CONNECT")
	}
	// Stay silent: the idle watchdog must tear the stream down.
	c.awaitRSTOrClose(t, 3*time.Second)
}
