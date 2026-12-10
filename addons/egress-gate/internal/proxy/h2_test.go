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

func TestCONNECTHTTP2ClientDisconnectTearsDownUpstream(t *testing.T) {
	// The upstream streams data forever; when the downstream client vanishes
	// the gateway must stop reading upstream and close the connection
	// instead of draining it indefinitely (leak + starved idle watchdog).
	upAddr, closed := startStreamUpstream(t)
	e := newEnv(t, envOptions{
		nextProtos:   []string{"h2", "http/1.1"},
		allowedPorts: []int{443, portOf(t, upAddr)},
	})
	c := e.dialH2(t)

	c.connect(t, upAddr, testToken)
	if !c.awaitResponse(t) {
		t.Fatal("expected 200 response on HTTP/2 CONNECT")
	}
	// The upstream is now streaming at the client; make the client disappear
	// while the target keeps sending.
	c.conn.Close()

	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream connection leaked after client disconnect")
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

func TestCONNECTHTTP2FlowControlStallReleasesTunnelSlot(t *testing.T) {
	// The downstream client never disconnects but also never reads or
	// sends WINDOW_UPDATE, so the gateway's writes stall on the HTTP/2
	// flow-control window and the copy goroutine parks in w.Write. When
	// the idle watchdog fires, the handler must return and release the
	// tunnel slot; with maxTunnels=1 a second CONNECT must be admitted
	// instead of getting a 503 from the leaked semaphore slot.
	upAddr, upClosed := startStreamUpstream(t)
	e := newEnv(t, envOptions{
		nextProtos:   []string{"h2", "http/1.1"},
		allowedPorts: []int{443, portOf(t, upAddr)},
		maxTunnels:   1,
		idleTimeout:  300 * time.Millisecond,
	})
	c := e.dialH2(t)

	c.connect(t, upAddr, testToken)
	if !c.awaitResponse(t) {
		t.Fatal("expected 200 response on HTTP/2 CONNECT")
	}
	// From here the client reads nothing: the flow-control window fills
	// and the tunnel stalls. The watchdog must still tear the upstream
	// down.
	select {
	case <-upClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("idle watchdog did not tear down the stalled tunnel")
	}

	// The audit line is logged when the handler returns; it must return
	// rather than park on the stalled copy goroutine.
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(e.logs.String(), ReasonTunnel) {
		if time.Now().After(deadline) {
			t.Fatal("handler did not return after the watchdog fired")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The semaphore slot must be free: a second CONNECT gets a 200,
	// not a 503 (reason tunnel_limit).
	c2 := e.dialH2(t)
	c2.connect(t, upAddr, testToken)
	if !c2.awaitResponse(t) {
		t.Fatal("second CONNECT rejected: tunnel slot leaked after flow-control stall")
	}
}
