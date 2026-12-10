package dialer

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestClassifyIPBlockedRanges(t *testing.T) {
	blocked := []struct {
		ip     string
		reason string
	}{
		{"127.0.0.1", "loopback"},
		{"127.1.2.3", "loopback"},
		{"10.0.0.1", "private-rfc1918"},
		{"10.255.255.255", "private-rfc1918"},
		{"172.16.0.1", "private-rfc1918"},
		{"172.31.255.255", "private-rfc1918"},
		{"192.168.0.1", "private-rfc1918"},
		{"192.168.255.255", "private-rfc1918"},
		{"100.64.0.1", "cgnat"},
		{"100.127.255.255", "cgnat"},
		{"169.254.1.1", "link-local"},
		{"169.254.169.254", "link-local"},
		{"0.0.0.0", "this-network"},
		{"0.9.9.9", "this-network"},
		{"224.0.0.1", "multicast"},
		{"239.255.255.255", "multicast"},
		{"240.0.0.1", "reserved"},
		{"255.255.255.255", "reserved"},
		{"::1", "non-ipv4"},
		{"2001:4860:4860::8888", "non-ipv4"},
	}
	for _, tc := range blocked {
		addr, err := netip.ParseAddr(tc.ip)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.ip, err)
		}
		if got := ClassifyIP(addr); got != tc.reason {
			t.Errorf("ClassifyIP(%s) = %q, want %q", tc.ip, got, tc.reason)
		}
	}
}

func TestClassifyIPLowedgeAllowed(t *testing.T) {
	// 172.15.255.255 and 172.32.0.0 sit just outside RFC1918; 100.63.255.255
	// and 100.128.0.0 sit just outside CGNAT.
	allowed := []string{
		"8.8.8.8", "1.1.1.1", "93.184.216.34", "142.250.0.1",
		"172.15.255.255", "172.32.0.0", "100.63.255.255", "100.128.0.0",
		"169.253.255.255", "169.255.0.0", "9.255.255.255",
	}
	for _, ip := range allowed {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			t.Fatalf("parse %s: %v", ip, err)
		}
		if got := ClassifyIP(addr); got != "" {
			t.Errorf("ClassifyIP(%s) = %q, want allowed", ip, got)
		}
	}
}

func TestDialerPortEnforcement(t *testing.T) {
	d, err := New([]int{443}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !d.PortAllowed(443) {
		t.Error("443 should be allowed")
	}
	if d.PortAllowed(80) {
		t.Error("80 should not be allowed")
	}
	ctx := context.Background()
	_, err = d.DialContext(ctx, "example.com:80")
	if !errors.Is(err, ErrPortNotAllowed) {
		t.Errorf("port 80 dial err = %v, want ErrPortNotAllowed", err)
	}
	_, err = d.DialContext(ctx, "not-an-address")
	if !errors.Is(err, ErrBadAddress) {
		t.Errorf("bad address err = %v, want ErrBadAddress", err)
	}
	if _, err := New(nil, time.Second); err == nil {
		t.Error("New(nil ports) should fail")
	}
}

func TestDialerBlocksLoopbackByDefault(t *testing.T) {
	d, err := New([]int{443}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.DialContext(context.Background(), "127.0.0.1:443")
	if !errors.Is(err, ErrBlockedAddress) || !IsBlocked(err) {
		t.Errorf("loopback dial err = %v, want ErrBlockedAddress", err)
	}
}

func TestDialerBlocksResolvedPrivateAtControl(t *testing.T) {
	d, err := New([]int{443}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// 10.0.0.1:443 is RFC1918; Control must reject before connect() so no
	// route or packet is needed for the test to be meaningful.
	_, err = d.DialContext(context.Background(), "10.0.0.1:443")
	if !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("private dial err = %v, want ErrBlockedAddress", err)
	}
	// Hostnames resolving to blocked space are caught the same way.
	if err := d.control("tcp4", "169.254.169.254:443", nil); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("link-local control err = %v, want ErrBlockedAddress", err)
	}
	if err := d.control("tcp4", "93.184.216.34:443", nil); err != nil {
		t.Errorf("public control err = %v, want nil", err)
	}
}

func TestDialerAllowLoopbackForTests(t *testing.T) {
	d, err := New([]int{443}, 2*time.Second, AllowLoopbackForTests())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.control("tcp4", "127.0.0.1:443", nil); err != nil {
		t.Errorf("loopback control err = %v, want nil with test option", err)
	}
	// Even with the loopback exception, other ranges stay blocked.
	if err := d.control("tcp4", "10.0.0.1:443", nil); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("private control err = %v, want ErrBlockedAddress", err)
	}
}

func TestDialerDialsLoopbackWithTestOption(t *testing.T) {
	ln := newLocalListener(t)
	defer ln.Close()
	d, err := New([]int{lnPort(ln)}, 2*time.Second, AllowLoopbackForTests())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatalf("dial loopback with test option: %v", err)
	}
	conn.Close()
}
