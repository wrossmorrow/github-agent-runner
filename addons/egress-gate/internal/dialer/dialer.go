// Package dialer provides the egress-gate's safe upstream dialer: it enforces
// the allowed-port policy and blocks resolved non-public IPv4 addresses at
// connect time (closing the DNS-rebinding class, EGR-10b).
package dialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Sentinel errors returned by DialContext / PortAllowed.
var (
	// ErrPortNotAllowed means the target port is not in --allowed-ports.
	ErrPortNotAllowed = errors.New("port not allowed")
	// ErrBlockedAddress means the resolved address is not a public IPv4 address.
	ErrBlockedAddress = errors.New("resolved address blocked")
	// ErrBadAddress means the target could not be parsed as host:port.
	ErrBadAddress = errors.New("invalid target address")
)

// blockedV4Ranges are the non-public IPv4 ranges refused at dial time.
var blockedV4Ranges = []struct {
	cidr   string
	reason string
}{
	{"127.0.0.0/8", "loopback"},
	{"10.0.0.0/8", "private-rfc1918"},
	{"172.16.0.0/12", "private-rfc1918"},
	{"192.168.0.0/16", "private-rfc1918"},
	{"100.64.0.0/10", "cgnat"},
	{"169.254.0.0/16", "link-local"},
	{"0.0.0.0/8", "this-network"},
	{"224.0.0.0/4", "multicast"},
	{"240.0.0.0/4", "reserved"},
}

var blockedNets = mustParseNets()

func mustParseNets() []struct {
	net    *net.IPNet
	reason string
} {
	out := make([]struct {
		net    *net.IPNet
		reason string
	}, 0, len(blockedV4Ranges))
	for _, r := range blockedV4Ranges {
		_, n, err := net.ParseCIDR(r.cidr)
		if err != nil {
			panic(err)
		}
		out = append(out, struct {
			net    *net.IPNet
			reason string
		}{n, r.reason})
	}
	return out
}

// ClassifyIP returns the blocked range reason for an IPv4 address, or "" when
// the address is allowed. Non-IPv4 addresses are always blocked (tcp4-only).
func ClassifyIP(addr netip.Addr) string {
	if !addr.IsValid() || !addr.Is4() {
		return "non-ipv4"
	}
	for _, b := range blockedNets {
		if b.net.Contains(addr.AsSlice()) {
			return b.reason
		}
	}
	return ""
}

// Dialer dials upstream tunnels with port and address policy enforced.
type Dialer struct {
	allowedPorts  map[int]bool
	timeout       time.Duration
	allowLoopback bool // TEST-ONLY: permits 127.0.0.1 for local httptest upstreams
}

// Option customizes a Dialer.
type Option func(*Dialer)

// AllowLoopbackForTests relaxes the loopback block so unit tests can tunnel
// to a local test upstream. It must never be used in production wiring.
func AllowLoopbackForTests() Option {
	return func(d *Dialer) { d.allowLoopback = true }
}

// WithTimeout overrides the upstream dial timeout.
func WithTimeout(d time.Duration) Option {
	return func(dial *Dialer) { dial.timeout = d }
}

// New returns a Dialer allowing the given target ports (e.g. [443]).
func New(allowedPorts []int, timeout time.Duration, opts ...Option) (*Dialer, error) {
	if len(allowedPorts) == 0 {
		return nil, fmt.Errorf("dialer: at least one allowed port required")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := &Dialer{allowedPorts: map[int]bool{}, timeout: timeout}
	for _, p := range allowedPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("dialer: invalid port %d", p)
		}
		d.allowedPorts[p] = true
	}
	for _, opt := range opts {
		opt(d)
	}
	return d, nil
}

// PortAllowed reports whether port is in the allowlist.
func (d *Dialer) PortAllowed(port int) bool {
	return d.allowedPorts[port]
}

// ParsePort extracts a target port from a host:port authority.
func ParsePort(authority string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		return "", 0, fmt.Errorf("%w: %v", ErrBadAddress, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("%w: invalid port %q", ErrBadAddress, portStr)
	}
	return host, port, nil
}

// DialContext dials a public IPv4 upstream. The port must be in the
// allowlist; the resolved address is checked before connect().
func (d *Dialer) DialContext(ctx context.Context, authority string) (net.Conn, error) {
	_, port, err := ParsePort(authority)
	if err != nil {
		return nil, err
	}
	if !d.PortAllowed(port) {
		return nil, fmt.Errorf("%w: %d", ErrPortNotAllowed, port)
	}
	nd := net.Dialer{
		Timeout: d.timeout,
		Control: d.control,
	}
	// tcp4 forces IPv4 so every resolved address passes through the blocklist.
	conn, err := nd.DialContext(ctx, "tcp4", authority)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// control runs inside the dialer before connect() and rejects non-public
// resolved addresses (DNS-rebinding defense).
func (d *Dialer) control(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadAddress, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadAddress, err)
	}
	if d.allowLoopback && addr.IsLoopback() {
		return nil
	}
	if reason := ClassifyIP(addr); reason != "" {
		return fmt.Errorf("%w: %s (%s)", ErrBlockedAddress, addr, reason)
	}
	return nil
}

// IsBlocked reports whether err wraps ErrBlockedAddress.
func IsBlocked(err error) bool {
	return errors.Is(err, ErrBlockedAddress)
}
