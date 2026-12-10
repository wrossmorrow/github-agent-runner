package dialer

import (
	"net"
	"testing"
)

func newLocalListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func lnPort(ln net.Listener) int {
	return ln.Addr().(*net.TCPAddr).Port
}
