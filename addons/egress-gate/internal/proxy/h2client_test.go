package proxy

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// Minimal HTTP/2 client built directly on frames + hand-rolled HPACK, used to
// exercise the gateway's HTTP/2 CONNECT path without any third-party
// dependency (the stdlib net/http client does not implement h2 CONNECT).

type h2Frame struct {
	Type    uint8
	Flags   uint8
	Stream  uint32
	Payload []byte
}

const (
	h2FrameData      uint8 = 0x0
	h2FrameHeaders   uint8 = 0x1
	h2FrameSettings  uint8 = 0x4
	h2FrameRSTStream uint8 = 0x3
	h2FlagEndStream  uint8 = 0x1
	h2FlagEndHeaders uint8 = 0x4
)

type h2Client struct {
	t      *testing.T
	conn   net.Conn
	frames chan h2Frame
	closed chan struct{}
}

func (e *env) dialH2(t *testing.T) *h2Client {
	t.Helper()
	conn, err := tls.Dial("tcp", e.addr, e.tlsConfig("h2"))
	if err != nil {
		t.Fatalf("dial gateway h2: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	if _, err := conn.Write(preface); err != nil {
		t.Fatal(err)
	}
	if err := writeH2Frame(conn, h2FrameSettings, 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	c := &h2Client{
		t:      t,
		conn:   conn,
		frames: make(chan h2Frame, 64),
		closed: make(chan struct{}),
	}
	go func() {
		defer close(c.closed)
		for {
			f, err := readH2Frame(conn)
			if err != nil {
				return
			}
			c.frames <- f
		}
	}()
	t.Cleanup(func() { conn.Close() })
	return c
}

// connect sends a CONNECT request whose :authority is the tunnel target.
func (c *h2Client) connect(t *testing.T, authority, token string) {
	t.Helper()
	var block []byte
	block = appendHPACKLiteral(block, ":method", "CONNECT")
	block = appendHPACKLiteral(block, ":authority", authority)
	if token != "" {
		block = appendHPACKLiteral(block, "proxy-authorization", "Bearer "+token)
	}
	if err := writeH2Frame(c.conn, h2FrameHeaders, h2FlagEndHeaders, 1, block); err != nil {
		t.Fatalf("send CONNECT headers: %v", err)
	}
}

// awaitResponse reads frames until the response HEADERS arrive. It returns
// true when the response looks like a 200 (:status: 200 is static table
// index 8, encoded as the single indexed field 0x88).
func (c *h2Client) awaitResponse(t *testing.T) bool {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case f, ok := <-c.frames:
			if !ok {
				t.Fatal("connection closed before response headers")
			}
			if f.Type == h2FrameHeaders && f.Stream == 1 {
				return len(f.Payload) > 0 && f.Payload[0] == 0x88
			}
		case <-deadline:
			t.Fatal("timeout awaiting response headers")
		}
	}
}

// awaitRSTOrClose waits for the stream to be reset or the connection to close.
func (c *h2Client) awaitRSTOrClose(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case f, ok := <-c.frames:
			if !ok {
				return
			}
			if f.Type == h2FrameRSTStream && f.Stream == 1 {
				return
			}
		case <-deadline:
			t.Fatal("timeout waiting for stream teardown")
		}
	}
}

func (c *h2Client) sendData(t *testing.T, payload []byte, endStream bool) {
	t.Helper()
	flags := uint8(0)
	if endStream {
		flags = h2FlagEndStream
	}
	if err := writeH2Frame(c.conn, h2FrameData, flags, 1, payload); err != nil {
		t.Fatalf("send data: %v", err)
	}
}

// awaitData reads the next DATA frame payload on stream 1.
func (c *h2Client) awaitData(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case f, ok := <-c.frames:
			if !ok {
				t.Fatal("connection closed before data")
			}
			if f.Type == h2FrameData && f.Stream == 1 {
				return f.Payload
			}
		case <-deadline:
			t.Fatal("timeout awaiting data")
		}
	}
}

func writeH2Frame(w io.Writer, typ, flags uint8, stream uint32, payload []byte) error {
	buf := make([]byte, 9+len(payload))
	buf[0] = byte(len(payload) >> 16)
	buf[1] = byte(len(payload) >> 8)
	buf[2] = byte(len(payload))
	buf[3] = typ
	buf[4] = flags
	binary.BigEndian.PutUint32(buf[5:9], stream&0x7fffffff)
	copy(buf[9:], payload)
	_, err := w.Write(buf)
	return err
}

func readH2Frame(r io.Reader) (h2Frame, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return h2Frame{}, err
	}
	n := int(uint32(hdr[0])<<16 | uint32(hdr[1])<<8 | uint32(hdr[2]))
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return h2Frame{}, err
		}
	}
	return h2Frame{
		Type:    hdr[3],
		Flags:   hdr[4],
		Stream:  binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff,
		Payload: payload,
	}, nil
}

// appendHPACKLiteral appends a literal-never-indexed field with a new name
// and non-Huffman strings — the simplest valid HPACK encoding.
func appendHPACKLiteral(dst []byte, name, value string) []byte {
	dst = append(dst, 0x10) // 0001|0000: never indexed, new name
	dst = appendHPACKString(dst, name)
	dst = appendHPACKString(dst, value)
	return dst
}

func appendHPACKString(dst []byte, s string) []byte {
	dst = append(dst, byte(len(s))) // H=0, 7-bit length (test values < 127)
	return append(dst, s...)
}
