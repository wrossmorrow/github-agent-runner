package proxy

import (
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// idleWatchdog tears a tunnel down when neither direction sees traffic for
// the configured idle timeout. Any read in either direction calls touch().
type idleWatchdog struct {
	idle    time.Duration
	last    atomic.Int64 // unix nano of last activity
	breakFn func()       // unblocks the copy loops (close conns / request body)
}

func newIdleWatchdog(idle time.Duration, breakFn func()) *idleWatchdog {
	w := &idleWatchdog{idle: idle, breakFn: breakFn}
	w.last.Store(time.Now().UnixNano())
	return w
}

func (w *idleWatchdog) touch() {
	w.last.Store(time.Now().UnixNano())
}

// start runs the watchdog until stop is closed or the idle deadline fires.
// done, when non-nil, is closed when the watchdog exits.
func (w *idleWatchdog) start(stop <-chan struct{}, done chan<- struct{}) {
	go func() {
		defer func() {
			if done != nil {
				close(done)
			}
		}()
		timer := time.NewTimer(w.idle)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				if time.Since(time.Unix(0, w.last.Load())) >= w.idle {
					w.breakFn()
					return
				}
				timer.Reset(w.idle)
			}
		}
	}()
}

// serveHijacked tunnels bytes over a hijacked HTTP/1.1 connection.
func (p *Proxy) serveHijacked(hj http.Hijacker, upstream net.Conn, rec *auditRecord) {
	clientConn, _, err := hj.Hijack()
	if err != nil {
		rec.Status = http.StatusBadGateway
		return
	}
	defer clientConn.Close()
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	stop := make(chan struct{})
	var breakOnce sync.Once
	wg := newIdleWatchdog(p.idleTimeout, func() {
		breakOnce.Do(func() {
			clientConn.Close()
			upstream.Close()
		})
	})
	wg.start(stop, nil)
	defer close(stop)

	var tx, rx int64
	var copyWg sync.WaitGroup
	copyWg.Add(2)
	go func() {
		defer copyWg.Done()
		// client -> upstream: ends when the client half-closes. Counted as
		// rx to match the metrics contract (rx = client -> target).
		rx = copyCounting(upstream, clientConn, wg)
		// Half-close the upstream write side when the client is done, so the
		// target can finish replying.
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	go func() {
		defer copyWg.Done()
		// upstream -> client. Counted as tx to match the metrics contract
		// (tx = target -> client).
		tx = copyCounting(clientConn, upstream, wg)
	}()
	copyWg.Wait()
	rec.BytesTx, rec.BytesRx = tx, rx
}

// serveStreamed tunnels bytes over an HTTP/2 CONNECT stream: the 200 response
// headers are flushed first, then r.Body and the upstream connection are
// streamed in both directions.
func (p *Proxy) serveStreamed(w http.ResponseWriter, r *http.Request, upstream net.Conn, rec *auditRecord) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		rec.Status = http.StatusInternalServerError
		return
	}
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	stop := make(chan struct{})
	var breakOnce sync.Once
	// fired is closed when the idle watchdog tears the tunnel down. The
	// handler must not block on upDone after that: a client that never
	// disconnects but stops consuming (HTTP/2 flow-control window exhausted,
	// no WINDOW_UPDATE) parks copyUp inside w.Write, and an unconditional
	// wait would leak the goroutine and the serve() semaphore slot forever.
	fired := make(chan struct{})
	breakFn := func() {
		breakOnce.Do(func() {
			upstream.Close()
			r.Body.Close() // unblocks the request-body reader with an error
			close(fired)
		})
	}
	wg := newIdleWatchdog(p.idleTimeout, breakFn)
	wg.start(stop, nil)
	defer close(stop)

	var tx, rx int64
	var mu sync.Mutex
	copyUp := func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := upstream.Read(buf)
			if n > 0 {
				_, werr := w.Write(buf[:n])
				if werr != nil {
					// The downstream client is gone; stop reading
					// upstream so the tunnel unwinds instead of
					// leaking the upstream connection and starving
					// the idle watchdog.
					return
				}
				// The watchdog may have torn the tunnel down (and
				// the handler returned) just as this write
				// completed; never touch the writer again after
				// teardown started, since net/http panics on writes
				// after the handler finished.
				select {
				case <-fired:
					return
				default:
				}
				flusher.Flush()
				mu.Lock()
				tx += int64(n)
				mu.Unlock()
				wg.touch()
			}
			if err != nil {
				return
			}
		}
	}
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		copyUp()
	}()

	buf := make([]byte, 32*1024)
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			if _, werr := upstream.Write(buf[:n]); werr != nil {
				break
			}
			mu.Lock()
			rx += int64(n)
			mu.Unlock()
			wg.touch()
		}
		if err != nil {
			break
		}
	}
	// Client half-closed: signal EOF upstream but keep relaying the target's
	// reply until the upstream side finishes or the idle watchdog fires.
	if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	select {
	case <-upDone:
	case <-fired:
		// copyUp is wedged in w.Write because the downstream client
		// stopped consuming without disconnecting. Best-effort reset
		// the response stream — a write deadline in the past resets the
		// stream immediately, failing any write already in flight — and
		// give the copy goroutine a bounded grace period to unwind.
		// If it stays wedged, return anyway to release the tunnel slot;
		// the in-flight chunk's byte count is lost on this path.
		if sd, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = sd.SetWriteDeadline(time.Now().Add(-time.Nanosecond))
		}
		select {
		case <-upDone:
		case <-time.After(p.idleTimeout):
		}
	}
	mu.Lock()
	rec.BytesTx, rec.BytesRx = tx, rx
	mu.Unlock()
}

// copyCounting copies src to dst, touching the watchdog on every read. It
// returns the number of bytes copied.
func copyCounting(dst net.Conn, src net.Conn, wg *idleWatchdog) int64 {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total
			}
			total += int64(n)
			wg.touch()
		}
		if err != nil {
			// Closed conns and EOF both end the copy loop quietly.
			return total
		}
	}
}
