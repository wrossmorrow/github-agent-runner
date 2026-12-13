// Command gocacheprog implements Go 1.24+'s GOCACHEPROG protocol backed by a
// fast pod-local disk cache and an optional HTTP CAS/AC remote cache compatible
// with bazel-remote (GET/PUT /cas/<sha256> and GET/PUT /ac/<sha256>).
//
// Design properties:
//   - Zero external dependencies (pure Go stdlib, static CGO_ENABLED=0).
//   - Fail-open: any remote HTTP error, timeout, or checksum mismatch degrades
//     transparently to a cache miss / no-op put so builds never fail due to
//     remote cache availability.
//   - Content verification: every downloaded CAS blob is SHA-256 verified
//     against its expected cas_key before being exposed to the Go toolchain.
//   - Async remote puts: local disk writes complete immediately so `go build`
//     does not block on HTTP upload latency; in-flight uploads flush on `close`.
//   - Read-only mode (`--read-only`): skips all remote PUTs while still
//     serving remote GET hits and caching locally for the current pod.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ProgRequest matches Go's cmd/go/internal/cacheprog.ProgRequest wire format.
type ProgRequest struct {
	ID       int64  `json:"ID"`
	Command  string `json:"Command"`
	ActionID []byte `json:"ActionID,omitempty"`
	OutputID []byte `json:"OutputID,omitempty"`
	BodySize int64  `json:"BodySize,omitempty"`
}

// ProgResponse matches Go's cmd/go/internal/cacheprog.ProgResponse wire format.
type ProgResponse struct {
	ID            int64      `json:"ID"`
	Err           string     `json:"Err,omitempty"`
	KnownCommands []string   `json:"KnownCommands,omitempty"`
	Miss          bool       `json:"Miss,omitempty"`
	OutputID      []byte     `json:"OutputID,omitempty"`
	Size          int64      `json:"Size,omitempty"`
	Time          *time.Time `json:"Time,omitempty"`
	DiskPath      string     `json:"DiskPath,omitempty"`
}

// acRecord is stored as JSON at both <dir>/ac/<acKey>.json and <endpoint>/ac/<acKey>.
type acRecord struct {
	OutputID string    `json:"output_id"`
	CASKey   string    `json:"cas_key"`
	Size     int64     `json:"size"`
	Time     time.Time `json:"time"`
}

const (
	maxACBytes  int64 = 64 << 10  // 64 KiB cap for AC JSON records
	maxCASBytes int64 = 512 << 20 // 512 MiB cap for a single compiled/test CAS blob
)

type config struct {
	endpoint     string
	dir          string
	prefix       string
	readOnly     bool
	timeout      time.Duration
	drainTimeout time.Duration
	workers      int
	verbose      bool
}

type uploadJob struct {
	acKey   string
	casKey  string
	casPath string
	acBytes []byte
}

type cacheProg struct {
	cfg    config
	client *http.Client

	uploadCtx    context.Context
	uploadCancel context.CancelFunc
	putCh        chan uploadJob
	putWG        sync.WaitGroup
	closeMu      sync.Mutex
	closed       bool

	writeMu sync.Mutex
	enc     *json.Encoder
	bw      *bufio.Writer

	// Stats (atomic; optionally logged on close when --verbose).
	localHits  atomic.Int64
	remoteHits atomic.Int64
	misses     atomic.Int64
	puts       atomic.Int64
	remotePuts atomic.Int64
	remoteErrs atomic.Int64
}

func main() {
	cfg := parseFlags(os.Args[1:], os.Getenv)
	if err := run(context.Background(), cfg, os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "gocacheprog: %v\n", err)
		os.Exit(1)
	}
}

func parseFlags(args []string, getenv func(string) string) config {
	fs := flag.NewFlagSet("gocacheprog", flag.ExitOnError)
	defaultDir := strings.TrimSpace(getenv("GOCACHEPROG_DIR"))
	if defaultDir == "" {
		defaultDir = strings.TrimSpace(getenv("GOCACHE"))
	}
	if defaultDir == "" {
		defaultDir = filepath.Join(os.TempDir(), "gocacheprog")
	}
	defaultRO := strings.EqualFold(strings.TrimSpace(getenv("GOCACHEPROG_READ_ONLY")), "true") ||
		strings.TrimSpace(getenv("GOCACHEPROG_READ_ONLY")) == "1"

	var cfg config
	fs.StringVar(&cfg.endpoint, "endpoint", strings.TrimSpace(getenv("GOCACHEPROG_ENDPOINT")), "base URL of HTTP CAS/AC remote cache (e.g. http://bazel-remote.infra.svc:8080)")
	fs.StringVar(&cfg.dir, "dir", defaultDir, "pod-local disk cache directory")
	fs.StringVar(&cfg.prefix, "prefix", strings.TrimSpace(getenv("GOCACHEPROG_PREFIX")), "optional key namespace prefix mixed into action IDs")
	fs.BoolVar(&cfg.readOnly, "read-only", defaultRO, "disable remote PUTs (remote GETs and local disk caching remain enabled)")
	fs.DurationVar(&cfg.timeout, "timeout", 15*time.Second, "per-request HTTP timeout for remote cache operations")
	fs.DurationVar(&cfg.drainTimeout, "drain-timeout", 10*time.Second, "maximum time to wait for in-flight remote uploads on close before dropping remaining uploads")
	fs.IntVar(&cfg.workers, "workers", 8, "maximum concurrent background HTTP upload workers")
	fs.BoolVar(&cfg.verbose, "verbose", false, "log cache stats and remote errors to stderr")
	_ = fs.Parse(args)

	cfg.endpoint = strings.TrimRight(strings.TrimSpace(cfg.endpoint), "/")
	if cfg.workers < 1 {
		cfg.workers = 1
	}
	if cfg.timeout <= 0 {
		cfg.timeout = 15 * time.Second
	}
	if cfg.drainTimeout <= 0 {
		cfg.drainTimeout = 10 * time.Second
	}
	return cfg
}

func run(ctx context.Context, cfg config, stdin io.Reader, stdout, stderr io.Writer) error {
	client := &http.Client{
		Timeout: cfg.timeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     60 * time.Second,
		},
	}
	return runWithClient(ctx, cfg, client, stdin, stdout, stderr)
}

func runWithClient(ctx context.Context, cfg config, client *http.Client, stdin io.Reader, stdout, stderr io.Writer) error {
	if err := os.MkdirAll(filepath.Join(cfg.dir, "ac"), 0o755); err != nil {
		return fmt.Errorf("create local ac dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.dir, "cas"), 0o755); err != nil {
		return fmt.Errorf("create local cas dir: %w", err)
	}

	uploadCtx, uploadCancel := context.WithCancel(ctx)
	bw := bufio.NewWriterSize(stdout, 64*1024)
	cp := &cacheProg{
		cfg:          cfg,
		client:       client,
		uploadCtx:    uploadCtx,
		uploadCancel: uploadCancel,
		bw:           bw,
		enc:          json.NewEncoder(bw),
	}

	if cfg.endpoint != "" && !cfg.readOnly {
		cp.putCh = make(chan uploadJob, cfg.workers*16)
		for i := 0; i < cfg.workers; i++ {
			cp.putWG.Add(1)
			go cp.uploadWorker(stderr)
		}
	}

	// Advertise supported commands per Go GOCACHEPROG protocol.
	if err := cp.send(ProgResponse{KnownCommands: []string{"get", "put", "close"}}); err != nil {
		cp.drainUploads()
		return fmt.Errorf("write capabilities banner: %w", err)
	}

	dec := json.NewDecoder(bufio.NewReaderSize(stdin, 64*1024))
	var reqWG sync.WaitGroup

	for {
		var req ProgRequest
		if err := dec.Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			reqWG.Wait()
			cp.drainUploads()
			return fmt.Errorf("decode request: %w", err)
		}

		// For "put" with BodySize > 0, Go sends a second JSON value (base64
		// string) immediately following the ProgRequest on stdin. Must be read
		// synchronously on the decoder goroutine before reading the next request.
		var body []byte
		if req.Command == "put" && req.BodySize > 0 {
			if err := dec.Decode(&body); err != nil {
				reqWG.Wait()
				cp.drainUploads()
				return fmt.Errorf("decode put body for ID %d: %w", req.ID, err)
			}
		}

		if req.Command == "close" {
			reqWG.Wait()
			cp.drainUploads()
			if cfg.verbose {
				fmt.Fprintf(stderr, "gocacheprog: stats local_hits=%d remote_hits=%d misses=%d puts=%d remote_puts=%d remote_errs=%d\n",
					cp.localHits.Load(), cp.remoteHits.Load(), cp.misses.Load(),
					cp.puts.Load(), cp.remotePuts.Load(), cp.remoteErrs.Load())
			}
			return cp.send(ProgResponse{ID: req.ID})
		}

		reqWG.Add(1)
		go func(r ProgRequest, b []byte) {
			defer reqWG.Done()
			resp := cp.handle(ctx, r, b, stderr)
			_ = cp.send(resp)
		}(req, body)
	}

	reqWG.Wait()
	cp.drainUploads()
	return nil
}

func (cp *cacheProg) send(resp ProgResponse) error {
	cp.writeMu.Lock()
	defer cp.writeMu.Unlock()
	if err := cp.enc.Encode(resp); err != nil {
		return err
	}
	return cp.bw.Flush()
}

func (cp *cacheProg) drainUploads() {
	cp.closeMu.Lock()
	if !cp.closed && cp.putCh != nil {
		cp.closed = true
		close(cp.putCh)
	}
	cp.closeMu.Unlock()

	if cp.putCh == nil {
		cp.uploadCancel()
		return
	}

	done := make(chan struct{})
	go func() {
		cp.putWG.Wait()
		close(done)
	}()

	drain := cp.cfg.drainTimeout
	if drain <= 0 {
		drain = 10 * time.Second
	}
	timer := time.NewTimer(drain)
	defer timer.Stop()

	select {
	case <-done:
		cp.uploadCancel()
	case <-timer.C:
		// Cancel in-flight HTTP uploads so close never stalls build shutdown
		// when a remote cache is congested or blackholing connections.
		cp.uploadCancel()
		<-done
	}
}

func (cp *cacheProg) handle(ctx context.Context, req ProgRequest, body []byte, stderr io.Writer) ProgResponse {
	switch req.Command {
	case "get":
		return cp.handleGet(ctx, req, stderr)
	case "put":
		return cp.handlePut(req, body)
	default:
		return ProgResponse{ID: req.ID, Err: fmt.Sprintf("unknown command %q", req.Command)}
	}
}

func (cp *cacheProg) actionKey(actionID []byte) string {
	h := sha256.New()
	if cp.cfg.prefix != "" {
		_, _ = io.WriteString(h, cp.cfg.prefix)
		_, _ = h.Write([]byte{0})
	}
	_, _ = h.Write(actionID)
	return hex.EncodeToString(h.Sum(nil))
}

func (cp *cacheProg) acLocalPath(acKey string) string {
	return filepath.Join(cp.cfg.dir, "ac", acKey+".json")
}

func (cp *cacheProg) casLocalPath(casKey string) string {
	return filepath.Join(cp.cfg.dir, "cas", casKey)
}

func (cp *cacheProg) handleGet(ctx context.Context, req ProgRequest, stderr io.Writer) ProgResponse {
	acKey := cp.actionKey(req.ActionID)

	// 1. Fast path: local disk hit.
	if resp, ok := cp.tryLocalGet(req.ID, acKey); ok {
		cp.localHits.Add(1)
		return resp
	}

	// 2. Remote HTTP fallback (fail-open).
	if cp.cfg.endpoint != "" {
		if resp, ok := cp.tryRemoteGet(ctx, req.ID, acKey, stderr); ok {
			cp.remoteHits.Add(1)
			return resp
		}
	}

	cp.misses.Add(1)
	return ProgResponse{ID: req.ID, Miss: true}
}

func (cp *cacheProg) tryLocalGet(reqID int64, acKey string) (ProgResponse, bool) {
	raw, err := os.ReadFile(cp.acLocalPath(acKey))
	if err != nil {
		return ProgResponse{}, false
	}
	var rec acRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return ProgResponse{}, false
	}
	outID, err := hex.DecodeString(rec.OutputID)
	if err != nil || len(outID) != sha256.Size || !isSHA256Hex(rec.CASKey) || hex.EncodeToString(outID) != rec.CASKey {
		return ProgResponse{}, false
	}
	casPath := cp.casLocalPath(rec.CASKey)
	st, err := os.Stat(casPath)
	if err != nil || st.Size() != rec.Size {
		return ProgResponse{}, false
	}
	t := rec.Time
	return ProgResponse{
		ID:       reqID,
		OutputID: outID,
		Size:     rec.Size,
		Time:     &t,
		DiskPath: casPath,
	}, true
}

func (cp *cacheProg) tryRemoteGet(ctx context.Context, reqID int64, acKey string, stderr io.Writer) (ProgResponse, bool) {
	acURL := cp.cfg.endpoint + "/ac/" + acKey
	acBody, err := cp.httpGet(ctx, acURL, maxACBytes)
	if err != nil {
		if !errors.Is(err, errNotFound) {
			cp.recordRemoteErr(stderr, "GET %s: %v", acURL, err)
		}
		return ProgResponse{}, false
	}

	var rec acRecord
	if err := json.Unmarshal(acBody, &rec); err != nil {
		cp.recordRemoteErr(stderr, "invalid AC JSON for %s: %v", acKey, err)
		return ProgResponse{}, false
	}
	outID, err := hex.DecodeString(rec.OutputID)
	if err != nil || len(outID) != sha256.Size || !isSHA256Hex(rec.CASKey) || hex.EncodeToString(outID) != rec.CASKey || rec.Size < 0 || rec.Size > maxCASBytes {
		cp.recordRemoteErr(stderr, "malformed AC record for %s", acKey)
		return ProgResponse{}, false
	}

	casPath := cp.casLocalPath(rec.CASKey)
	if st, err := os.Stat(casPath); err != nil || st.Size() != rec.Size {
		casURL := cp.cfg.endpoint + "/cas/" + rec.CASKey
		blob, err := cp.httpGet(ctx, casURL, rec.Size)
		if err != nil {
			if !errors.Is(err, errNotFound) {
				cp.recordRemoteErr(stderr, "GET %s: %v", casURL, err)
			}
			return ProgResponse{}, false
		}
		if int64(len(blob)) != rec.Size {
			cp.recordRemoteErr(stderr, "CAS size mismatch for %s: got %d want %d", rec.CASKey, len(blob), rec.Size)
			return ProgResponse{}, false
		}
		sum := sha256.Sum256(blob)
		if hex.EncodeToString(sum[:]) != rec.CASKey {
			cp.recordRemoteErr(stderr, "CAS sha256 mismatch for %s", rec.CASKey)
			return ProgResponse{}, false
		}
		if err := writeFileAtomic(casPath, blob); err != nil {
			cp.recordRemoteErr(stderr, "write local CAS %s: %v", rec.CASKey, err)
			return ProgResponse{}, false
		}
	}

	_ = writeFileAtomic(cp.acLocalPath(acKey), acBody)

	t := rec.Time
	return ProgResponse{
		ID:       reqID,
		OutputID: outID,
		Size:     rec.Size,
		Time:     &t,
		DiskPath: casPath,
	}, true
}

func (cp *cacheProg) handlePut(req ProgRequest, body []byte) ProgResponse {
	acKey := cp.actionKey(req.ActionID)
	sum := sha256.Sum256(body)
	casKey := hex.EncodeToString(sum[:])
	casPath := cp.casLocalPath(casKey)

	if st, err := os.Stat(casPath); err != nil || st.Size() != int64(len(body)) {
		if err := writeFileAtomic(casPath, body); err != nil {
			return ProgResponse{ID: req.ID, Err: fmt.Sprintf("write local CAS: %v", err)}
		}
	}

	rec := acRecord{
		OutputID: hex.EncodeToString(req.OutputID),
		CASKey:   casKey,
		Size:     int64(len(body)),
		Time:     time.Now().UTC(),
	}
	acBytes, err := json.Marshal(rec)
	if err != nil {
		return ProgResponse{ID: req.ID, Err: fmt.Sprintf("marshal AC record: %v", err)}
	}
	if err := writeFileAtomic(cp.acLocalPath(acKey), acBytes); err != nil {
		return ProgResponse{ID: req.ID, Err: fmt.Sprintf("write local AC: %v", err)}
	}

	cp.puts.Add(1)

	// Enqueue async remote upload (best-effort, non-blocking if queue is full).
	if cp.putCh != nil {
		cp.closeMu.Lock()
		if !cp.closed {
			select {
			case cp.putCh <- uploadJob{acKey: acKey, casKey: casKey, casPath: casPath, acBytes: acBytes}:
			default:
				cp.remoteErrs.Add(1)
			}
		}
		cp.closeMu.Unlock()
	}

	return ProgResponse{
		ID:       req.ID,
		DiskPath: casPath,
	}
}

func (cp *cacheProg) uploadWorker(stderr io.Writer) {
	defer cp.putWG.Done()
	for job := range cp.putCh {
		if cp.uploadCtx.Err() != nil {
			cp.remoteErrs.Add(1)
			continue
		}
		ctx, cancel := context.WithTimeout(cp.uploadCtx, cp.cfg.timeout)
		casData, err := os.ReadFile(job.casPath)
		if err != nil {
			cp.recordRemoteErr(stderr, "read local CAS %s for upload: %v", job.casKey, err)
			cancel()
			continue
		}
		// Upload CAS blob first so concurrent readers never observe a dangling AC entry.
		casURL := cp.cfg.endpoint + "/cas/" + job.casKey
		if err := cp.httpPut(ctx, casURL, casData, "application/octet-stream"); err != nil {
			cp.recordRemoteErr(stderr, "PUT %s: %v", casURL, err)
			cancel()
			continue
		}
		acURL := cp.cfg.endpoint + "/ac/" + job.acKey
		if err := cp.httpPut(ctx, acURL, job.acBytes, "application/json"); err != nil {
			cp.recordRemoteErr(stderr, "PUT %s: %v", acURL, err)
			cancel()
			continue
		}
		cp.remotePuts.Add(1)
		cancel()
	}
}

var errNotFound = errors.New("not found")

func (cp *cacheProg) httpGet(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cp.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxACBytes))
		return nil, errNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxACBytes))
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds limit of %d bytes", maxBytes)
	}
	return data, nil
}

func (cp *cacheProg) httpPut(ctx context.Context, rawURL string, data []byte, contentType string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, rawURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	req.Header.Set("Content-Type", contentType)
	resp, err := cp.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxACBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (cp *cacheProg) recordRemoteErr(stderr io.Writer, format string, args ...any) {
	cp.remoteErrs.Add(1)
	if cp.cfg.verbose && stderr != nil {
		fmt.Fprintf(stderr, "gocacheprog: "+format+"\n", args...)
	}
}

func writeFileAtomic(dst string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
