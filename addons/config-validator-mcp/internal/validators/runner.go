// Package validators implements the config-validation tools exposed over
// MCP. Every tool shells out to a pinned validator binary through the
// injectable Runner interface so unit tests can substitute fakes.
package validators

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

// ErrBusy is returned when the subprocess semaphore is saturated.
var ErrBusy = errors.New("validation backlog full, try again shortly")

// ErrBinaryNotFound is returned when a validator binary is not on PATH.
var ErrBinaryNotFound = errors.New("validator binary not found")

// isUnavailable reports whether an error means the binary is missing.
func isUnavailable(err error) bool { return errors.Is(err, ErrBinaryNotFound) }

// maxOutputBytes caps captured subprocess stdout/stderr to keep responses
// bounded.
const maxOutputBytes = 256 << 10 // 256 KiB

// CommandSpec describes one subprocess invocation.
type CommandSpec struct {
	Bin   string   // binary name or path, resolved via LookPath
	Args  []string // arguments
	Stdin io.Reader
	Dir   string // working directory (empty = inherit)
	Home  string // HOME for the scrubbed environment (request tmp dir)
}

// RunResult holds captured subprocess output.
type RunResult struct {
	Stdout string
	Stderr string
}

// Runner executes validator subprocesses. Implementations must scrub the
// environment (PATH plus HOME=<request tmp dir> only) and enforce any
// concurrency limits.
type Runner interface {
	Run(ctx context.Context, spec CommandSpec) (RunResult, error)
}

// ExecRunner is the production Runner: it resolves binaries with LookPath,
// runs them under a bounded semaphore, and passes a scrubbed environment.
type ExecRunner struct {
	sem            chan struct{}
	acquireTimeout time.Duration
}

// NewExecRunner builds an ExecRunner allowing at most maxConcurrent
// simultaneous subprocesses; acquires wait up to acquireTimeout before
// returning ErrBusy.
func NewExecRunner(maxConcurrent int, acquireTimeout time.Duration) *ExecRunner {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if acquireTimeout <= 0 {
		acquireTimeout = 10 * time.Second
	}
	return &ExecRunner{sem: make(chan struct{}, maxConcurrent), acquireTimeout: acquireTimeout}
}

// Run implements Runner.
func (r *ExecRunner) Run(ctx context.Context, spec CommandSpec) (RunResult, error) {
	path, err := exec.LookPath(spec.Bin)
	if err != nil {
		return RunResult{}, fmt.Errorf("%w: %s", ErrBinaryNotFound, spec.Bin)
	}
	if err := r.acquire(ctx); err != nil {
		return RunResult{}, err
	}
	defer func() { <-r.sem }()

	cmd := exec.CommandContext(ctx, path, spec.Args...)
	// Scrubbed environment: only PATH (for library/runtime lookup) and HOME
	// pointed at the per-request temp dir.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + spec.Home}
	cmd.Dir = spec.Dir
	var stdout, stderr cappedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if spec.Stdin != nil {
		cmd.Stdin = spec.Stdin
	}
	runErr := cmd.Run()
	res := RunResult{Stdout: stdout.buf.String(), Stderr: stderr.buf.String()}
	if runErr != nil {
		return res, runErr
	}
	return res, nil
}

// acquire takes a semaphore slot, respecting the caller's context and the
// runner's acquire timeout (ErrBusy on saturation).
func (r *ExecRunner) acquire(ctx context.Context) error {
	timer := time.NewTimer(r.acquireTimeout)
	defer timer.Stop()
	select {
	case r.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return fmt.Errorf("%w: timed out acquiring a validation slot", ErrBusy)
	}
}

// cappedBuffer accumulates output up to maxOutputBytes, then discards the
// remainder while keeping what was captured.
type cappedBuffer struct{ buf bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	room := maxOutputBytes - b.buf.Len()
	if room <= 0 {
		return len(p), nil // silently drop overflow
	}
	if len(p) > room {
		// Drop the overflow but report the full length consumed so the
		// io.Writer contract holds (n == len(p) with nil error even when
		// output is truncated). Reporting a short write would make
		// io.Copy fail with ErrShortWrite for a successful process.
		_, _ = b.buf.Write(p[:room])
		return len(p), nil
	}
	return b.buf.Write(p)
}
