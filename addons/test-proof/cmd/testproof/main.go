// Command testproof is the test-proof CLI from docs/notes/test-proofs.md
// §5–§6: `verify` gates the expensive verification suite on a cryptographically
// verified claim hit (exit 0 = skip the suite), `attest` mints the claim from
// an agent-free CI job via the notary's OIDC write path, and `pending`
// inspects in-flight single-flight leases.
//
// Verify fails open (§3.5): any miss — store outage, invalid signature,
// pending timeout, or TESTPROOF_BYPASS=1 — exits 1 with the reason on stderr,
// so CI simply runs the suite instead of blocking.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/wrossmorrow/github-agent-runner/addons/test-proof/internal/cli"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "verify":
		err = runVerify(os.Args[2:], os.Stdout, os.Stderr)
	case "attest":
		err = runAttest(os.Args[2:], os.Stdout, os.Stderr)
	case "pending":
		err = runPending(os.Args[2:], os.Stdout, os.Stderr)
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "testproof: unknown subcommand %q\n\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "testproof: %v\n", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: testproof <subcommand> [flags]

Subcommands:
  verify   Gate the verification suite on a verified proof (exit 0 = hit, skip; exit 1 = miss, run)
  attest   Mint a claim through the notary (agent-free CI jobs only, never jobs running PR code)
  pending  List active single-flight pending leases for a tree

Common flags:
  --backend string   proof-store backend: "http" (default) or "github" (Sigstore attestations + Check Runs)
  --server string    v1/claims service URL (http backend only; default $TESTPROOF_SERVER)

Run "testproof <subcommand> -h" for subcommand flags.
`)
}

// resolveBackend builds the pluggable backend (§7.8). The "github"
// (Sigstore attestations + Check Runs) backend reads the ambient GitHub
// Actions environment ($GITHUB_TOKEN/$GH_TOKEN, $GITHUB_API_URL,
// $GITHUB_SHA); repo is the already-resolved owner/name lookup key, and
// githubExpiresIn overrides the github-backend claim TTL when positive.
func resolveBackend(name, serverURL, repo string, githubExpiresIn time.Duration) (cli.Backend, error) {
	switch strings.TrimSpace(name) {
	case "", "http":
		return cli.NewHTTPBackend(serverURL, nil)
	case "github":
		return cli.NewGitHubBackendFromEnv(repo, githubExpiresIn, os.Getenv)
	default:
		return nil, fmt.Errorf("unknown backend %q (want \"http\" or \"github\")", name)
	}
}

// resolvedRepo returns the repo lookup key: the flag value or $GITHUB_REPOSITORY.
func resolvedRepo(flagVal string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
}

func envServer(flagVal string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("TESTPROOF_SERVER"))
}

func runVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tree := fs.String("tree", "", "git tree SHA to look up (required)")
	kind := fs.String("kind", "", "claim kind, e.g. test-pass (required)")
	cmd := fs.String("cmd", "", "verification command; hashed into command_hash (required)")
	repo := fs.String("repo", "", "repository (default $GITHUB_REPOSITORY)")
	toolchain := fs.String("toolchain", "", "toolchain fingerprint (§7.3), part of the lookup key")
	wait := fs.Duration("wait", 0, "poll while a lease is pending, up to this duration (e.g. 3m); 0 = no waiting")
	backendName := fs.String("backend", "http", "proof-store backend: http (v1) or github (Sigstore attestations + Check Runs)")
	server := fs.String("server", "", "v1/claims service URL (http backend; default $TESTPROOF_SERVER)")
	jsonOut := fs.Bool("json", false, "print a machine-readable result to stdout")
	if err := fs.Parse(args); err != nil {
		// Fail open (§3.5): a verify usage error is a clean miss, exit 1.
		fmt.Fprintf(stderr, "testproof: %v (fail open, running tests)\n", err)
		os.Exit(cli.ExitMiss)
	}
	serverURL := envServer(*server)
	backend, err := resolveBackend(*backendName, serverURL, resolvedRepo(*repo), 0)
	if err != nil {
		fmt.Fprintf(stderr, "testproof: %v (fail open, running tests)\n", err)
		os.Exit(cli.ExitMiss)
	}
	code := cli.RunVerify(context.Background(), stdout, stderr, cli.VerifyOptions{
		Repo:      *repo,
		GitTree:   *tree,
		Kind:      *kind,
		Command:   *cmd,
		Toolchain: *toolchain,
		Wait:      *wait,
		JSON:      *jsonOut,
		Backend:   backend,
	})
	os.Exit(code)
	return nil
}

func runAttest(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tree := fs.String("tree", "", "git tree SHA (required; git rev-parse HEAD^{tree})")
	kind := fs.String("kind", "", "claim kind, e.g. test-pass (required)")
	cmd := fs.String("cmd", "", "verification command; hashed into command_hash (required)")
	repo := fs.String("repo", "", "repository (default $GITHUB_REPOSITORY)")
	toolchain := fs.String("toolchain", "", "toolchain fingerprint (§7.3)")
	egress := fs.String("egress", "blocked", "egress mode of the verified run: blocked or allowed (§7.4)")
	exitCode := fs.Int("exit-code", 0, "exit code of the verified command")
	summaryJSON := fs.String("summary-json", "", "JSON object for the claim summary {passed,failed,skipped,duration_ms}")
	token := fs.String("token", "", "explicit OIDC bearer token for local runs; visible in /proc/*/cmdline and shell history — prefer $TESTPROOF_TOKEN or the ambient GitHub Actions OIDC")
	audience := fs.String("audience", "", "OIDC audience for the ambient token exchange (default sts.amazonaws.com)")
	expiresIn := fs.Duration("expires-in", 0, "github backend only: claim lifetime stamped as expires_at (default 24h; the http notary assigns its own TTL)")
	backendName := fs.String("backend", "http", "proof-store backend: http (v1) or github (Sigstore attestations + Check Runs)")
	server := fs.String("server", "", "v1/claims service URL (http backend; default $TESTPROOF_SERVER)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	serverURL := envServer(*server)
	// --expires-in wins over $TESTPROOF_GITHUB_CLAIM_TTL, which in turn falls
	// back to the backend default (24h).
	claimTTL := *expiresIn
	if claimTTL == 0 {
		if raw := strings.TrimSpace(os.Getenv("TESTPROOF_GITHUB_CLAIM_TTL")); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil {
				return fmt.Errorf("invalid TESTPROOF_GITHUB_CLAIM_TTL %q: %w", raw, err)
			}
			claimTTL = d
		}
	}
	backend, err := resolveBackend(*backendName, serverURL, resolvedRepo(*repo), claimTTL)
	if err != nil {
		return err
	}
	attester, ok := backend.(cli.Attester)
	if !ok {
		return errors.New("backend does not support the notary write path")
	}
	code := cli.RunAttest(context.Background(), stdout, stderr, cli.AttestOptions{
		Repo:        *repo,
		GitTree:     *tree,
		Kind:        *kind,
		Command:     *cmd,
		Toolchain:   *toolchain,
		Egress:      *egress,
		ExitCode:    *exitCode,
		SummaryJSON: *summaryJSON,
		Token:       *token,
		Audience:    *audience,
		Backend:     attester,
	})
	os.Exit(code)
	return nil
}

func runPending(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pending", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tree := fs.String("tree", "", "git tree SHA (required)")
	kind := fs.String("kind", "", "optional claim kind filter")
	repo := fs.String("repo", "", "repository (default $GITHUB_REPOSITORY)")
	toolchain := fs.String("toolchain", "", "optional toolchain fingerprint filter")
	jsonOut := fs.Bool("json", false, "print the lease list as JSON")
	backendName := fs.String("backend", "http", "proof-store backend: http (v1) or github (Sigstore attestations + Check Runs)")
	server := fs.String("server", "", "v1/claims service URL (http backend; default $TESTPROOF_SERVER)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	serverURL := envServer(*server)
	backend, err := resolveBackend(*backendName, serverURL, resolvedRepo(*repo), 0)
	if err != nil {
		return err
	}
	code := cli.RunPending(context.Background(), stdout, stderr, cli.PendingOptions{
		Repo:      *repo,
		GitTree:   *tree,
		Kind:      *kind,
		Toolchain: *toolchain,
		JSON:      *jsonOut,
		Backend:   backend,
	})
	os.Exit(code)
	return nil
}
