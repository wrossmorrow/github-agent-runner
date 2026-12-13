// Command gh-broker is the policy-gated GitHub broker (EGR-15b) that runs in
// the github-auth sidecar. It listens on a plain-HTTP loopback address that
// the agent container routes its GitHub traffic through, so the installation
// bearer token never enters the agent container: the broker reads it from
// /tokens/token (re-read per request to track github-auth's refresh
// rotation) and attaches it only on the broker->GitHub hop.
//
// Policy is enforced per GH_BROKER_MODE capability mode:
//
//   - read-only (default): GET /repos/<owner>/<repo>/**, allowlisted GraphQL
//     review-thread queries, and POST/PATCH issue/PR comment + review
//     endpoints only after server-side sanitization passes.
//   - write: read-only plus git-receive-pack (push), POST /pulls, and the
//     GraphQL review-thread resolution mutation.
//   - release: write plus draft-release endpoints: created releases must be
//     drafts, and PATCH may only edit releases that are already drafts
//     (verified server-side), so published releases can never be mutated
//     or republished. Legacy write-superset mode, kept unchanged for
//     existing deployments.
//   - release-draft: read-only plus the same draft-release endpoints as
//     release, without git-receive-pack pushes, PR creation, or
//     review-thread resolution — the least-privilege mode for release-notes
//     runners.
//
// Git traffic is proxied as smart-HTTP to https://github.com/<owner>/<repo>.git
// with Basic (x-access-token:<token>) auth injected upstream-only; REST and
// GraphQL go to https://api.github.com with Bearer auth. Anything outside the
// policy fails closed with a logged denial.
//
// This command is pure Go and builds statically with CGO_ENABLED=0; it has no
// image or CI wiring yet (that lands in a maintainer PR between 2a and 2b).
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	defaultTokenFile  = "/tokens/token"
	defaultListenAddr = "127.0.0.1:8585"
)

func main() {
	cfg, err := configFromEnv(os.Getenv)
	if err != nil {
		log.Fatalf("gh-broker: %v", err)
	}
	br, err := newBroker(cfg)
	if err != nil {
		log.Fatalf("gh-broker: %v", err)
	}
	srv := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           br,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("gh-broker: listening on %s (mode=%s repo=%s/%s tokenFile=%s)",
		cfg.listenAddr, cfg.mode, cfg.owner, cfg.repo, cfg.tokenFile)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("gh-broker: server failed: %v", err)
	}
}

// configFromEnv resolves the broker configuration from the environment:
//
//   - GITHUB_REPO_NAME (required): the allowed owner/repo, sourced from the
//     already-rendered deployment env.
//   - GH_BROKER_MODE: capability mode (read-only default).
//   - GH_BROKER_TOKEN_FILE: token file path (default /tokens/token).
//   - GH_BROKER_ADDR: loopback listen address (default 127.0.0.1:8585).
func configFromEnv(getenv func(string) string) (brokerConfig, error) {
	var cfg brokerConfig
	repo := strings.TrimSpace(getenv("GITHUB_REPO_NAME"))
	if repo == "" {
		return cfg, fmt.Errorf("GITHUB_REPO_NAME is required")
	}
	owner, name, _ := strings.Cut(repo, "/")
	if !repoNamePattern.MatchString(repo) {
		return cfg, fmt.Errorf("invalid GITHUB_REPO_NAME %q (want owner/repo)", repo)
	}
	cfg.owner, cfg.repo = owner, name

	mode, err := ParseMode(getenv("GH_BROKER_MODE"))
	if err != nil {
		return cfg, err
	}
	cfg.mode = mode

	cfg.tokenFile = strings.TrimSpace(getenv("GH_BROKER_TOKEN_FILE"))
	if cfg.tokenFile == "" {
		cfg.tokenFile = defaultTokenFile
	}
	cfg.listenAddr = strings.TrimSpace(getenv("GH_BROKER_ADDR"))
	if cfg.listenAddr == "" {
		cfg.listenAddr = defaultListenAddr
	}
	return cfg, nil
}
