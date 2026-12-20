// Package claims implements the agentrunner test-proof claim contract
// (docs/notes/test-proofs.md §2): a JSON ClaimPayload describing a
// verification run keyed by git tree, sealed in a DSSE envelope signed with
// Ed25519 so downstream consumers can verify it offline.
package claims

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// PayloadType is the DSSE payloadType for agentrunner claim v1 envelopes.
const PayloadType = "application/vnd.agentrunner.claim.v1+json"

// Subject identifies the verified code tree.
type Subject struct {
	Repo    string `json:"repo"`
	GitTree string `json:"git_tree"`
	Commit  string `json:"commit"`
}

// Summary is the human-readable test-run summary carried by a claim.
type Summary struct {
	Passed     int   `json:"passed"`
	Failed     int   `json:"failed"`
	Skipped    int   `json:"skipped"`
	DurationMS int64 `json:"duration_ms"`
}

// Claim describes the verification job that produced the proof. Kind keeps
// the contract extensible (unit tests, linters, chart verification, builds);
// (repo, git_tree, kind, command_hash, toolchain) is the lookup key.
type Claim struct {
	Kind        string  `json:"kind"`
	Command     string  `json:"command"`
	CommandHash string  `json:"command_hash"`
	Toolchain   string  `json:"toolchain"`
	Egress      string  `json:"egress"`
	ExitCode    int     `json:"exit_code"`
	Summary     Summary `json:"summary"`
}

// Issuer attributes the claim to the workflow run that produced it.
type Issuer struct {
	WorkflowRef string `json:"workflow_ref"`
	RunID       string `json:"run_id"`
	RunURL      string `json:"run_url"`
}

// ClaimPayload is the JSON body sealed inside a DSSE envelope.
type ClaimPayload struct {
	Subject   Subject   `json:"subject"`
	Claim     Claim     `json:"claim"`
	Issuer    Issuer    `json:"issuer"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Validate enforces the fields required by the lookup key and TTL rules.
// A zero ExpiresAt is allowed: the store assigns issued_at + default TTL.
func (p ClaimPayload) Validate() error {
	if strings.TrimSpace(p.Subject.Repo) == "" {
		return errors.New("claims: subject.repo is required")
	}
	if strings.TrimSpace(p.Subject.GitTree) == "" {
		return errors.New("claims: subject.git_tree is required")
	}
	if strings.TrimSpace(p.Claim.Kind) == "" {
		return errors.New("claims: claim.kind is required")
	}
	if strings.TrimSpace(p.Claim.CommandHash) == "" {
		return errors.New("claims: claim.command_hash is required")
	}
	if p.IssuedAt.IsZero() {
		return errors.New("claims: issued_at is required")
	}
	if !p.ExpiresAt.IsZero() && !p.ExpiresAt.After(p.IssuedAt) {
		return fmt.Errorf("claims: expires_at (%s) must be after issued_at (%s)",
			p.ExpiresAt.UTC().Format(time.RFC3339), p.IssuedAt.UTC().Format(time.RFC3339))
	}
	return nil
}
