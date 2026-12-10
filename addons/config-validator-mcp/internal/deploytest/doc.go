// Package deploytest holds contract tests for the air-gapped deploy
// manifests and Dockerfile of the config-validator-mcp add-on. The tests
// exist as a separate package (test files only) so security-critical
// fields in deploy/*.yaml and the Dockerfile runtime base are locked in
// by `just check-config-validator`.
package deploytest
