// Package manifests holds contract tests that pin the security invariants of
// the egress-gate reference manifests under deploy/ and the container image
// definition. The module is standard-library-only, so deploy/*.yaml files are
// parsed with the tiny block-YAML subset parser in manifests_test.go instead
// of a third-party YAML dependency.
package manifests
