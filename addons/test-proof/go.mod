// This module is intentionally CGO_ENABLED=0/pure-Go (like addons/egress-sink):
// the claim store uses the pure-Go modernc.org/sqlite driver, so builds,
// vet, tests, and the distroless Docker image need no C toolchain, and the
// dependency never touches the core pure-Go agentrunner module.
module github.com/wrossmorrow/github-agent-runner/addons/test-proof

go 1.26.0

require (
	github.com/golang-jwt/jwt/v5 v5.3.1
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/sys v0.49.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
