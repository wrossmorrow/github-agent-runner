// Command github-app-check performs a live, read-only verification that a
// GitHub App installation has the permissions and repository selection an
// AgenticRunner GitHub App controller expected. It runs OUTSIDE the
// controller (security invariants 1 and 2): the controller never holds
// Secret read RBAC and never dials api.github.com, so this tiny binary is
// the transport for the live check — it mints an RS256 GitHub App JWT from a
// mounted private key, performs exactly one read-only GET against
// /app/installations/<installation-id>, and writes a compact JSON report to
// --out (default /dev/termination-log) which the Job surfaces as its
// termination message.
//
// The binary is stdlib-only (zero third-party modules) and builds statically
// with CGO_ENABLED=0, mirroring cmd/gh-broker's dependency discipline. It
// never mints an installation token and never logs the private key, the App
// JWT, or the Authorization header.
//
// Exit code is 0 on both success and reported failure: the JSON payload in
// --out is the report, and the termination message is the transport. Every
// failure mode — including configuration problems like a missing --app-id or
// an unreadable key file — is folded into the report payload and still
// exits 0; only a failure to write the report itself exits non-zero.
//
// Note on the default --out: /dev/termination-log is a kubelet-created
// host file bind-mounted into the container (not a projected volume), so
// fsGroup does not apply to it. The kubelet creates it world-writable
// (it chmods the file 0666 regardless of umask before mounting, see
// pkg/kubelet/kuberuntime makeTerminationMessagePathMounts), so a non-root
// (e.g. uid 1000) container CAN write it; the ephemeral verification Job
// (pkg/controller) relies on that. Only if a runtime departs from the CRI
// contract should a deployment pass an explicit --out.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"
)

const (
	defaultAPIURL  = "https://api.github.com"
	defaultOutFile = "/dev/termination-log"
	defaultTimeout = 15 * time.Second

	// maxPayloadBytes is the hard size cap for the report written to --out;
	// the termination message budget is small, so oversized payloads are
	// truncated safely rather than rejected.
	maxPayloadBytes = 4096

	// maxResponseBytes bounds the API response body decoded into memory.
	// The valid installation object is far smaller; anything past this cap
	// fails the decode and lands in the normal error-report path instead of
	// growing memory unboundedly (defense in depth for a misconfigured or
	// hostile --api-url).
	maxResponseBytes = 1 << 20
)

// installationIDPattern guards the URL path segment derived from the
// installation id, so a hostile or misconfigured value can never inject path
// elements into the single request this binary performs.
var installationIDPattern = regexp.MustCompile(`^[0-9]+$`)

type options struct {
	privateKeyFile string
	appID          string
	installationID string
	apiURL         string
	out            string
	timeout        time.Duration
}

func main() {
	var opts options
	flag.StringVar(&opts.privateKeyFile, "private-key-file", "", "path to the mounted GitHub App private key PEM (no env fallback)")
	flag.StringVar(&opts.appID, "app-id", os.Getenv("GITHUB_APP_ID"), "GitHub App id (env: GITHUB_APP_ID)")
	flag.StringVar(&opts.installationID, "installation-id", os.Getenv("GITHUB_APP_INSTALLATION_ID"), "GitHub App installation id (env: GITHUB_APP_INSTALLATION_ID)")
	flag.StringVar(&opts.apiURL, "api-url", defaultAPIURL, "GitHub API base URL")
	flag.StringVar(&opts.out, "out", defaultOutFile, "file to write the JSON report to (termination message transport)")
	flag.DurationVar(&opts.timeout, "timeout", defaultTimeout, "timeout for the single API request")
	flag.Parse()

	if err := check(opts); err != nil {
		fmt.Fprintf(os.Stderr, "github-app-check: %v\n", err)
		os.Exit(1)
	}
}

// report is the compact JSON payload written to --out. Exactly one shape is
// emitted: success fields (slug/permissions/repositorySelection/suspended)
// or the error field, always with checkedAt. Suspended is a pointer with
// omitempty so failure payloads never assert "not suspended" for a check
// that never contacted GitHub; consumers must treat a missing suspended as
// "unknown" and check error first.
type report struct {
	Slug                string          `json:"slug,omitempty"`
	Permissions         json.RawMessage `json:"permissions,omitempty"`
	RepositorySelection string          `json:"repositorySelection,omitempty"`
	Suspended           *bool           `json:"suspended,omitempty"`
	Error               string          `json:"error,omitempty"`
	CheckedAt           string          `json:"checkedAt"`
}

// check performs the verification and always writes a report to opts.out
// (success or failure payload). Every failure — configuration problems
// (bad flags, unreadable key file) as well as HTTP/transport failures — is
// written as the payload and exits 0; it returns an error only when the
// report itself cannot be written.
func check(opts options) error {
	rep, err := verify(opts)
	if err != nil {
		rep = report{
			Error:     err.Error(),
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
		}
	}
	return writeReport(opts.out, rep)
}

// installationResponse is the subset of the GET /app/installations/<id>
// response this binary reports on. suspended_at is kept raw so any
// non-null value (timestamp string in current API, bool shape tolerated)
// flips suspended to true.
type installationResponse struct {
	Slug                string          `json:"slug"`
	Permissions         json.RawMessage `json:"permissions"`
	RepositorySelection string          `json:"repository_selection"`
	SuspendedAt         json.RawMessage `json:"suspended_at"`
	Suspended           *bool           `json:"suspended"`
}

// verify runs the live check: load the key, mint an App JWT, perform the
// single read-only request, and map the response to a report.
func verify(opts options) (report, error) {
	if opts.appID == "" {
		return report{}, fmt.Errorf("--app-id is required")
	}
	if !installationIDPattern.MatchString(opts.installationID) {
		return report{}, fmt.Errorf("--installation-id must be a numeric installation id")
	}
	if opts.privateKeyFile == "" {
		return report{}, fmt.Errorf("--private-key-file is required")
	}
	if opts.timeout <= 0 {
		return report{}, fmt.Errorf("--timeout must be positive")
	}

	key, err := loadPrivateKey(opts.privateKeyFile)
	if err != nil {
		return report{}, err
	}
	token, err := mintAppJWT(opts.appID, key, time.Now())
	if err != nil {
		return report{}, fmt.Errorf("minting app jwt: %w", err)
	}

	url := opts.apiURL + "/app/installations/" + opts.installationID
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return report{}, fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")

	// Explicitly honor HTTPS_PROXY via http.ProxyFromEnvironment.
	client := &http.Client{
		Timeout:   opts.timeout,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
	}
	resp, err := client.Do(req)
	if err != nil {
		return report{}, fmt.Errorf("github api request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return report{}, fmt.Errorf("github api returned HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	var ir installationResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&ir); err != nil {
		return report{}, fmt.Errorf("decoding github api response: %w", err)
	}

	suspended := ir.SuspendedAt != nil && string(ir.SuspendedAt) != "null"
	if ir.Suspended != nil && *ir.Suspended {
		suspended = true
	}

	return report{
		Slug:                ir.Slug,
		Permissions:         ir.Permissions,
		RepositorySelection: ir.RepositorySelection,
		Suspended:           &suspended,
		CheckedAt:           time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// writeReport serializes rep and writes it to path, guaranteeing valid JSON
// under maxPayloadBytes: if the full payload exceeds the cap, permissions is
// dropped first; if it still exceeds the cap, a valid JSON error object is
// emitted instead.
func writeReport(path string, rep report) error {
	data, err := marshalReport(rep)
	if err != nil {
		return fmt.Errorf("serializing report: %w", err)
	}
	if len(data) > maxPayloadBytes {
		reduced := rep
		reduced.Permissions = nil
		data, err = marshalReport(reduced)
		if err != nil {
			return fmt.Errorf("serializing report: %w", err)
		}
		if len(data) > maxPayloadBytes {
			data, err = marshalReport(report{
				Error:     "report payload exceeded 4096 bytes and was truncated",
				CheckedAt: rep.CheckedAt,
			})
			if err != nil {
				return fmt.Errorf("serializing report: %w", err)
			}
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("writing report to %s: %w", path, err)
	}
	return nil
}

func marshalReport(rep report) ([]byte, error) {
	data, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	return data, nil
}

// loadPrivateKey reads and parses the mounted PEM private key, accepting
// both PKCS#8 and PKCS#1 encodings. Parse failures are reported without
// echoing any file content.
func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading private key file: %w", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("parsing private key PEM: no PEM block found")
	}
	if block.Type != "PRIVATE KEY" && block.Type != "RSA PRIVATE KEY" {
		return nil, fmt.Errorf("parsing private key PEM: unexpected PEM type %q", block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing private key PEM: not a valid PKCS#8 or PKCS#1 RSA key")
		}
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("parsing private key PEM: not an RSA private key")
	}
	return key, nil
}

// mintAppJWT signs an RS256 GitHub App JWT with claims iss=<app id>,
// iat=now-60s (clock-skew backdating), and exp=now+5m. Only stdlib crypto is
// used; the returned token must never be logged.
func mintAppJWT(appID string, key *rsa.PrivateKey, now time.Time) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	if err != nil {
		return "", fmt.Errorf("encoding jwt header: %w", err)
	}
	claims := []byte(`{"iss":` + issClaim(appID) +
		`,"iat":` + strconv.FormatInt(now.Add(-60*time.Second).Unix(), 10) +
		`,"exp":` + strconv.FormatInt(now.Add(5*time.Minute).Unix(), 10) + `}`)
	if !json.Valid(claims) {
		return "", fmt.Errorf("encoding jwt claims: invalid claim set")
	}
	signingInput := base64RawURL(header) + "." + base64RawURL(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("signing jwt: %w", err)
	}
	return signingInput + "." + base64RawURL(sig), nil
}

// issClaim renders the iss claim as a JSON number for numeric app ids (the
// shape GitHub mints) and as a JSON string otherwise.
func issClaim(appID string) string {
	if _, err := strconv.ParseInt(appID, 10, 64); err == nil {
		return appID
	}
	quoted, _ := json.Marshal(appID)
	return string(quoted)
}

func base64RawURL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}
