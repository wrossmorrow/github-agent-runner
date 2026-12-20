package review

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// DefaultProtectedBranches lists branch names rejected by default unless overridden on GhPoster.ProtectedBranches.
var DefaultProtectedBranches = []string{"main", "master", "HEAD"}

// neutralGitConfigArgs returns the global `-c` option prefix every agentrunnerd
// git invocation carries (EGR-13b). During a write-branch run `pi` shares
// agentrunnerd's UID and can plant `.git/config` entries (core.fsmonitor,
// core.hooksPath, filter.* clean/smudge, credential.helper, ...) that git
// would otherwise execute or load from these invocations. The options below
// neutralize the dangerous ones; they mirror the SANDBOX_GIT_FLAGS posture of
// actions/workflow-helper/save_dirty_workdir.py and must stay centralized
// here so gitops.go, runner.go, poster.go, and archive.go share one flag set.
func neutralGitConfigArgs(workspace string) []string {
	args := make([]string, 0, 15)
	if workspace != "" {
		args = append(args, "-c", "safe.directory="+workspace)
	}
	return append(args,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.editor=true",
		"-c", "core.askpass=",
		"-c", "credential.helper=",
		"-c", "protocol.ext.allow=never",
	)
}

// gitHardenedEnv is the sanitized base environment every agentrunnerd git
// subprocess (and any ssh it spawns) runs with (EGR-13b review). pi shares
// agentrunnerd's UID and HOME, so the agent can plant entries in the
// global/system git config (~/.gitconfig, $XDG_CONFIG_HOME/git/config,
// /etc/gitconfig) or in ~/.ssh/config that validateGitDirConfig never sees:
// core.sshCommand, url.<x>.insteadOf (re-aiming a push), http.proxy /
// http.ssl* (MITM of the token-bearing https push), or include.path
// smuggling otherwise-blocked keys. The flags below make git ignore the
// global and system config files entirely, and pin GIT_SSH_COMMAND so git's
// ssh transport never reads ~/.ssh/config (whose ProxyCommand would execute
// inside this token-bearing process). GIT_CONFIG_GLOBAL/GIT_CONFIG_NOSYSTEM
// suppress the XDG and /etc/gitconfig sources; $GIT_CONFIG_SYSTEM is honored
// by git regardless, so GIT_CONFIG_NOSYSTEM=1 covers it.
var gitHardenedEnv = []string{
	"GIT_TERMINAL_PROMPT=0",
	"GIT_CONFIG_GLOBAL=/dev/null",
	"GIT_CONFIG_NOSYSTEM=1",
	"GIT_SSH_COMMAND=ssh -F /dev/null",
}

// gitConfigEnvKeys are the git-config/ssh/TLS/repo-redirect environment
// variables stripped from the inherited environment before gitHardenedEnv is
// appended, so a value planted upstream (even a duplicate key) can never win
// over the hardened settings. The GIT_SSL_*/GIT_PROXY_SSL_* families are
// stripped by prefix: GIT_SSL_NO_VERIFY overrides http.sslVerify per
// git-config(1) and the rest rewrite TLS for the token-bearing transport,
// the same env-injection class the GIT_CONFIG_* stripping exists to prevent.
// GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE/GIT_OBJECT_DIRECTORY/
// GIT_ALTERNATE_OBJECT_DIRECTORIES/GIT_NAMESPACE redirect every repo
// operation (an inherited GIT_INDEX_FILE would also silently beat the value
// archive.go passes via extraEnv), and GIT_EXEC_PATH/GIT_PROXY_COMMAND
// redirect where git finds subcommands and the git:// proxy helper, i.e.
// code execution inside the git process. GIT_CONFIG_PARAMETERS is the
// env-channel twin of GIT_CONFIG_COUNT/KEY/VALUE: contrary to a prior
// assumption, 'key'='value' pairs need no NUL separators (git 2.39.5
// accepts space- or newline-separated pairs), so a planted value could
// override keys the command-line -c neutral flags do not cover (e.g.
// http.sslVerify, url.*.insteadOf) and must be stripped. GIT_ASKPASS/
// SSH_ASKPASS are executed (not just read): on a 401 challenge git spawns
// $GIT_ASKPASS even with GIT_TERMINAL_PROMPT=0, and ssh invokes
// $SSH_ASKPASS for passphrase/confirmation prompts on the scp-style
// remotes this code permits. GIT_EXTERNAL_DIFF keeps the no-external-diff
// guarantee independent of call-site discipline (git diff honors it
// otherwise). Note that the credential-bearing
// GIT_CONFIG_COUNT/KEY/VALUE entries set by runGit are appended after this
// filtering.
func isGitConfigEnvKey(key string) bool {
	switch key {
	case "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM",
		"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_SSH", "GIT_SSH_COMMAND",
		"GIT_TERMINAL_PROMPT",
		"GIT_PROXY_COMMAND",
		"GIT_ASKPASS", "SSH_ASKPASS", "GIT_EXTERNAL_DIFF",
		"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_EXEC_PATH":
		return true
	}
	return strings.HasPrefix(key, "GIT_CONFIG_KEY_") || strings.HasPrefix(key, "GIT_CONFIG_VALUE_") ||
		strings.HasPrefix(key, "GIT_SSL_") || strings.HasPrefix(key, "GIT_PROXY_SSL_")
}

// hardenedGitEnv returns the environment for an agentrunnerd git spawn:
// the inherited environment with the git-config/ssh override variables
// stripped, followed by the hardened defaults, followed by extra (caller
// overrides that must win, e.g. GIT_OPTIONAL_LOCKS or token credentials).
func hardenedGitEnv(extra ...string) []string {
	env := make([]string, 0, len(os.Environ())+len(gitHardenedEnv)+len(extra))
	for _, e := range os.Environ() {
		key := e
		if i := strings.IndexByte(e, '='); i >= 0 {
			key = e[:i]
		}
		if isGitConfigEnvKey(key) {
			continue
		}
		env = append(env, e)
	}
	env = append(env, gitHardenedEnv...)
	return append(env, extra...)
}

// noExtDiffArgs disables external diff drivers and textconv filters (which a
// planted diff.external / filter.<driver> entry could point at attacker code)
// on every diff-family invocation.
var noExtDiffArgs = []string{"--no-ext-diff", "--no-textconv"}

// gitOptionTakesValue reports whether a git option consumes a separate value
// argument (the way git itself parses `-c <value>`, `-C <dir>`, ...). Both
// gitSubcommand and the buildGitArgs splice loop must skip the option's value
// so it is never mistaken for the subcommand token (EGR-13b review: a future
// caller passing `-C <dir>`/`--git-dir`/`--work-tree`/`--namespace` before the
// subcommand would otherwise silently disable the --no-ext-diff splice and the
// GIT_OPTIONAL_LOCKS classification).
func gitOptionTakesValue(a string) bool {
	switch a {
	case "-c", "--config-env", "-C", "--git-dir", "--work-tree", "--namespace":
		return true
	}
	return false
}

// gitSubcommand returns the first argument that is not an option (the
// subcommand), skipping option/value pairs the way git itself does. It
// returns "" when no subcommand is present.
func gitSubcommand(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return a
		}
		// The option takes a separate value argument; skip it.
		if gitOptionTakesValue(a) {
			i++
		}
	}
	return ""
}

// readOnlyGitSubcommands lists subcommands agentrunnerd only ever uses to
// inspect a repository. For these, GIT_OPTIONAL_LOCKS=0 is set so a read-only
// `.git` cannot make the call fail by blocking an optional index refresh lock
// (defensive; today's runners keep the workspace writable).
var readOnlyGitSubcommands = map[string]bool{
	"status": true, "diff": true, "rev-parse": true, "log": true, "show": true,
	"tag": true, "describe": true, "ls-files": true, "shortlog": true,
	"blame": true, "cat-file": true, "config": true,
}

// buildGitArgs assembles the argv that follows the `git` binary: the
// neutralizing global options, `-C <workspace>`, and the caller's arguments.
// For diff-family subcommands, --no-ext-diff/--no-textconv are spliced in
// immediately after the subcommand token, so a trailing `-- <pathspec>` can
// never silently swallow the flags as pathspecs (EGR-13b).
func buildGitArgs(workspace string, args []string) []string {
	full := append(neutralGitConfigArgs(workspace), "-C", workspace)
	if gitSubcommand(args) == "diff" {
		spliced := make([]string, 0, len(args)+len(noExtDiffArgs))
		splicedFlag := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			spliced = append(spliced, a)
			if !splicedFlag && !strings.HasPrefix(a, "-") {
				if a == "diff" {
					spliced = append(spliced, noExtDiffArgs...)
				}
				splicedFlag = true
			} else if gitOptionTakesValue(a) {
				// The option takes a separate value argument: append it too so
				// the caller's option/value pair survives intact (EGR-13b
				// review). Note the residual corner: after the subcommand a
				// `-c` token is git's diff combined flag taking a <rev>, not a
				// config pair; appending the value keeps the argv valid either
				// way (no current caller passes diff -c).
				if i+1 < len(args) {
					i++
					spliced = append(spliced, args[i])
				}
			}
		}
		return append(full, spliced...)
	}
	return append(full, args...)
}

// githubHost is the only remote host agentrunnerd is allowed to push to or
// fetch from. A prompt-injected agent that rewrites remote.origin.url to an
// attacker-owned repository is confined by egress allowlisting to
// github.com/api.github.com; attacker-owned repos on those hosts remain an
// EGR-12 problem, but non-GitHub hosts are refused outright here.
const githubHost = "github.com"

var scpStyleRemoteRegex = regexp.MustCompile(`^(?:[^/:@\s]+@)?([A-Za-z0-9._-]+):`)

// remoteURLHost extracts the lowercase hostname a remote URL would dial.
// It returns ("", false) for hostless URLs (local filesystem paths and
// file:// URLs), which cannot egress the pod and are therefore allowed.
func remoteURLHost(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		u, err := url.Parse(raw)
		if err != nil {
			return "", true // unparseable URL: fail closed
		}
		return strings.ToLower(u.Hostname()), u.Hostname() != ""
	}
	// scp-style syntax: [user@]host:path
	if m := scpStyleRemoteRegex.FindStringSubmatch(raw); m != nil {
		return strings.ToLower(m[1]), true
	}
	// Plain local filesystem path: no host, no egress.
	return "", false
}

// validateGitDirConfig fail-closed validates the workspace `.git` directory
// before agentrunnerd performs any index/branch/commit/push mutation (EGR-13b).
// A prompt-injected agent can write `.git/config` during a write-branch run;
// this refuses to run mutations when the config plants executables or hooks
// (include.path/includeif.*, core.fsmonitor, core.hooksPath != /dev/null,
// core.pager/editor/askpass/shell/worktree/sshCommand/sshProxy/gitProxy,
// diff.external, diff.tool, diff.*.textconv, gpg programs, commit.gpgsign,
// tag.gpgsign, filter.* clean/smudge/process, merge.*.driver/required,
// credential.helper, url.*.insteadOf/pushInsteadOf, protocol.ext.*), when a
// remote url/pushurl dials a non-github.com host, http.proxy /
// remote.*.proxy / http.ssl* override the transport, truthy or not
// extensions.worktreeConfig (which activates .git/config.worktree as a second
// source of effective-config entries, EGR-13b review), or `.git` itself is a
// symlink or gitfile (mirroring the action.yml EGR-13a guard). `.git/config.worktree`
// is additionally scanned with the same key rules whenever it exists, so
// pre-existing worktree configs are covered too. All violations wrap
// ErrBlocked so they surface as BLOCKED runs rather than crashes.
func validateGitDirConfig(ctx context.Context, workspace string) error {
	if strings.TrimSpace(workspace) == "" {
		return fmt.Errorf("%w: workspace is required to validate .git state", ErrBlocked)
	}
	gitPath := filepath.Join(workspace, ".git")
	st, err := os.Lstat(gitPath)
	switch {
	case os.IsNotExist(err):
		return fmt.Errorf("%w: workspace has no .git directory; refusing to mutate git state", ErrBlocked)
	case err != nil:
		return fmt.Errorf("%w: inspecting %s: %w", ErrBlocked, gitPath, err)
	case st.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a symlink; refusing to mutate git state", ErrBlocked, gitPath)
	case !st.IsDir():
		return fmt.Errorf("%w: %s is a gitfile (not a git directory); refusing to mutate git state", ErrBlocked, gitPath)
	}

	// git merges .git/config and (when extensions.worktreeConfig is set, or
	// in newer git whenever the file exists) .git/config.worktree into the
	// effective config; a planted entry in either file can execute code or
	// redirect the push (EGR-13b review). validateGitConfigEntry rejects
	// extensions.worktreeConfig outright, and config.worktree is scanned
	// with the same key rules whenever it exists so pre-existing worktree
	// configs never reach a mutation unvalidated.
	for _, name := range []string{"config", "config.worktree"} {
		configPath := filepath.Join(gitPath, name)
		if _, err := os.Stat(configPath); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			// Any other stat failure (EACCES, ELOOP, ...) fails closed: an
			// unreadable or unusable config cannot be validated, and the rest
			// of this function is deliberately fail-closed (EGR-13b review).
			return fmt.Errorf("%w: inspecting %s: %w", ErrBlocked, configPath, err)
		}
		if err := scanGitConfigFile(ctx, workspace, configPath, ".git/"+name); err != nil {
			return err
		}
	}
	return nil
}

// scanGitConfigFile fail-closed validates a single git config file
// (`.git/config` or `.git/config.worktree`) against the planted-key rules of
// validateGitConfigEntry and the remote URL host rules; label is the config
// file's workspace-relative path used in error messages.
func scanGitConfigFile(ctx context.Context, workspace, configPath, label string) error {
	out, err := runGit(ctx, workspace, "", "config", "--file", configPath, "--list")
	if err != nil {
		return fmt.Errorf("%w: reading %s: %w", ErrBlocked, configPath, err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if why, bad := validateGitConfigEntry(key, strings.TrimSpace(value)); bad {
			return fmt.Errorf("%w: %s sets %s (%s); refusing to mutate git state", ErrBlocked, label, key, why)
		}
	}

	// Remote URL check. include.path/includeIf.* and url.*.insteadOf/
	// pushInsteadOf entries were rejected above, so the configured remote
	// URLs are exactly the destinations git would dial — no insteadOf or
	// included-config resolution is needed. Both `url` and `pushurl` are
	// checked: `git push` dials remote.<name>.pushurl when set and falls
	// back to remote.<name>.url only otherwise (EGR-13b review).
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		var urlKind string
		switch {
		case strings.HasSuffix(key, ".url"):
			urlKind = "url"
		case strings.HasSuffix(key, ".pushurl"):
			urlKind = "pushurl"
		default:
			continue
		}
		if !strings.HasPrefix(key, "remote.") {
			continue
		}
		if host, hasHost := remoteURLHost(strings.TrimSpace(value)); hasHost && host != githubHost {
			return fmt.Errorf("%w: remote %s %s %q in %s targets non-github.com host %q; refusing to mutate git state", ErrBlocked, strings.TrimSuffix(strings.TrimPrefix(key, "remote."), urlKind), urlKind, strings.TrimSpace(value), label, host)
		}
	}
	return nil
}

// validateGitConfigEntry reports whether a single lowercased .git/config key
// (and its value) is a planted entry agentrunnerd refuses, with a short
// human-readable reason.
func validateGitConfigEntry(key, value string) (string, bool) {
	// `git config --file <path> --list` (used by validateGitDirConfig) does
	// NOT expand [include]/[includeif] entries — git resolves them from the
	// *effective* config the mutations run with. Any blocked key could simply
	// be moved into an included file (verified on git 2.39.5: a planted
	// core.hooksPath in an include passed validation and its hook fired), so
	// includes are rejected outright and included config never reaches a run.
	if key == "include.path" || strings.HasPrefix(key, "includeif.") {
		return "include directives smuggle unvalidated config past this check", true
	}
	// extensions.worktreeConfig makes git read .git/config.worktree into the
	// effective config too (EGR-13b review: a planted gpg.program, filter
	// driver, or url.insteadOf there was verified to execute/redirect on the
	// mutation paths). Rejected outright like include.*; config.worktree is
	// additionally scanned with the same key rules whenever it exists, so
	// pre-existing worktree configs are covered as well.
	if key == "extensions.worktreeconfig" {
		return "extensions.worktreeConfig activates a second config file merged into the effective config", true
	}
	switch key {
	case "core.fsmonitor":
		return "core.fsmonitor runs an external monitor on every git call", true
	case "core.hookspath":
		if value != "/dev/null" {
			return "core.hooksPath redirects hook execution", true
		}
	case "core.worktree":
		return "core.worktree redirects git operations outside the workspace", true
	case "core.editor":
		// action/action.yml sets `core.editor = true` on force-with-lease
		// rebase runs so non-interactive rebases never launch an editor;
		// allow the exact "true" neutralizer (mirroring core.hooksPath=/dev/null)
		// while rejecting any other value.
		if value != "true" {
			return "core.editor spawns an external process", true
		}
	case "core.pager", "core.askpass", "core.shell",
		"diff.external", "diff.tool", "credential.helper",
		"core.sshcommand", "core.sshproxy", "core.gitproxy",
		"gpg.program", "gpg.x509.program", "gpg.ssh.program",
		"commit.gpgsign", "tag.gpgsign":
		return key + " spawns an external process", true
	}
	if strings.HasPrefix(key, "credential.") && strings.HasSuffix(key, ".helper") {
		return key + " spawns an external credential helper", true
	}
	if strings.HasPrefix(key, "filter.") {
		for _, suffix := range []string{".clean", ".smudge", ".process"} {
			if strings.HasSuffix(key, suffix) {
				return key + " registers a content filter driver", true
			}
		}
	}
	// merge.<driver>.driver is executed by git during merges/rebases (the
	// push-retry path runs `git rebase FETCH_HEAD`) when a .gitattributes
	// entry sets merge=<driver>; diff.<driver>.textconv is the textconv
	// analogue. Both are rejected as defense-in-depth even where neutral
	// flags currently cover them.
	if strings.HasPrefix(key, "merge.") &&
		(strings.HasSuffix(key, ".driver") || strings.HasSuffix(key, ".required")) {
		return key + " registers an external merge driver", true
	}
	if strings.HasPrefix(key, "diff.") && strings.HasSuffix(key, ".textconv") {
		return key + " registers a textconv driver", true
	}
	if strings.HasPrefix(key, "url.") &&
		(strings.HasSuffix(key, ".insteadof") || strings.HasSuffix(key, ".pushinsteadof")) {
		return key + " rewrites remote URLs git dials", true
	}
	// Proxy and TLS-override knobs can reroute or MITM the credentialed
	// fetch/push traffic that rides on the injected http.*.extraHeader
	// (EGR-13b review). Egress allowlisting backstops non-github hosts, but
	// these overrides are rejected here as defense-in-depth, the same class
	// as the insteadOf gap above.
	if strings.HasPrefix(key, "http.") && strings.HasSuffix(key, ".proxy") {
		// Covers http.proxy and http.<url>.proxy.
		return key + " routes git traffic through a proxy", true
	}
	if strings.HasPrefix(key, "remote.") && strings.HasSuffix(key, ".proxy") {
		return key + " routes git traffic through a proxy", true
	}
	if strings.HasPrefix(key, "http.") &&
		(strings.HasPrefix(key, "http.ssl") || strings.Contains(strings.TrimPrefix(key, "http."), ".ssl")) {
		// http.sslverify=false, http.sslcainfo, http.sslcapath, ... plus the
		// per-URL forms git honors via urlmatch (http.<base>.sslverify,
		// http.<base>.sslcainfo, ...; verified: `git config --get-urlmatch
		// http.sslverify https://github.com/` returns false for a planted
		// [http "https://github.com/"] sslVerify entry): weakens or replaces
		// TLS verification for the token-bearing transport.
		return key + " overrides TLS verification settings", true
	}
	if strings.HasPrefix(key, "protocol.ext.") {
		return key + " enables the external protocol", true
	}
	return "", false
}

// validateTargetBranch ensures the push target is a safe, non-protected branch ref name.
func validateTargetBranch(branch string, protected []string) (string, error) {
	b := strings.TrimSpace(branch)
	b = strings.TrimPrefix(b, "refs/heads/")
	if b == "" {
		return "", fmt.Errorf("target branch is required")
	}
	if strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") || strings.HasSuffix(b, ".") {
		return "", fmt.Errorf("invalid target branch %q", branch)
	}
	if strings.ContainsAny(b, " \t\n\r~^:?*[\\") || strings.Contains(b, "..") || strings.Contains(b, "@{") || strings.Contains(b, "//") {
		return "", fmt.Errorf("invalid target branch %q", branch)
	}
	branches := protected
	if branches == nil {
		branches = DefaultProtectedBranches
	}
	lowerTarget := strings.ToLower(b)
	for _, entry := range branches {
		trimmed := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(entry), "refs/heads/"))
		if trimmed != "" && trimmed == lowerTarget {
			return "", fmt.Errorf("%w: refusing to push to protected branch %q", ErrBlocked, b)
		}
	}
	return b, nil
}

// isForbiddenChangedPath reports whether a single workspace-relative path is
// blocked for bot-branch commits: .github/workflows and everything beneath it,
// plus any CODEOWNERS file (root, .github/, or nested). Matching is
// case-insensitive.
func isForbiddenChangedPath(raw string) bool {
	cleaned := path.Clean(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
	cleaned = strings.TrimPrefix(cleaned, "./")
	lower := strings.ToLower(cleaned)
	return lower == ".github/workflows" || strings.HasPrefix(lower, ".github/workflows/") ||
		lower == "codeowners" || lower == ".github/codeowners" || strings.HasSuffix(lower, "/codeowners")
}

// forbiddenChangedPaths returns the subset of paths that isForbiddenChangedPath
// flags, preserving the original path strings.
func forbiddenChangedPaths(paths []string) []string {
	var out []string
	for _, p := range paths {
		if isForbiddenChangedPath(p) {
			out = append(out, p)
		}
	}
	return out
}

// validateChangedPaths rejects empty commits and edits touching CI workflows or CODEOWNERS.
func validateChangedPaths(paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("no workspace changes to commit")
	}
	for _, p := range paths {
		if isForbiddenChangedPath(p) {
			return fmt.Errorf("%w: blocked path modified in workspace: %q", ErrBlocked, p)
		}
	}
	return nil
}

// collectorArtifactName is the metrics file agentrunnerd writes into the job
// workspace; it is a collector artifact, never a workspace edit.
const collectorArtifactName = "metrics.jsonl"

func listChangedPaths(ctx context.Context, workspace string) ([]string, error) {
	allPaths, _, err := inspectWorkspaceChanges(ctx, workspace)
	if err != nil {
		return nil, err
	}
	return filterCollectorArtifacts(allPaths), nil
}

func filterCollectorArtifacts(allPaths []string) []string {
	out := make([]string, 0, len(allPaths))
	for _, p := range allPaths {
		if strings.TrimSuffix(strings.ReplaceAll(p, "\\", "/"), "/") == collectorArtifactName {
			continue
		}
		out = append(out, p)
	}
	return out
}

func inspectWorkspaceChanges(ctx context.Context, workspace string) (allPaths, stagePaths []string, err error) {
	out, err := runGit(ctx, workspace, "", "status", "--porcelain=v1", "-z", "--untracked-files=all")
	if err != nil {
		return nil, nil, err
	}
	allPaths, stagePaths = parsePorcelainZStatus(string(out))
	return allPaths, stagePaths, nil
}

func parsePorcelainZ(raw string) []string {
	allPaths, _ := parsePorcelainZStatus(raw)
	return allPaths
}

func parsePorcelainZStatus(raw string) (allPaths, stagePaths []string) {
	if raw == "" {
		return nil, nil
	}
	tokens := strings.Split(raw, "\x00")
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) < 4 {
			continue
		}
		x, y := tok[0], tok[1]
		p := tok[3:]
		if p != "" {
			allPaths = append(allPaths, p)
			// Only paths with unstaged worktree changes (y != ' ') need `git add --`;
			// already-staged entries (e.g. `git mv`/`git rm` where y == ' ') stay in the index.
			if y != ' ' {
				stagePaths = append(stagePaths, p)
			}
		}
		// Renames and copies emit the source path in the next NUL-delimited token;
		// validate it against blocked paths without passing the removed source to `git add`.
		if (x == 'R' || x == 'C' || y == 'R' || y == 'C') && i+1 < len(tokens) {
			i++
			if tokens[i] != "" {
				allPaths = append(allPaths, tokens[i])
			}
		}
	}
	return allPaths, stagePaths
}

// diffPathsSinceBase returns the paths changed by the PR's commits on the
// current HEAD, resolved as `git diff --name-only origin/<baseRef>...HEAD`
// (falling back to `<baseRef>...HEAD`). It returns (nil, nil) when baseRef is
// empty; when baseRef is set but cannot be resolved it returns the error so
// callers can fail closed.
func diffPathsSinceBase(ctx context.Context, workspace, baseRef string) ([]string, error) {
	ref := strings.TrimSpace(baseRef)
	if ref == "" {
		return nil, nil
	}
	for _, spec := range []string{"origin/" + ref + "...HEAD", ref + "...HEAD"} {
		out, err := runGit(ctx, workspace, "", "diff", "--name-only", spec)
		if err != nil {
			continue
		}
		var paths []string
		for _, line := range strings.Split(string(out), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				paths = append(paths, line)
			}
		}
		return paths, nil
	}
	return nil, fmt.Errorf("resolving base ref %q for diff validation", ref)
}

func resolveCommitTitle(res *Result, output string) string {
	title := strings.TrimSpace(res.Title)
	if title == "" {
		title = strings.TrimSpace(res.Summary)
	}
	if title == "" {
		if output == OutputRevertPR {
			title = "chore: revert failing deployment"
		} else {
			title = "chore: apply automated changes"
		}
	}
	if len([]rune(title)) > 120 {
		title = string([]rune(title)[:117]) + "..."
	}
	return title
}

func (p *GhPoster) checkoutTargetBranch(ctx context.Context, workspace, branch string) error {
	curBranchOut, err := runGit(ctx, workspace, "", "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return fmt.Errorf("reading current branch: %w", err)
	}
	if strings.TrimSpace(string(curBranchOut)) != branch {
		if _, err := runGit(ctx, workspace, "", "checkout", "-b", branch); err != nil {
			return fmt.Errorf("switching to target branch %q: %w", branch, err)
		}
	}
	return nil
}

// isNonFastForwardPushError reports whether err is a git push rejection
// caused by the remote branch having advanced since checkout (stderr carries
// "[rejected]" plus a fast-forward hint such as "(fetch first)"). Follows the
// same text-detection pattern as isHTTP422 / isResolveForbiddenError.
func isNonFastForwardPushError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	if !strings.Contains(s, "[rejected]") {
		return false
	}
	return strings.Contains(s, "fetch first") ||
		strings.Contains(s, "non-fast-forward") ||
		strings.Contains(s, "updates were rejected because the remote contains work")
}

func (p *GhPoster) pushBranch(ctx context.Context, workspace, token, branch string, forceWithLease bool, req Request) error {
	// EGR-13b: fail closed before any remote mutation if the agent planted
	// hostile .git state (this also gates the fetch/rebase retry path).
	if err := validateGitDirConfig(ctx, workspace); err != nil {
		return err
	}
	args := []string{"push"}
	if forceWithLease {
		args = append(args, "--force-with-lease")
	}
	args = append(args, "origin", "HEAD:refs/heads/"+branch)
	_, err := p.runGitRemote(ctx, workspace, token, args...)
	if err == nil {
		return nil
	}
	// Only plain (non-force) pushes are recovered: a --force-with-lease push
	// encodes lease semantics the caller must resolve itself, so its rejections
	// are returned as-is.
	if forceWithLease {
		return fmt.Errorf("pushing branch %q: %w", branch, err)
	}
	// Stale-base workflow-permission race: the default branch received a
	// .github/workflows/** commit while this run was in progress, so GitHub
	// rejects pushing the (workflow-free) bot branch. Replay the single local
	// commit onto the updated base and retry once.
	if isWorkflowPermissionPushError(err) {
		return p.rebaseOntoBaseAndRetryPush(ctx, workspace, token, branch, req, err)
	}
	if !isNonFastForwardPushError(err) {
		return fmt.Errorf("pushing branch %q: %w", branch, err)
	}
	// The remote branch advanced after checkout (e.g. an earlier run pushed to
	// the same bot branch). Replay the local commit(s) onto the new remote tip
	// and retry the push once; never force.
	return p.rebaseAndRetryPush(ctx, workspace, token, branch, req, err)
}

// isWorkflowPermissionPushError reports whether err is GitHub's workflow-
// permission rejection raised when a branch based on an older default-branch
// commit is pushed after the default branch received a .github/workflows/**
// change ("refusing to allow a GitHub App to create or update workflow ...
// without `workflows` permission"). Follows the same case-insensitive text-
// detection pattern as isNonFastForwardPushError / isResolveForbiddenError.
func isWorkflowPermissionPushError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "without `workflows` permission") ||
		strings.Contains(s, "without 'workflows' permission") ||
		strings.Contains(s, `without "workflows" permission`)
}

// resolveBaseRef resolves the default-branch name used to replay stale bot
// branches: req.BaseRef when set, otherwise the remote HEAD resolved via
// `git symbolic-ref refs/remotes/origin/HEAD`, with "main" as the final
// fallback (mirroring maybeCreatePR's empty-base handling).
func resolveBaseRef(ctx context.Context, workspace, baseRef string) string {
	if b := strings.TrimSpace(baseRef); b != "" {
		return strings.TrimPrefix(b, "refs/heads/")
	}
	if out, err := runGit(ctx, workspace, "", "symbolic-ref", "refs/remotes/origin/HEAD"); err == nil {
		if name, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "refs/remotes/origin/"); ok && name != "" {
			return name
		}
	}
	return "main"
}

// rebaseOntoBaseAndRetryPush recovers the stale-base workflow-permission race:
// when the default branch receives a .github/workflows/** commit while a bot
// run is in progress, GitHub rejects pushing the bot branch (based on the
// older default-branch commit) with "refusing to allow a GitHub App to create
// or update workflow ... without `workflows` permission" even when the agent's
// own commit touches no workflow paths. This replays the single local commit
// onto the updated base, re-validates the rebased diff against the new base
// (fail closed), and retries the push exactly once.
//
// It is only reached from the plain (non-force) push path of pushBranch, i.e.
// when a fresh local commit exists; never for clean-worktree --force-with-lease
// pushes. It refuses (fail closed, wrapping the original push rejection) when
// the bot commit is not the sole commit ahead of the updated base, since
// replaying only HEAD~1..HEAD would silently drop every other local commit
// (e.g. a fix-pr checkout carries the PR's commits). The updated base is read
// from FETCH_HEAD rather than refs/remotes/origin/<base> so the recovery works
// even under a restricted fetch refspec that does not update the tracking ref.
// Fetch/rebase failures abort the rebase best-effort and return an error
// wrapping the original push rejection; the caller (commitAndPush) then rolls
// the local commit back so the agent's edits survive in the worktree as
// uncommitted changes for save-dirty-workdir/wip.patch resume capture.
func (p *GhPoster) rebaseOntoBaseAndRetryPush(ctx context.Context, workspace, token, branch string, req Request, pushErr error) error {
	// Fail closed: only replay when the new local commit itself touches zero
	// forbidden paths — a commit editing CI workflows or CODEOWNERS must never
	// be replayed onto a newer base.
	headOut, err := runGit(ctx, workspace, "", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD")
	if err != nil {
		return fmt.Errorf("pushing branch %q: %w: %w", branch, pushErr, err)
	}
	var headPaths []string
	for _, line := range strings.Split(string(headOut), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			headPaths = append(headPaths, line)
		}
	}
	if len(forbiddenChangedPaths(headPaths)) > 0 {
		return fmt.Errorf("pushing branch %q: %w", branch, pushErr)
	}

	base := resolveBaseRef(ctx, workspace, req.BaseRef)
	upstream := "origin/" + base
	if req.LogOut != nil {
		_, _ = fmt.Fprintf(req.LogOut, "agentrunner: workflow-permission push rejection; rebasing %s onto updated %s before push retry\n", branch, upstream)
	}
	if _, err := p.runGitRemote(ctx, workspace, token, "fetch", "origin", base); err != nil {
		return fmt.Errorf("fetching %s after workflow-permission push rejection: %w: %w", upstream, pushErr, err)
	}
	// Replay only when the bot commit is the sole commit ahead of the updated
	// base: `--onto <base> HEAD~1 HEAD` would silently drop every other local
	// commit (e.g. a fix-pr checkout carries the PR's commits), and the retried
	// push would be a guaranteed non-fast-forward rejection. Bail out instead so
	// the commitAndPush rollback preserves the branch and the bot edits.
	// FETCH_HEAD (not refs/remotes/origin/<base>) is authoritative even when a
	// restricted fetch refspec skips the tracking ref.
	if countOut, cerr := runGit(ctx, workspace, "", "rev-list", "--count", "FETCH_HEAD..HEAD"); cerr != nil {
		return fmt.Errorf("pushing branch %q: %w: %w", branch, pushErr, cerr)
	} else if ahead, aerr := strconv.Atoi(strings.TrimSpace(string(countOut))); aerr != nil || ahead != 1 {
		return fmt.Errorf("pushing branch %q: refusing to replay onto %s: %d local commits ahead (want exactly 1): %w", branch, upstream, ahead, pushErr)
	}
	// Set the committer identity inline (mirroring the bot commit and
	// rebaseAndRetryPush) so the rebase succeeds even in workspaces without
	// git user configuration. Rebase the single local commit onto the updated
	// base: git rebase --empty=ask --onto FETCH_HEAD HEAD~1 HEAD. --empty=ask
	// (git 2.26+; older gits defaulted to stop-with-error, equally safe) stops
	// the rebase when the commit becomes empty against the updated base (e.g.
	// upstream landed a byte-identical patch) instead of the default
	// --empty=drop silently dropping it: a dropped commit would leave
	// HEAD == FETCH_HEAD, fail rebased-diff validation, and send the rollback
	// (git reset --mixed HEAD~1) past the new base tip, sweeping upstream's
	// changes into wip.patch. Stopping here routes the empty-commit case into
	// the same rebase --abort + rollback path as a conflict.
	if _, err := runGit(ctx, workspace, "",
		"-c", "user.name=agentrunner-bot",
		"-c", "user.email=agentrunner-bot@users.noreply.github.com",
		"rebase", "--empty=ask", "--onto", "FETCH_HEAD", "HEAD~1", "HEAD"); err != nil {
		// Best-effort cleanup: never leave a rebase in progress.
		_, _ = runGit(ctx, workspace, "", "rebase", "--abort")
		return fmt.Errorf("pushing branch %q: replaying onto updated %s conflicted; original push error: %w: %w", branch, upstream, pushErr, err)
	}
	// Re-validate the rebased commit's diff against the new base (fail closed):
	// the rebase must not smuggle CI workflows or CODEOWNERS.
	rebasedOut, err := runGit(ctx, workspace, "", "diff", "--name-only", "FETCH_HEAD...HEAD")
	if err != nil {
		return fmt.Errorf("pushing branch %q: %w: %w", branch, pushErr, err)
	}
	var rebasedPaths []string
	for _, line := range strings.Split(string(rebasedOut), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			rebasedPaths = append(rebasedPaths, line)
		}
	}
	if err := validateChangedPaths(rebasedPaths); err != nil {
		return fmt.Errorf("pushing branch %q: %w: rebased diff validation failed: %w", branch, pushErr, err)
	}
	if _, err := p.runGitRemote(ctx, workspace, token, "push", "origin", "HEAD:refs/heads/"+branch); err != nil {
		// The rebase itself completed; abort is a harmless no-op safeguard here.
		_, _ = runGit(ctx, workspace, "", "rebase", "--abort")
		return fmt.Errorf("pushing branch %q after rebase onto updated %s: %w: %w", branch, upstream, pushErr, err)
	}
	return nil
}

// rebaseAndRetryPush recovers a non-fast-forward push rejection: fetch the
// remote branch, rebase the local HEAD onto FETCH_HEAD, and retry the plain
// push exactly once (a post-rebase push is a fast-forward). If the rebase hits
// conflicts, the rebase is aborted best-effort so no half-rebased state is
// left behind, and a clear error wrapping the original push failure is
// returned. Push errors that are not non-fast-forward rejections never reach
// this function.
func (p *GhPoster) rebaseAndRetryPush(ctx context.Context, workspace, token, branch string, req Request, pushErr error) error {
	diverged := fmt.Errorf("remote branch %q diverged and could not be auto-rebased; resolve via the PR-fix/rebase flow or a resumed run", branch)
	if req.LogOut != nil {
		_, _ = fmt.Fprintf(req.LogOut, "agentrunner: remote branch %s advanced; fetching and rebasing before push retry\n", branch)
	}
	if _, err := p.runGitRemote(ctx, workspace, token, "fetch", "origin", branch); err != nil {
		return fmt.Errorf("fetching remote branch %q after non-fast-forward push rejection: %w: %w", branch, pushErr, err)
	}
	// Set the committer identity inline (mirroring the bot commit) so the
	// rebase succeeds even in workspaces without git user configuration.
	if _, err := runGit(ctx, workspace, "",
		"-c", "user.name=agentrunner-bot",
		"-c", "user.email=agentrunner-bot@users.noreply.github.com",
		"rebase", "FETCH_HEAD"); err != nil {
		// Best-effort cleanup: never leave a rebase in progress.
		_, _ = runGit(ctx, workspace, "", "rebase", "--abort")
		return fmt.Errorf("%w (rebase conflicted; original push error: %w): %w", diverged, pushErr, err)
	}
	if _, err := p.runGitRemote(ctx, workspace, token, "push", "origin", "HEAD:refs/heads/"+branch); err != nil {
		// The rebase itself completed, but the retry was rejected again; abort
		// is a harmless no-op safeguard here.
		_, _ = runGit(ctx, workspace, "", "rebase", "--abort")
		return fmt.Errorf("pushing branch %q after rebase onto updated remote: %w: %w", branch, pushErr, err)
	}
	return nil
}

func (p *GhPoster) maybeCreatePR(ctx context.Context, ghBin, token string, req Request, res *Result, branch, title string) error {
	if req.Output != OutputRevertPR && !req.OpenPR {
		return nil
	}
	existingPR, err := p.findOpenPRNumberFor(ctx, ghBin, token, req.Repo, branch)
	if err != nil {
		return err
	}
	if existingPR > 0 {
		res.OpenedPRNumber = existingPR
		return nil
	}
	base := strings.TrimSpace(req.BaseRef)
	if base == "" {
		base = "main"
	}
	prBody := p.redactBody(SanitizeOutboundMarkdown(formatWriteRunMarkdown(res)))
	// The title is agent-derived (Result.Title/Summary) like the body, so it
	// gets the same secret redaction: a token short enough to fit the 120-rune
	// title cap would otherwise slip past the body scrub.
	title = p.redactBody(title)
	if p.brokerEnabled() {
		payload, merr := json.Marshal(map[string]any{
			"title": title,
			"head":  branch,
			"base":  base,
			"body":  prBody,
		})
		if merr != nil {
			return merr
		}
		out, err := p.Broker.REST(ctx, "POST", fmt.Sprintf("repos/%s/pulls", req.Repo), payload)
		if err != nil {
			return err
		}
		var created struct {
			Number int `json:"number"`
		}
		if jerr := json.Unmarshal(out, &created); jerr != nil {
			return fmt.Errorf("parsing broker created-PR response for %s: %w", branch, jerr)
		}
		res.OpenedPRNumber = created.Number
		return nil
	}
	args := []string{
		"pr", "create",
		"--repo", req.Repo,
		"--base", base,
		"--head", branch,
		"--title", title,
		"--body", prBody,
	}
	out, err := runGH(ctx, ghBin, token, args, nil)
	if err != nil {
		return err
	}
	if createdPR := parsePRNumberFromURL(string(out)); createdPR > 0 {
		res.OpenedPRNumber = createdPR
	}
	return nil
}

func (p *GhPoster) postBranchCommit(ctx context.Context, ghBin, token string, req Request, res *Result) error {
	if strings.TrimSpace(req.Workspace) == "" {
		return fmt.Errorf("workspace is required for output %q", req.Output)
	}
	// EGR-13b: validate .git state before any checkout/add/commit/push mutation.
	if err := validateGitDirConfig(ctx, req.Workspace); err != nil {
		return err
	}

	branchSpec := strings.TrimSpace(req.TargetBranch)
	if branchSpec == "" {
		if req.Output == OutputRevertPR {
			shortSHA := strings.TrimSpace(req.HeadSHA)
			if len(shortSHA) > 12 {
				shortSHA = shortSHA[:12]
			}
			if shortSHA == "" {
				if out, err := runGit(ctx, req.Workspace, "", "rev-parse", "--short", "HEAD"); err == nil {
					shortSHA = strings.TrimSpace(string(out))
				}
			}
			if shortSHA == "" {
				shortSHA = "latest"
			}
			branchSpec = "bot/revert-" + shortSHA
		} else if headRef := strings.TrimSpace(req.HeadRef); headRef != "" {
			branchSpec = headRef
		} else {
			out, err := runGit(ctx, req.Workspace, "", "rev-parse", "--abbrev-ref", "HEAD")
			if err != nil {
				return fmt.Errorf("resolving current branch: %w", err)
			}
			branchSpec = strings.TrimSpace(string(out))
			if branchSpec == "HEAD" {
				return fmt.Errorf("workspace is in detached HEAD state; set target branch explicitly")
			}
		}
	}

	branch, err := validateTargetBranch(branchSpec, p.ProtectedBranches)
	if err != nil {
		return err
	}

	changed, toStage, err := inspectWorkspaceChanges(ctx, req.Workspace)
	if err != nil {
		return err
	}
	// The metrics collector writes metrics.jsonl into the workspace as a
	// non-edit artifact; it must never be validated, staged, or committed.
	changed = filterCollectorArtifacts(changed)
	toStage = filterCollectorArtifacts(toStage)

	// NOOP: the model reported legitimately nothing to do. That is a success
	// only on a clean worktree — unexplained edits must never be silently
	// dropped, so a dirty worktree under NOOP is a guardrail block. Under
	// forceWithLease a clean worktree is not an early return: in the
	// conflict-fix/sync flow the rebase itself is the deliverable, so fall
	// through to the rebased-push validation below (a clean-worktree rebase
	// with HEAD == origin/<branch> still fails closed via the "no workspace
	// changes" guard).
	if normalizeWriterStatus(res.Status) == RunStatusNOOP {
		if len(changed) > 0 {
			return fmt.Errorf("%w: model reported NOOP but the workspace has uncommitted changes (%d path(s), e.g. %q)", ErrBlocked, len(changed), changed[0])
		}
		if !req.ForceWithLease {
			return nil
		}
	}

	var basePaths []string
	if req.ForceWithLease {
		// Rebased branches are validated against the base ref instead of
		// only the worktree: the rebased commits themselves must not smuggle
		// CI workflows or CODEOWNERS. BaseRef is required: an empty base ref
		// would skip that validation entirely, so fail closed.
		if strings.TrimSpace(req.BaseRef) == "" {
			return fmt.Errorf("%w: baseRef is required when forceWithLease is true", ErrBlocked)
		}
		var baseErr error
		basePaths, baseErr = diffPathsSinceBase(ctx, req.Workspace, req.BaseRef)
		if len(changed) == 0 {
			// Clean worktree after a rebase: verify HEAD actually advanced
			// past origin/<branch>, otherwise there is nothing to push.
			// An unresolvable base ref fails closed rather than pushing
			// unvalidated rebased commits.
			if baseErr != nil {
				return baseErr
			}
			headOut, err := runGit(ctx, req.Workspace, "", "rev-parse", "HEAD")
			if err != nil {
				return fmt.Errorf("reading HEAD: %w", err)
			}
			if originOut, err := runGit(ctx, req.Workspace, "", "rev-parse", "origin/"+branch); err == nil &&
				strings.TrimSpace(string(originOut)) == strings.TrimSpace(string(headOut)) {
				return fmt.Errorf("no workspace changes to commit")
			}
			if len(basePaths) > 0 {
				if err := validateChangedPaths(basePaths); err != nil {
					return err
				}
			}
			if err := p.checkoutTargetBranch(ctx, req.Workspace, branch); err != nil {
				return err
			}
			if err := p.pushBranch(ctx, req.Workspace, token, branch, true, req); err != nil {
				return err
			}
			p.postFixRoundFeedback(ctx, ghBin, token, req, res)
			return p.maybeCreatePR(ctx, ghBin, token, req, res, branch, resolveCommitTitle(res, req.Output))
		}
		// Dirty worktree on top of a rebased branch: validate both the worktree
		// edits and the rebased diff, commit, then push with lease.
		if err := validateChangedPaths(changed); err != nil {
			return err
		}
		// Fail closed on an unresolvable base ref (same invariant as the
		// clean path above): rebased commits must never be pushed unvalidated.
		if baseErr != nil {
			return baseErr
		}
		if len(basePaths) > 0 {
			if err := validateChangedPaths(basePaths); err != nil {
				return err
			}
		}
		return p.commitAndPush(ctx, ghBin, token, req, res, branch, changed, toStage, true)
	}

	if err := validateChangedPaths(changed); err != nil {
		return err
	}
	return p.commitAndPush(ctx, ghBin, token, req, res, branch, changed, toStage, false)
}

// commitAndPush stages pending worktree changes, commits them, and pushes the
// branch. When forceWithLease is true the push uses --force-with-lease.
func (p *GhPoster) commitAndPush(ctx context.Context, ghBin, token string, req Request, res *Result, branch string, changed, toStage []string, forceWithLease bool) error {
	if err := p.checkoutTargetBranch(ctx, req.Workspace, branch); err != nil {
		return err
	}

	seen := make(map[string]struct{}, len(toStage))
	uniqueStage := make([]string, 0, len(toStage))
	for _, path := range toStage {
		if _, ok := seen[path]; !ok {
			seen[path] = struct{}{}
			uniqueStage = append(uniqueStage, path)
		}
	}
	if len(uniqueStage) > 0 {
		addArgs := append([]string{"add", "--"}, uniqueStage...)
		if _, err := runGit(ctx, req.Workspace, "", addArgs...); err != nil {
			return fmt.Errorf("staging workspace changes: %w", err)
		}
	}

	title := resolveCommitTitle(res, req.Output)
	commitMsg := title
	if summary := strings.TrimSpace(res.Summary); summary != "" && summary != title {
		commitMsg = title + "\n\n" + summary
	}
	// The commit message is agent-authored (title+summary) and is pushed to
	// the bot branch, so redact secrets before committing (nil-safe).
	commitMsg = p.redactBody(commitMsg)

	if _, err := runGit(ctx, req.Workspace, "",
		"-c", "user.name=agentrunner-bot",
		"-c", "user.email=agentrunner-bot@users.noreply.github.com",
		"commit", "-m", commitMsg,
	); err != nil {
		return fmt.Errorf("committing changes: %w", err)
	}

	if err := p.pushBranch(ctx, req.Workspace, token, branch, forceWithLease, req); err != nil {
		// The agent's edits are now committed locally and the worktree is
		// clean, so save-dirty-workdir would see nothing to archive and the
		// finished work would be unrecoverable for /solve resume or /fix
		// resume. Roll the just-created commit back (best effort) so the edits
		// return to the worktree as uncommitted changes for wip.patch capture.
		// This only runs on paths where a fresh commit exists (commitAndPush
		// returns on any error before pushBranch, and the clean-worktree
		// --force-with-lease path never reaches commitAndPush). Reset errors
		// are logged but never mask the original push failure.
		if _, resetErr := runGit(ctx, req.Workspace, "", "reset", "--mixed", "HEAD~1"); resetErr != nil && req.LogOut != nil {
			_, _ = fmt.Fprintf(req.LogOut, "agentrunner: warning: failed to roll back local commit after push failure (edits may be unrecoverable for resume): %v\n", resetErr)
		}
		return err
	}
	// Post-fix-round PR feedback (general comment + allowlisted thread
	// replies) is fail-open and COMPLETED-only; it never affects the push.
	p.postFixRoundFeedback(ctx, ghBin, token, req, res)
	return p.maybeCreatePR(ctx, ghBin, token, req, res, branch, title)
}

var prURLNumberRegex = regexp.MustCompile(`/pull/([0-9]+)(?:[^0-9]|$)`)

func parsePRNumberFromURL(raw string) int {
	m := prURLNumberRegex.FindStringSubmatch(raw)
	if len(m) != 2 {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func findOpenPRNumber(ctx context.Context, ghBin, token, repo, headBranch string) (int, error) {
	args := []string{
		"pr", "list",
		"--repo", repo,
		"--head", headBranch,
		"--state", "open",
		"--json", "number",
		"--limit", "1",
	}
	out, err := runGH(ctx, ghBin, token, args, nil)
	if err != nil {
		return 0, err
	}
	var prs []struct {
		Number int `json:"number"`
	}
	if err := json.Unmarshal(out, &prs); err != nil {
		return 0, fmt.Errorf("parsing open PR check for %q: %w", headBranch, err)
	}
	if len(prs) == 0 || prs[0].Number <= 0 {
		return 0, nil
	}
	return prs[0].Number, nil
}

// findOpenPRNumberFor is the transport dispatch for the open-PR lookup:
// legacy `gh pr list`, or in EGR-15b broker mode the broker's repo-pinned
// REST GET allowlist (repos/{o}/{r}/pulls with query params).
func (p *GhPoster) findOpenPRNumberFor(ctx context.Context, ghBin, token, repo, headBranch string) (int, error) {
	if p.brokerEnabled() {
		owner, _, _ := strings.Cut(repo, "/")
		// Percent-encode the query values: branch names may legally contain
		// '+', '&', '%' etc., which the GitHub query parser would otherwise
		// form-decode ('+' -> space) or split on ('&' -> extra params), making
		// the open-PR lookup miss and maybeCreatePR open a duplicate PR. The
		// broker forwards RawQuery through verbatim, so the encoding must be
		// correct client-side. ('owner' is regex-validated, so escaping it is
		// a no-op; escaping the ':' separator is likewise harmless.)
		out, err := p.Broker.REST(ctx, "GET",
			fmt.Sprintf("repos/%s/pulls?state=open&head=%s:%s&per_page=1",
				repo, url.QueryEscape(owner), url.QueryEscape(headBranch)), nil)
		if err != nil {
			return 0, err
		}
		trimmed := strings.TrimSpace(string(out))
		if trimmed == "" || trimmed == "[]" || trimmed == "null" {
			return 0, nil
		}
		var prs []struct {
			Number int `json:"number"`
		}
		if err := json.Unmarshal([]byte(trimmed), &prs); err != nil {
			return 0, fmt.Errorf("parsing broker PR list response: %w", err)
		}
		if len(prs) == 0 || prs[0].Number <= 0 {
			return 0, nil
		}
		return prs[0].Number, nil
	}
	return findOpenPRNumber(ctx, ghBin, token, repo, headBranch)
}

// runGitRemote runs a remote-touching git operation (fetch/push): legacy
// credential-injecting runGit, or in EGR-15b broker mode RunGitBroker, which
// rewrites the remote through the broker's smart-HTTP proxy over loopback
// with no client-side credential injection (the broker authenticates
// upstream-only).
func (p *GhPoster) runGitRemote(ctx context.Context, workspace, token string, args ...string) ([]byte, error) {
	if p.brokerEnabled() {
		return RunGitBroker(ctx, workspace, p.Broker.GitBase(), args...)
	}
	return runGit(ctx, workspace, token, args...)
}

// RunGitBroker is the EGR-15b broker-mode git transport. Exported so the
// cmd/gh-broker integration tests can exercise this exact env/rewrite shape
// against the broker's own policy check (actions/checkout-style remotes
// carry no '.git' suffix; the broker accepts both forms).
//
// It hardens the environment exactly like runGit, then insteadOf-maps https://github.com/
// onto the broker's smart-HTTP base (url.<broker-base>.insteadOf) so
// fetch/push ride the broker, which injects its credentials upstream-only.
// The receive-pack half of the proxy is gated by GH_BROKER_MODE
// (allowsReceivePack), so a read-only broker rejects pushes at the proxy
// even though the client carries no token either way.
func RunGitBroker(ctx context.Context, workspace, gitBase string, args ...string) ([]byte, error) {
	fullArgs := buildGitArgs(workspace, args)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	env := hardenedGitEnv()
	if readOnlyGitSubcommands[gitSubcommand(args)] {
		env = append(env, "GIT_OPTIONAL_LOCKS=0")
	}
	// insteadOf rewrite only: unlike runGit, nothing credential-bearing is
	// injected client-side. EGR-13b still audits .git/config for planted
	// insteadOf/extraHeader keys (fail-closed), and this env-injected rewrite
	// lives only for this one command.
	env = append(env,
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=url."+gitBase+"/.insteadOf",
		"GIT_CONFIG_VALUE_0=https://github.com/",
	)
	cmd.Env = env
	cmd.Dir = workspace

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return nil, fmt.Errorf("git %s failed: %s", strings.Join(args, " "), detail)
		}
		return nil, fmt.Errorf("git %s failed: %w", strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

func runGit(ctx context.Context, workspace, githubToken string, args ...string) ([]byte, error) {
	fullArgs := buildGitArgs(workspace, args)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	env := hardenedGitEnv()
	if readOnlyGitSubcommands[gitSubcommand(args)] {
		// Read-only inspection must not fail on an optional-lock refresh
		// (e.g. a read-only .git); mutations keep the default.
		env = append(env, "GIT_OPTIONAL_LOCKS=0")
	}
	if githubToken != "" {
		creds := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + githubToken))
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.https://github.com/.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+creds,
		)
	}
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
