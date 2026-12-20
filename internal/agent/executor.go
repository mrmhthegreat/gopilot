package agent

// executor.go: the typed-action allowlist. The Agent accepts ONLY these
// actions, each validated against a strict schema. There is NO shell.exec
// action. See docs/ARCHITECTURE.md
//
// Every action uses exec.Command with an argument array — NEVER sh -c with
// user input. Every input is validated (domain regex, path-within-base,
// image name, port range, etc.) before execution.

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/mrmhthegreat/gopilot/internal/proto"
)

// Executor dispatches typed actions to their handlers.
type Executor struct {
	log      *slog.Logger
	handlers map[string]ActionHandler

	// sendEvent, when set by the Agent, pushes asynchronous proto.Events
	// (e.g. terminal.output) to the Master over the agent WebSocket. It is
	// nil in tests / before wiring; terminal actions log-and-drop then.
	eventMu   sync.RWMutex
	sendEvent func(evt proto.Event)
}

// SetEventSender installs the callback used by terminal actions to push
// asynchronous events (terminal.output / terminal.exit) to the Master.
// The Agent wires this to its WS writer in New(); the write itself is
// serialized by the Agent's own mutex.
func (e *Executor) SetEventSender(fn func(evt proto.Event)) {
	e.eventMu.Lock()
	e.sendEvent = fn
	e.eventMu.Unlock()
}

// ActionHandler is a function that executes one typed action.
type ActionHandler func(ctx context.Context, params map[string]any) (any, error)

// NewExecutor creates an Executor with all action handlers registered.
func NewExecutor(log *slog.Logger) *Executor {
	e := &Executor{
		log:      log,
		handlers: map[string]ActionHandler{},
	}
	e.registerAll()
	return e
}

// Execute runs the named action with the given params.
func (e *Executor) Execute(ctx context.Context, action string, params map[string]any) (any, error) {
	h, ok := e.handlers[action]
	if !ok {
		return nil, fmt.Errorf("unknown action %q", action)
	}
	if params == nil {
		params = map[string]any{}
	}
	return h(ctx, params)
}

// AllowedActions returns the sorted list of registered action names (for
// inspection/testing).
func (e *Executor) AllowedActions() []string {
	out := make([]string, 0, len(e.handlers))
	for k := range e.handlers {
		out = append(out, k)
	}
	return out
}

// registerAll registers every typed action. This is the allowlist — if an
// action is not registered here, the Agent cannot execute it.
func (e *Executor) registerAll() {
	// Nginx / sites.
	e.handlers["nginx.reload"] = e.nginxDirective("reload")
	e.handlers["nginx.test"] = e.nginxDirective("test")
	e.handlers["site.create"] = e.siteCreate
	e.handlers["site.delete"] = e.siteDelete
	e.handlers["site.stop"] = e.siteStop

	// Deploy build steps.
	e.handlers["git.clone"] = e.gitClone
	e.handlers["pip.install"] = e.pipInstall
	e.handlers["npm.install"] = e.npmInstall
	e.handlers["npm.build"] = e.npmBuild
	e.handlers["cargo.build"] = e.cargoBuild
	e.handlers["go.build"] = e.goBuild
	e.handlers["composer.install"] = e.composerInstall

	// Systemd.
	e.handlers["systemd.start"] = e.systemdControl("start")
	e.handlers["systemd.stop"] = e.systemdControl("stop")
	e.handlers["systemd.restart"] = e.systemdControl("restart")
	e.handlers["systemd.write-unit"] = e.systemdWriteUnit
	e.handlers["systemd.add-user"] = e.systemdAddUser

	// Files.
	e.handlers["file.read"] = e.fileRead
	e.handlers["file.write"] = e.fileWrite
	e.handlers["file.list"] = e.fileList
	e.handlers["file.delete"] = e.fileDelete
	e.handlers["file.symlink"] = e.fileSymlink
	e.handlers["file.extract"] = e.fileExtract
	e.handlers["file.git-pull"] = e.fileGitPull
	e.handlers["file.mkdir"] = e.fileMkdir
	e.handlers["file.rename"] = e.fileRename
	e.handlers["file.upload"] = e.fileUpload
	e.handlers["file.download"] = e.fileDownload

	// Docker.
	e.handlers["docker.run"] = e.dockerRun
	e.handlers["docker.stop"] = e.dockerStop
	e.handlers["docker.remove"] = e.dockerRemove
	e.handlers["docker.pull"] = e.dockerPull
	e.handlers["docker.build"] = e.dockerBuild
	e.handlers["docker.login"] = e.dockerLogin

	// SSL.
	e.handlers["ssl.issue"] = e.sslIssue
	e.handlers["ssl.renew"] = e.sslRenew

	// Databases.
	e.handlers["db.install"] = e.dbInstall
	e.handlers["db.create"] = e.dbCreate
	e.handlers["db.drop"] = e.dbDrop

	// Backup.
	e.handlers["backup.create"] = e.backupCreate
	e.handlers["backup.restore"] = e.backupRestore
	e.handlers["backup.test-restore"] = e.backupTestRestore
	e.handlers["backup.prune"] = e.backupPrune

	// Monitor.
	e.handlers["monitor.collect"] = e.monitorCollect

	// Security.
	e.handlers["security.ufw"] = e.securityUFW
	e.handlers["security.port"] = e.securityPort
	e.handlers["security.ssh-port"] = e.securitySSHPort
	e.handlers["security.fail2ban"] = e.securityFail2Ban
	e.handlers["security.root-password-login"] = e.securityRootPasswordLogin
	e.handlers["security.auto-updates"] = e.securityAutoUpdates
	e.handlers["security.rollback-confirm"] = e.securityRollbackConfirm

	// Keep-alive.
	e.handlers["keepalive.run"] = e.keepaliveRun

	// Misc.
	e.handlers["health.check"] = e.healthCheck
	e.handlers["ping"] = e.ping

	// Web terminal (Admin-only, gated on the Master; see actions_terminal.go
	// for the session caps enforced here on the Agent side).
	e.handlers["terminal.start"] = e.terminalStart
	e.handlers["terminal.input"] = e.terminalInput
	e.handlers["terminal.resize"] = e.terminalResize
	e.handlers["terminal.kill"] = e.terminalKill
}

// --- shared validation helpers ---

var (
	domainRegex = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`)
	gitURLRegex = regexp.MustCompile(`^(https://[a-zA-Z0-9.\-]+/[a-zA-Z0-9._\-/]+\.git|ssh://git@[a-zA-Z0-9.\-]+(:[0-9]+)?/[a-zA-Z0-9._\-/]+\.git)$`)
	// gitBranchRegex accepts sane branch/tag names ("main", "release/1.2",
	// "feat_new-thing"). ".." and segment-leading dots are refused via the
	// double-dot check in the git.clone handler.
	gitBranchRegex = regexp.MustCompile(`^[a-zA-Z0-9._][a-zA-Z0-9._/-]{0,254}$`)
	// commitHashRegex accepts abbreviated (>=7) and full (40) git hashes.
	commitHashRegex = regexp.MustCompile(`^[a-fA-F0-9]{7,40}$`)
	imageRegex      = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*(:[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127})?$`)
	safeNameRegex   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

	// pgUsernameRegex is the strict postgres identifier check for db.create
	// usernames. Postgres does not accept bind parameters for CREATE USER, so
	// we must interpolate the username into the SQL string; this regex ensures
	// the only characters present are lowercase letters, digits, and
	// underscores with a leading letter/underscore (C-09).
	pgUsernameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

	// healthURLRegex restricts health.check URLs to loopback only (H-13). The
	// master may only ask the agent to probe its OWN services on 127.0.0.1,
	// never an internal IP (169.254.169.254, 10.x, etc.) or an external host
	// that could be used for SSRF.
	healthURLRegex = regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]+(/[a-zA-Z0-9._/-]*)?$`)
)

// validateDomain checks a domain name.
func validateDomain(d string) error {
	if !domainRegex.MatchString(d) {
		return fmt.Errorf("invalid domain %q", d)
	}
	return nil
}

// allowedBasePrefixes lists the absolute-path bases the Agent may touch. A
// path is accepted only if BOTH its lexical form and its fully-resolved form
// (after symlink evaluation) stay inside one of these bases. Segments under
// the base must match pathSegmentRegex: upper-case letters are allowed
// (README.md, Dockerfile, Makefile), while ".." components, hidden dot
// files and traversal fragments are not.
var allowedBasePrefixes = []string{
	"/var/www",
	"/etc/nginx/sites-available",
	"/etc/gopilot",
	"/etc/letsencrypt",
}

// pathSegmentRegex is the charset for every path component under an allowed
// base: it permits legitimate names like README.md, Dockerfile, Makefile
// and a..b, and rejects ".." (traversal), "." fragments and dot-prefixed
// hidden files.
var pathSegmentRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// matchesAllowedBase reports whether the absolute path p is inside one of
// the allowed bases (lexically), with every component under the base
// matching pathSegmentRegex.
func matchesAllowedBase(p string) bool {
	for _, base := range allowedBasePrefixes {
		if p == base {
			return true
		}
		rest, ok := strings.CutPrefix(p, base+"/")
		if !ok {
			continue
		}
		all := true
		for _, seg := range strings.Split(rest, "/") {
			if !pathSegmentRegex.MatchString(seg) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// hasDotDotComponent reports whether any single path component of p is
// literally "..". Unlike the old strings.Contains(p, "..") check this
// accepts legitimate names such as "a..b" or "file..bak".
func hasDotDotComponent(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// resolveExisting resolves the symlinks in the part of a path that exists and
// re-joins the rest. A target that does not exist yet (a new file, possibly in
// new directories) is resolved from its nearest existing ancestor: a symlink
// anywhere above it would otherwise redirect the write.
// A dangling symlink counts by where it points, because writing creates that.
func resolveExisting(path string) (string, error) { return resolveFrom(path, 40) }

func resolveFrom(path string, linksLeft int) (string, error) {
	for dir, rest := path, ""; ; dir, rest = filepath.Dir(dir), filepath.Join(filepath.Base(dir), rest) {
		resolved, err := filepath.EvalSymlinks(dir)
		if err == nil {
			return filepath.Join(resolved, rest), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		if target, lerr := os.Readlink(dir); lerr == nil { // dangling symlink
			if linksLeft == 0 {
				return "", fmt.Errorf("too many symlinks")
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(dir), target)
			}
			return resolveFrom(filepath.Join(target, rest), linksLeft-1)
		}
		if dir == filepath.Dir(dir) {
			return path, nil
		}
	}
}

// validatePath checks that a path is within an allowed base, BOTH lexically
// AND after resolving symlinks. This closes the symlink-escape hole where a
// deployed app could contain a symlink to /etc/shadow and have it read,
// written, or deleted through the file actions: EvalSymlinks resolves the
// real target and the re-check rejects anything that lands outside the
// allowed bases.
func validatePath(p string) error {
	if p == "" {
		return fmt.Errorf("path is required")
	}
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if !strings.HasPrefix(cleaned, "/") {
		return fmt.Errorf("path %q must be absolute", p)
	}
	if hasDotDotComponent(cleaned) {
		return fmt.Errorf("path %q contains a .. component (traversal blocked)", p)
	}
	if !matchesAllowedBase(cleaned) {
		return fmt.Errorf("path %q is outside allowed bases", p)
	}
	resolved, err := resolveExisting(cleaned)
	if err != nil {
		return fmt.Errorf("path %q: %w", p, err)
	}
	if resolved != cleaned && !matchesAllowedBase(resolved) {
		return fmt.Errorf("path %q resolves to %q which is outside allowed bases (symlink escape blocked)", p, resolved)
	}
	return nil
}

// managedDotFiles are the hidden files GoPilot itself keeps in a project root.
var managedDotFiles = map[string]bool{".env": true, deployKeyFile: true}

// validateManagedPath is validatePath for writing: it also accepts GoPilot's
// own hidden files. All other hidden files stay off limits, and reading .env
// back through the file actions is still refused because it holds secrets.
func validateManagedPath(p string) error {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if !managedDotFiles[filepath.Base(cleaned)] {
		return validatePath(p)
	}
	if err := validatePath(filepath.Dir(cleaned)); err != nil {
		return err
	}
	if fi, err := os.Lstat(cleaned); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("path %q is not a regular file", p)
	}
	return nil
}

// getString extracts a string param, returning "" if absent or wrong type.
func getString(params map[string]any, key string) string {
	v, _ := params[key].(string)
	return v
}

// getInt extracts an int param.
func getInt(params map[string]any, key string) int {
	switch v := params[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return 0
}

// runCommand executes a command with an argument array (never a shell) and
// returns the combined output.
func runCommand(ctx context.Context, name string, args ...string) (string, error) { // #nosec G204 -- command names are fixed strings from the typed-action allowlist; params are validated per action
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, string(out))
	}
	return string(out), nil
}
