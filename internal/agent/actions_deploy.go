package agent

// actions_deploy.go: build-step actions for deployments.
//
// These actions run UNTRUSTED repo code (npm install, pip install, cargo
// build, go build, composer install all execute build scripts). They run
// via exec.Command with an argument array — never a shell. The Agent runs
// these as the per-project unprivileged system user (created by
// systemd.add-user) via SysProcAttr.Credential when the caller supplies a
// `system_user` param. I3 fail-closed fix: if the system user is missing or
// cannot be resolved, the action REFUSES to run as root — the deploy wizards
// create the user up front (see internal/deploy/wizards.go), so a missing
// user is a misconfiguration, not something to silently degrade.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// deployKeyFile briefly holds a project's SSH deploy key during a clone.
const deployKeyFile = ".gopilot_deploy_key"

// gitClone clones a repo into a destination directory.
//
// v0.1.1 hardening:
//   - Runs AS THE PER-PROJECT SYSTEM USER (runSandboxed), not as root.
//     Previously the clone ran as root, and git executes smudge/clean filter
//     commands from the repo's .gitattributes — i.e. a hostile repo could
//     run arbitrary code as root during the clone itself.
//   - Branch selection: `branch` (defaults to the repo's default branch).
//   - Deploy keys for private repos: `deploy_key` (OpenSSH private key PEM)
//     is written to <project-root>/.gopilot_deploy_key with 0600, owned by
//     the project user, and used via GIT_SSH_COMMAND.
func (e *Executor) gitClone(ctx context.Context, params map[string]any) (any, error) {
	url := getString(params, "url")
	dest := getString(params, "dest")
	branch := getString(params, "branch")
	commit := getString(params, "commit")
	deployKey := getString(params, "deploy_key")
	if !gitURLRegex.MatchString(url) {
		return nil, fmt.Errorf("invalid git URL %q", url)
	}
	if err := validatePath(dest); err != nil {
		return nil, err
	}
	if branch != "" && !gitBranchRegex.MatchString(branch) {
		return nil, fmt.Errorf("invalid branch %q", branch)
	}
	if commit != "" && !commitHashRegex.MatchString(commit) {
		return nil, fmt.Errorf("invalid commit hash %q", commit)
	}
	if deployKey != "" {
		// Parse the key: rejects garbage (and anything that is not an
		// OpenSSH/RSA/EC private key) without string-matching PEM headers.
		if _, err := ssh.ParsePrivateKey([]byte(deployKey)); err != nil {
			return nil, fmt.Errorf("deploy_key is not a valid SSH private key: %w", err)
		}
	}
	// The project user is REQUIRED (fail closed: a missing user must not
	// silently clone as root).
	systemUser := getString(params, "system_user")
	if systemUser == "" {
		return nil, fmt.Errorf("git.clone: system_user is required; refusing to run as root")
	}
	if err := os.MkdirAll(dest, 0755); err != nil {
		return nil, fmt.Errorf("mkdir: %w", err)
	}
	// Make the destination (created by root) writable by the project user.
	_, _ = runCommand(ctx, "chown", "-R", systemUser, dest)

	// Prepare the SSH deploy key, if any. The key lives at the project root
	// (the parent of releases/) — next to .env, outside any single release.
	keyPath := ""
	if deployKey != "" {
		root := filepath.Dir(filepath.Dir(dest)) // <root>/releases/<rel> -> <root>
		keyPath = filepath.Join(root, deployKeyFile)
		if err := validateManagedPath(keyPath); err != nil {
			return nil, fmt.Errorf("deploy key path: %w", err)
		}
		if err := os.WriteFile(keyPath, []byte(deployKey), 0600); err != nil {
			return nil, fmt.Errorf("write deploy key: %w", err)
		}
		// Remove the key when the clone ends, also when it fails.
		defer os.Remove(keyPath)
		_, _ = runCommand(ctx, "chown", systemUser, keyPath)
	}

	args := []string{"clone"}
	if commit == "" {
		args = append(args, "--depth", "1") // an older commit needs the history
	}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	args = append(args, url, dest)

	sshEnv := []string{}
	if keyPath != "" {
		sshEnv = append(sshEnv, "GIT_SSH_COMMAND=ssh -i "+keyPath+" -o StrictHostKeyChecking=accept-new -o IdentitiesOnly=yes")
	}
	out, err := e.runSandboxedEnv(ctx, "git", args, dest, systemUser, sshEnv) // #nosec G204 -- fixed binary, args built from regex-validated branch/commit/url; runs as the unprivileged project user
	if err != nil {
		return nil, fmt.Errorf("git.clone: %w: %s", err, out)
	}
	if commit != "" {
		out2, err := e.runSandboxedEnv(ctx, "git", []string{"-C", dest, "checkout", "--quiet", commit}, dest, systemUser, sshEnv)
		if err != nil {
			return nil, fmt.Errorf("git.checkout %s: %w: %s", commit, err, out2)
		}
	}
	return map[string]any{"output": out, "dest": dest}, nil
}

// pipInstall creates a venv and installs requirements.
func (e *Executor) pipInstall(ctx context.Context, params map[string]any) (any, error) {
	venvPath := getString(params, "venv_path")
	requirementsPath := getString(params, "requirements_path")
	version := getString(params, "version")
	if err := validatePath(venvPath); err != nil {
		return nil, err
	}
	pythonBin := "python3"
	if version != "" {
		pythonBin = "python" + version
	}
	// Create the venv as the project user, who then installs into it.
	systemUser := getString(params, "system_user")
	if out, err := e.runSandboxed(ctx, pythonBin, []string{"-m", "venv", venvPath}, filepath.Dir(venvPath), systemUser); err != nil {
		return nil, fmt.Errorf("venv create: %w: %s", err, lastLines(out))
	}
	pip := filepath.Join(venvPath, "bin", "pip")
	if requirementsPath != "" {
		out, err := e.runSandboxed(ctx, pip, []string{"install", "-r", requirementsPath}, filepath.Dir(venvPath), systemUser)
		if err != nil {
			return nil, fmt.Errorf("pip install: %w: %s", err, lastLines(out))
		}
		return map[string]any{"output": out}, nil
	}
	return map[string]any{"output": "venv created, no requirements"}, nil
}

// npmInstall runs npm install or pnpm install.
func (e *Executor) npmInstall(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	pkgManager := getString(params, "package_manager")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	if pkgManager != "npm" && pkgManager != "pnpm" && pkgManager != "yarn" {
		pkgManager = "npm"
	}
	out, err := e.runSandboxed(ctx, pkgManager, []string{"install", "--prefix", path}, path, getString(params, "system_user"))
	if err != nil {
		return nil, fmt.Errorf("npm install: %w: %s", err, lastLines(out))
	}
	return map[string]any{"output": out}, nil
}

// npmBuild runs npm run build.
func (e *Executor) npmBuild(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	script := getString(params, "script")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	if script == "" {
		script = "build"
	}
	pkgManager := getString(params, "package_manager")
	if pkgManager != "npm" && pkgManager != "pnpm" && pkgManager != "yarn" {
		pkgManager = "npm"
	}
	args := []string{"run", script, "--prefix", path}
	if pkgManager != "yarn" {
		args = append(args, "--if-present") // plain JavaScript apps have no build step
	}
	out, err := e.runSandboxed(ctx, pkgManager, args, path, getString(params, "system_user"))
	if err != nil {
		return nil, fmt.Errorf("npm build: %w: %s", err, lastLines(out))
	}
	return map[string]any{"output": out}, nil
}

// cargoBuild runs cargo build.
func (e *Executor) cargoBuild(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	release, _ := params["release"].(bool)
	if err := validatePath(path); err != nil {
		return nil, err
	}
	args := []string{"build"}
	if release {
		args = append(args, "--release")
	}
	out, err := e.runSandboxed(ctx, "cargo", args, path, getString(params, "system_user"))
	if err != nil {
		return nil, fmt.Errorf("cargo build: %w: %s", err, lastLines(out))
	}
	return map[string]any{"output": out}, nil
}

// goBuild runs go build.
func (e *Executor) goBuild(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	output := getString(params, "output")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	if output == "" {
		output = filepath.Join(path, "app")
	}
	args := []string{"build", "-o", output, "."}
	out, err := e.runSandboxed(ctx, "go", args, path, getString(params, "system_user"))
	if err != nil {
		return nil, fmt.Errorf("go build: %w: %s", err, lastLines(out))
	}
	return map[string]any{"output": out, "binary": output}, nil
}

// composerInstall runs composer install.
func (e *Executor) composerInstall(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	out, err := e.runSandboxed(ctx, "composer", []string{"install", "--no-dev", "--optimize-autoloader", "--working-dir", path}, path, getString(params, "system_user"))
	if err != nil {
		return nil, fmt.Errorf("composer install: %w: %s", err, lastLines(out))
	}
	return map[string]any{"output": out}, nil
}

// runSandboxed runs a command in the working directory with reduced
// privileges. The command ALWAYS runs as the per-project system user
// (looked up via os/user; the user is expected to have been created by the
// systemd.add-user action, which the deploy wizards send before any build
// step).
//
// I3 fail-closed fix: there is NO root fallback. If systemUser is empty or
// user.Lookup(systemUser) fails (or returns a non-numeric UID), the command
// is rejected with an error — running UNTRUSTED repo code as root is never
// acceptable. The error names the user and the remediation so the operator
// sees the misconfiguration in the deploy log.
//
// Setpgid + Pdeathsig ensure the build process and its children are killed
// if the agent dies, so a crashed agent does not leave orphan build processes
// holding file descriptors or chewing CPU.
//
// The build gets a small, fixed environment instead of the agent's own, which
// could leak the agent's settings to untrusted code, and a private HOME: npm,
// go, cargo and composer all need a writable one for their caches.
func (e *Executor) runSandboxed(ctx context.Context, name string, args []string, dir string, systemUser string) (string, error) {
	return e.runSandboxedEnv(ctx, name, args, dir, systemUser, nil)
}

// runSandboxedEnv is runSandboxed with extra environment entries
// (e.g. GIT_SSH_COMMAND for deploy keys).
func (e *Executor) runSandboxedEnv(ctx context.Context, name string, args []string, dir string, systemUser string, extraEnv []string) (string, error) {
	if systemUser == "" {
		return "", fmt.Errorf("sandbox: no system_user supplied; refusing to run %q as root (create the per-project user via systemd.add-user first)", name)
	}
	u, err := user.Lookup(systemUser)
	if err != nil {
		return "", fmt.Errorf("sandbox: system user %q does not exist; refusing to run as root (create it via systemd.add-user first): %w", systemUser, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return "", fmt.Errorf("sandbox: system user %q has non-numeric UID %q; refusing to run as root", systemUser, u.Uid)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return "", fmt.Errorf("sandbox: system user %q has non-numeric GID %q; refusing to run as root", systemUser, u.Gid)
	}
	home, err := buildHome(u.Username, int(uid), int(gid))
	if err != nil {
		return "", fmt.Errorf("sandbox: %w", err)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(sandboxEnv(home), extraEnv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:    true,            // put in a new process group for cleanup
		Pdeathsig:  syscall.SIGKILL, // kill if the Agent dies
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// buildHomeRoot holds one private home directory per project user.
var buildHomeRoot = "/var/cache/gopilot-builds"

func buildHome(username string, uid, gid int) (string, error) {
	if err := os.MkdirAll(buildHomeRoot, 0755); err != nil {
		return "", fmt.Errorf("build home: %w", err)
	}
	home := filepath.Join(buildHomeRoot, username)
	if err := os.Mkdir(home, 0700); err != nil && !os.IsExist(err) {
		return "", fmt.Errorf("build home: %w", err)
	}
	if err := os.Lchown(home, uid, gid); err != nil {
		return "", fmt.Errorf("build home: %w", err)
	}
	return home, nil
}

// sandboxEnv returns the environment for build commands: only harmless
// variables are taken over from the agent.
func sandboxEnv(home string) []string {
	env := []string{"HOME=" + home}
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "TZ", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+v)
		}
	}
	return env
}

// lastLines shortens tool output for an error message; the end of a build log
// is where the reason is.
func lastLines(out string) string {
	const max = 2000
	out = strings.TrimSpace(out)
	if len(out) > max {
		return "..." + out[len(out)-max:]
	}
	return out
}
