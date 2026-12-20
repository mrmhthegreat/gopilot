package deploy

// wizards.go: runtime-specific deployment wizards.
//
// Each wizard sends a sequence of typed actions to the Agent. The Agent
// runs them in the sandboxed build worker as the per-project unprivileged
// user. See docs/ARCHITECTURE.md and docs/THREAT_MODEL.md I3.
//
// I3 fail-closed fix: the Agent's runSandboxed refuses to run build steps as
// root, so every wizard FIRST creates the per-project system user via the
// systemd.add-user action (idempotent) and passes "system_user" on every
// build step. A missing user therefore fails the deploy with a clear error
// instead of silently degrading to root.
//
// v0.1.1 changes (deploy-order + unit fixes):
//   - The unit's ExecStart/WorkingDirectory go through <root>/current — the
//     symlink the deploy swaps — so a deploy actually changes the running
//     code and rollback works. (Previously ExecStart pointed at the release
//     directory and the symlink swap changed nothing.)
//   - The unit gets EnvironmentFile=<root>/.env and ReadWritePaths=<root>
//     so ProtectSystem=strict does not make the app read-only and the .env
//     file is actually loaded. (Previously the app could not write anywhere
//     and .env was written but never referenced.)
//   - The start command is per-project (Project.StartCommand) with a sane
//     per-runtime default instead of hardcoded entry points.
//   - The Laravel unit is named gopilot-<name>.service (matching what
//     deploy.go restarts) and uses the project's port (previously it was
//     named gopilot-<name>-fpm.service while the deploy restarted
//     gopilot-<name>.service, so Laravel deploys could never restart, and
//     artisan serve was pinned to port 8000).
//   - The .env file is written to <root>/.env (NOT per-release) so it
//     survives deploys; its content comes from the vault-sealed project_env
//     rows. An empty env set writes an empty file, clearing stale values.

import (
	"fmt"
	"strings"
)

// Wizard is a runtime-specific deployment sequence. The logger receives
// one progress line per step so the UI can stream build output live.
type Wizard interface {
	Run(p *Project, release string, log StepLogger) error
}

// releaseDir returns the release directory path.
func releaseDir(p *Project, release string) string {
	return p.RootPath + "/releases/" + release
}

// currentPath is the stable symlink path the units run from.
func currentPath(p *Project) string {
	return p.RootPath + "/current"
}

// unitStep builds the systemd.write-unit params shared by every runtime.
// The Agent constructs the unit file from these validated fields — the
// master never ships raw unit text (C-08: ExecStart= in caller content is
// rejected by the agent's directive denylist, so the agent builds the
// [Service] stanza itself).
func unitStep(p *Project, exec string) step {
	return step{
		action: "systemd.write-unit",
		params: map[string]any{
			"name":             "gopilot-" + p.Name + ".service",
			"exec":             exec,
			"workdir":          currentPath(p),
			"env_file":         p.RootPath + "/.env",
			"read_write_paths": []string{p.RootPath},
			"description":      fmt.Sprintf("GoPilot project %s (runtime %s)", p.Name, p.Runtime),
		},
	}
}

// envStep writes the vault-decrypted .env to the project root (shared
// across releases; the unit references it via EnvironmentFile=).
func envStep(p *Project) step {
	return step{"file.write", map[string]any{
		"path":    p.RootPath + "/.env",
		"content": p.envContent,
		"mode":    0600,
	}}
}

// cloneStep builds the git.clone step with branch + deploy-key support.
func cloneStep(p *Project, dir string) step {
	params := map[string]any{
		"url":         p.SourceURL,
		"dest":        dir,
		"branch":      p.Branch,
		"system_user": p.SystemUser,
	}
	if p.commit != "" {
		params["commit"] = p.commit
	}
	if p.deployKeyPEM != "" {
		params["deploy_key"] = p.deployKeyPEM
	}
	return step{"git.clone", params}
}

// step is one typed action in a wizard sequence.
type step struct {
	action string
	params map[string]any
}

// entryOrDefault returns the runtime's default entry argument, or the
// project's custom start command when set (then it is the whole ExecStart).
func startCommand(p *Project, defaultExec string) string {
	if p.StartCommand != "" {
		return p.StartCommand
	}
	return defaultExec
}

// --- Python ---

type PythonWizard struct{ s *Service }

func (w *PythonWizard) Run(p *Project, release string, log StepLogger) error {
	dir := releaseDir(p, release)
	steps := []step{
		cloneStep(p, dir),
		{"pip.install", map[string]any{"venv_path": dir + "/venv", "requirements_path": dir + "/requirements.txt", "version": p.RuntimeVersion, "system_user": p.SystemUser}},
		envStep(p),
		unitStep(p, startCommand(p, currentPath(p)+"/venv/bin/python "+currentPath(p)+"/app.py")),
	}
	return w.runSteps(p, steps, log)
}

// --- Node ---

type NodeWizard struct{ s *Service }

func (w *NodeWizard) Run(p *Project, release string, log StepLogger) error {
	dir := releaseDir(p, release)
	steps := []step{
		cloneStep(p, dir),
		{"npm.install", map[string]any{"path": dir, "package_manager": "npm", "system_user": p.SystemUser}},
		{"npm.build", map[string]any{"path": dir, "script": "build", "system_user": p.SystemUser}},
		envStep(p),
		unitStep(p, startCommand(p, "/usr/bin/node "+currentPath(p)+"/dist/server.js")),
	}
	return w.runSteps(p, steps, log)
}

// --- Go ---

type GoWizard struct{ s *Service }

func (w *GoWizard) Run(p *Project, release string, log StepLogger) error {
	dir := releaseDir(p, release)
	steps := []step{
		cloneStep(p, dir),
		{"go.build", map[string]any{"path": dir, "output": dir + "/app", "system_user": p.SystemUser}},
		envStep(p),
		unitStep(p, startCommand(p, currentPath(p)+"/app")),
	}
	return w.runSteps(p, steps, log)
}

// --- Rust ---

type RustWizard struct{ s *Service }

func (w *RustWizard) Run(p *Project, release string, log StepLogger) error {
	dir := releaseDir(p, release)
	steps := []step{
		cloneStep(p, dir),
		{"cargo.build", map[string]any{"path": dir, "release": true, "system_user": p.SystemUser}},
		envStep(p),
		unitStep(p, startCommand(p, currentPath(p)+"/target/release/app")),
	}
	return w.runSteps(p, steps, log)
}

// --- Laravel ---

type LaravelWizard struct{ s *Service }

func (w *LaravelWizard) Run(p *Project, release string, log StepLogger) error {
	dir := releaseDir(p, release)
	port := 8000
	if p.Port != nil {
		port = *p.Port
	}
	steps := []step{
		cloneStep(p, dir),
		{"composer.install", map[string]any{"path": dir, "system_user": p.SystemUser}},
		envStep(p),
		// Same unit name as every other runtime: deploy.go restarts
		// gopilot-<name>.service (previously this wrote -fpm.service
		// while the restart used the bare name, so Laravel deploys
		// never restarted their service).
		unitStep(p, startCommand(p, fmt.Sprintf("/usr/bin/php %s/artisan serve --host=127.0.0.1 --port=%d", currentPath(p), port))),
	}
	return w.runSteps(p, steps, log)
}

// runSteps runs a sequence of typed actions. Returns on the first error.
func (w *PythonWizard) runSteps(p *Project, steps []step, log StepLogger) error {
	return runStepsCommon(w.s, p, steps, log)
}
func (w *NodeWizard) runSteps(p *Project, steps []step, log StepLogger) error {
	return runStepsCommon(w.s, p, steps, log)
}
func (w *GoWizard) runSteps(p *Project, steps []step, log StepLogger) error {
	return runStepsCommon(w.s, p, steps, log)
}
func (w *RustWizard) runSteps(p *Project, steps []step, log StepLogger) error {
	return runStepsCommon(w.s, p, steps, log)
}
func (w *LaravelWizard) runSteps(p *Project, steps []step, log StepLogger) error {
	return runStepsCommon(w.s, p, steps, log)
}

// runStepsCommon runs a sequence of typed actions. Before the first step it
// makes sure the per-project system user exists (I3 fail-closed fix: the
// Agent's build sandbox refuses to run as root, so the user MUST be created
// before any build action). Returns on the first error.
func runStepsCommon(s *Service, p *Project, steps []step, log StepLogger) error {
	if err := ensureSystemUser(s, p); err != nil {
		return err
	}
	for _, step := range steps {
		log(fmt.Sprintf("step %s ...", step.action))
		out, err := s.agent.SendCommand(p.ServerID, step.action, step.params)
		if err != nil {
			log(fmt.Sprintf("step %s FAILED: %s", step.action, err.Error()))
			return fmt.Errorf("%s: %w", step.action, err)
		}
		if out != "" && len(out) < 2000 {
			log(fmt.Sprintf("step %s done: %s", step.action, firstLine(out)))
		} else {
			log(fmt.Sprintf("step %s done", step.action))
		}
	}
	return nil
}

// firstLine returns the first line of a command output, for compact logs.
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return s
}

// ensureSystemUser sends the systemd.add-user action (idempotent: an
// existing user is reported as "exists" and treated as success) that creates
// the per-project unprivileged user BEFORE builds run. The param name
// ("name") matches the Agent's systemd.add-user handler in
// internal/agent/actions_systemd.go.
func ensureSystemUser(s *Service, p *Project) error {
	name := "gopilot-" + p.Name
	if p.SystemUser != "" {
		name = p.SystemUser
	}
	if _, err := s.agent.SendCommand(p.ServerID, "systemd.add-user", map[string]any{"name": name}); err != nil {
		return fmt.Errorf("systemd.add-user (user %q): %w", name, err)
	}
	return nil
}
