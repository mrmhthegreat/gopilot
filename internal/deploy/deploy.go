// Package deploy implements deployment wizards .
//
// Design (see docs/ARCHITECTURE.md and docs/THREAT_MODEL.md,
// I3 honest):
//
// Supported runtimes: Python (3.10/3.11/3.12), Node (18/20/22), Go, Rust,
// Laravel/PHP (8.1/8.2/8.3).
//
// Sources:
//   - Git URL (cloned via the Agent's git.clone typed action; branch and
//     optional commit selectable, ed25519 deploy keys for private repos)
//   - Zip upload (safe extraction with zip-slip protection)
//
// Zero-downtime deploy (see ARCHITECTURE section 9.5) — v0.1.1 order fix:
//  1. Build the new release in /var/www/<project>/releases/<timestamp>/
//  2. Atomically swap the "current" symlink (ln -sfn).
//  3. Restart the service (the unit's ExecStart goes through the symlink).
//  4. Health-check the NEW release (previously this ran BEFORE the swap and
//     therefore tested the OLD release — the health gate was decorative).
//  5. If unhealthy: roll back the symlink to the previous release and
//     restart again. The failed release is left in releases/ for inspection.
//
// The systemd units reference <root>/current/... paths, so the symlink swap
// is what actually changes the running code (previously ExecStart pointed at
// the release directory and the swap changed nothing).
//
// Security (I3 honest):
//   - Build scripts run UNTRUSTED repo code in the Agent's sandboxed build
//     worker as a per-project unprivileged user, NOT as root.
//   - .env values are vault-encrypted at rest (project_env.sealed_value) and
//     decrypted only for the deploy; the plaintext never touches the DB.
//   - GitHub webhooks verify the HMAC-SHA256 signature with a per-project
//     secret AND only trigger when the pushed ref matches the project's
//     configured branch.
package deploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	RuntimePython  = "python"
	RuntimeNode    = "node"
	RuntimeGo      = "go"
	RuntimeRust    = "rust"
	RuntimeLaravel = "laravel"

	SourceGit = "git"
	SourceZip = "zip"

	ModeDirectGo = "direct_go"
	ModeDocker   = "docker"
)

var ValidRuntimes = map[string]bool{
	RuntimePython: true, RuntimeNode: true, RuntimeGo: true,
	RuntimeRust: true, RuntimeLaravel: true,
}

var (
	projectNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	// gitURLRegex accepts https:// and ssh://git@ clone URLs. Private
	// repos need SSH (deploy keys); https stays for public repos.
	gitURLRegex     = regexp.MustCompile(`^(https://[a-zA-Z0-9.\-]+/[a-zA-Z0-9._\-/]+\.git|ssh://git@[a-zA-Z0-9.\-]+(:\d+)?/[a-zA-Z0-9._\-/]+\.git)$`)
	branchRegex     = regexp.MustCompile(`^[a-zA-Z0-9._][a-zA-Z0-9._/-]{0,254}$`)
	envNameRegex    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
	commitHashRegex = regexp.MustCompile(`^[a-fA-F0-9]{7,40}$`)
)

// validateStartCommand checks a user-supplied ExecStart line. It must be a
// single line of printable characters (unit-file injection is the threat:
// "ExecStart=/bin/sh -c ...\nUser=root" must never get through) and is
// capped at a sane length. "%" is rejected because systemd treats %-sequences
// as specifiers (%h = home dir, %n = unit name, ...) and we do not need any
// of them.
//
// v0.1.3 (review round 4): the FIRST character must be "/" (absolute path)
// or an ASCII letter (a simple command name that systemd resolves via
// DefaultPATH). systemd gives a leading "+", "!", "@", "-" and ":" special
// meaning in Exec lines — in particular "+" runs the command with FULL
// privileges and silently ignores User=, Group= and every sandbox option
// (NoNewPrivileges, ProtectSystem, ...), so a start command like
// "+/bin/sh -c ..." would run the project as root, escaping the
// per-project user entirely.
func validateStartCommand(cmd string) error {
	if cmd == "" {
		return nil
	}
	if len(cmd) > 200 {
		return errors.New("start command too long (max 200 bytes)")
	}
	for _, r := range cmd {
		if r < 0x20 || r == 0x7f || r == '%' {
			return errors.New("start command must be a single line of printable characters without '%'")
		}
	}
	switch cmd[0] {
	case '+', '!', '@', '-', ':':
		return fmt.Errorf("start command must not begin with %q: systemd parses it as a special Exec prefix (a leading '+' runs the command with full privileges, bypassing User= and the sandbox options)", string(cmd[0]))
	}
	if c := cmd[0]; c != '/' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
		return errors.New(`start command must begin with an absolute path ("/usr/bin/node ...") or a simple command name ("node ...")`)
	}
	return nil
}

type Project struct {
	ID             int64     `json:"id"`
	ServerID       int64     `json:"server_id"`
	Name           string    `json:"name"`
	DeployMode     string    `json:"deploy_mode"`
	Runtime        string    `json:"runtime,omitempty"`
	RuntimeVersion string    `json:"runtime_version,omitempty"`
	SourceType     string    `json:"source_type"`
	SourceURL      string    `json:"source_url,omitempty"`
	Branch         string    `json:"branch,omitempty"`
	StartCommand   string    `json:"start_command,omitempty"`
	RootPath       string    `json:"root_path"`
	Port           *int      `json:"port,omitempty"`
	SystemUser     string    `json:"system_user,omitempty"`
	WebhookEnabled bool      `json:"webhook_enabled"`
	CurrentRelease string    `json:"current_release,omitempty"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`

	// envContent is set in Deploy() from the vault-sealed project_env
	// rows and written to <root>/.env by the wizard. Unexported on
	// purpose: it holds plaintext secrets and must never be serialized
	// back out through the JSON API.
	envContent string
	// deployKeyPEM is set in Deploy() when the project has a deploy key
	// and the source URL is an SSH URL. Unexported for the same reason.
	deployKeyPEM string
	commit       string // commit to deploy; empty = tip of the branch
}

type Deployment struct {
	ID          int64      `json:"id"`
	ProjectID   int64      `json:"project_id"`
	Release     string     `json:"release"`
	CommitHash  string     `json:"commit_hash,omitempty"`
	Status      string     `json:"status"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	LogPath     string     `json:"log_path,omitempty"`
	TriggeredBy string     `json:"triggered_by"`
	TriggerIP   string     `json:"trigger_ip,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type CreateRequest struct {
	ServerID       int64             `json:"server_id"`
	Name           string            `json:"name"`
	DeployMode     string            `json:"deploy_mode"`
	Runtime        string            `json:"runtime"`
	RuntimeVersion string            `json:"runtime_version"`
	SourceType     string            `json:"source_type"`
	SourceURL      string            `json:"source_url"`
	Branch         string            `json:"branch"`
	StartCommand   string            `json:"start_command"`
	Port           int               `json:"port"`
	Env            map[string]string `json:"env"`
}

func (r *CreateRequest) Validate() error {
	if r.ServerID == 0 {
		return errors.New("server_id is required")
	}
	if !projectNameRegex.MatchString(r.Name) {
		return fmt.Errorf("invalid project name %q", r.Name)
	}
	if r.DeployMode != ModeDirectGo && r.DeployMode != ModeDocker {
		return fmt.Errorf("invalid deploy_mode %q", r.DeployMode)
	}
	if !ValidRuntimes[r.Runtime] {
		return fmt.Errorf("invalid runtime %q", r.Runtime)
	}
	if r.SourceType != SourceGit && r.SourceType != SourceZip {
		return fmt.Errorf("invalid source_type %q", r.SourceType)
	}
	if r.SourceType == SourceGit && r.SourceURL != "" {
		if !gitURLRegex.MatchString(r.SourceURL) {
			return fmt.Errorf("invalid git URL %q (https://…git or ssh://git@host/…git)", r.SourceURL)
		}
	}
	if r.RuntimeVersion != "" {
		if err := validateRuntimeVersion(r.Runtime, r.RuntimeVersion); err != nil {
			return err
		}
	}
	if r.Branch == "" {
		r.Branch = "main"
	}
	if !branchRegex.MatchString(r.Branch) || strings.Contains(r.Branch, "..") {
		return fmt.Errorf("invalid branch %q", r.Branch)
	}
	if err := validateStartCommand(r.StartCommand); err != nil {
		return fmt.Errorf("invalid start_command: %w", err)
	}
	for k := range r.Env {
		if !envNameRegex.MatchString(k) {
			return fmt.Errorf("invalid env var name %q (must match ^[A-Z_][A-Z0-9_]*$)", k)
		}
	}
	for _, v := range r.Env {
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("env var values must not contain newlines")
		}
	}
	return nil
}

func validateRuntimeVersion(runtime, version string) error {
	valid := map[string]map[string]bool{
		RuntimePython:  {"3.10": true, "3.11": true, "3.12": true},
		RuntimeNode:    {"18": true, "20": true, "22": true},
		RuntimeLaravel: {"8.1": true, "8.2": true, "8.3": true},
	}[runtime]
	if len(valid) == 0 {
		return nil
	}
	if !valid[version] {
		return fmt.Errorf("invalid %s version %q", runtime, version)
	}
	return nil
}

type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

// EnvCipher seals and opens secret strings for storage in project_env /
// deploy_keys. The master wires this to the vault (envelope encryption);
// there is deliberately no fallback: with no cipher wired, projects with
// env vars or deploy keys fail with a clear error instead of silently
// storing plaintext.
type EnvCipher interface {
	Seal(plaintext string) (string, error)
	Open(sealed string) (string, error)
}

// DeployNotifier is an optional hook for sending deploy result notifications
// (G20). The notify.Service implements this; if none is wired, deployments
// proceed without notifications.
type DeployNotifier interface {
	NotifyDeployResult(projectName, release, status, logTail string)
}

type Service struct {
	db     *sql.DB
	agent  CommandSender
	notify DeployNotifier
	cipher EnvCipher

	// stepObs receives live progress lines ("action: output") during a
	// deployment; the master wires it to the notification bus so the
	// UI streams build output as it happens. Nil = progress is only
	// persisted to the deployment log.
	stepObs func(depID int64, line string)

	// logsMu guards logs: per-deployment step logs for the live log
	// endpoint. Entries are removed when the deployment finishes
	// (they are persisted to deployments.log_path at that point).
	logsMu sync.Mutex
	logs   map[int64][]string

	// How long a freshly restarted app gets to become healthy.
	healthAttempts int
	healthInterval time.Duration
}

func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{
		db: db, agent: agent, logs: map[int64][]string{},
		healthAttempts: 15, healthInterval: 2 * time.Second,
	}
}

// StepLogger receives one progress line per deploy step.
type StepLogger func(line string)

// SetStepObserver wires the live progress observer (depID, line). Called
// by the master to stream build output onto the notification bus.
func (s *Service) SetStepObserver(fn func(depID int64, line string)) { s.stepObs = fn }

// appendLog records a progress line for a deployment (persisted at finish).
func (s *Service) appendLog(depID int64, line string) {
	s.logsMu.Lock()
	s.logs[depID] = append(s.logs[depID], line)
	s.logsMu.Unlock()
	if s.stepObs != nil {
		s.stepObs(depID, line)
	}
}

// DeploymentLog returns the collected step log for a deployment. Once the
// deployment has finished, the log is read from the persisted row instead.
func (s *Service) DeploymentLog(projectID, depID int64) (string, error) {
	d, err := s.GetDeployment(projectID, depID)
	if err != nil {
		return "", err
	}
	if d == nil {
		return "", errors.New("deployment not found")
	}
	if d.FinishedAt != nil {
		return d.LogPath, nil
	}
	s.logsMu.Lock()
	defer s.logsMu.Unlock()
	return strings.Join(s.logs[depID], "\n"), nil
}

// GetDeployment fetches one deployment row, verifying it belongs to the
// given project.
func (s *Service) GetDeployment(projectID, depID int64) (*Deployment, error) {
	var d Deployment
	var commit, logPath, triggerIP sql.NullString
	var finishedAt sql.NullTime
	err := s.db.QueryRow(
		`SELECT id, project_id, release, commit_hash, status, started_at, finished_at, log_path, triggered_by, trigger_ip, created_at FROM deployments WHERE id = ? AND project_id = ?`,
		depID, projectID,
	).Scan(&d.ID, &d.ProjectID, &d.Release, &commit, &d.Status, &d.StartedAt, &finishedAt, &logPath, &d.TriggeredBy, &triggerIP, &d.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.CommitHash = commit.String
	d.LogPath = logPath.String
	d.TriggerIP = triggerIP.String
	if finishedAt.Valid {
		t := finishedAt.Time
		d.FinishedAt = &t
	}
	return &d, nil
}

// SetNotifier wires an optional deploy-result notifier (G20).
func (s *Service) SetNotifier(n DeployNotifier) { s.notify = n }

// SetEnvCipher wires the vault-backed seal/open adapter for project env
// vars and deploy keys. Required for Create with env vars and for deploys
// that must materialize .env.
func (s *Service) SetEnvCipher(c EnvCipher) { s.cipher = c }

func (s *Service) getWizard(runtime string) Wizard {
	switch runtime {
	case RuntimePython:
		return &PythonWizard{s}
	case RuntimeNode:
		return &NodeWizard{s}
	case RuntimeGo:
		return &GoWizard{s}
	case RuntimeRust:
		return &RustWizard{s}
	case RuntimeLaravel:
		return &LaravelWizard{s}
	}
	return nil
}

// Create inserts a new project row. LOG-8/ENV fix: env vars from the create
// request are stored VAULT-SEALED in project_env (previously they were
// marshalled to a plaintext JSON blob in env_vault_ids and never used at
// all). If env vars are supplied and no cipher is wired, Create fails with
// an explicit error rather than dropping the values.
func (s *Service) Create(req CreateRequest) (*Project, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	rootPath := "/var/www/" + req.Name
	systemUser := "gopilot-" + req.Name
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO projects (server_id, name, deploy_mode, runtime, runtime_version, source_type, source_url, branch, start_command, root_path, port, system_user, webhook_enabled, status, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'stopped', ?, ?)`,
		req.ServerID, req.Name, req.DeployMode, req.Runtime, req.RuntimeVersion,
		req.SourceType, req.SourceURL, req.Branch, req.StartCommand,
		rootPath, nilIfZero(req.Port), systemUser, now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert project: %w", err)
	}
	id, _ := res.LastInsertId()
	if len(req.Env) > 0 {
		for k, v := range req.Env {
			if err := s.SetEnvVar(id, k, v); err != nil {
				return nil, fmt.Errorf("store env var %q: %w", k, err)
			}
		}
	}
	return &Project{
		ID: id, ServerID: req.ServerID, Name: req.Name, DeployMode: req.DeployMode,
		Runtime: req.Runtime, RuntimeVersion: req.RuntimeVersion,
		SourceType: req.SourceType, SourceURL: req.SourceURL,
		Branch: req.Branch, StartCommand: req.StartCommand,
		RootPath: rootPath, SystemUser: systemUser, Status: "stopped", CreatedAt: now,
	}, nil
}

const projectColumns = `id, server_id, name, deploy_mode, runtime, runtime_version, source_type, source_url, branch, start_command, root_path, port, system_user, webhook_enabled, current_release, status, created_at`

func scanProject(row interface{ Scan(...any) error }) (*Project, error) {
	var p Project
	var port sql.NullInt64
	var currentRelease sql.NullString
	var branch, startCommand sql.NullString
	if err := row.Scan(&p.ID, &p.ServerID, &p.Name, &p.DeployMode, &p.Runtime, &p.RuntimeVersion, &p.SourceType, &p.SourceURL, &branch, &startCommand, &p.RootPath, &port, &p.SystemUser, &p.WebhookEnabled, &currentRelease, &p.Status, &p.CreatedAt); err != nil {
		return nil, err
	}
	if port.Valid {
		po := int(port.Int64)
		p.Port = &po
	}
	p.CurrentRelease = currentRelease.String
	p.Branch = branch.String
	p.StartCommand = startCommand.String
	if p.Branch == "" {
		p.Branch = "main"
	}
	return &p, nil
}

func (s *Service) Get(id int64) (*Project, error) {
	p, err := scanProject(s.db.QueryRow(
		`SELECT `+projectColumns+` FROM projects WHERE id = ?`, id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Service) List(serverID int64) ([]Project, error) {
	rows, err := s.db.Query(
		`SELECT `+projectColumns+` FROM projects WHERE server_id = ? ORDER BY name`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, nil
}

// UpdateSettings lets the user change the branch and the start command after
// creation (the fields most likely to need a tweak once the first deploy
// reveals a wrong entry point).
func (s *Service) UpdateSettings(id int64, branch, startCommand *string) (*Project, error) {
	p, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("project not found")
	}
	if branch != nil {
		if *branch == "" {
			*branch = "main"
		}
		if !branchRegex.MatchString(*branch) || strings.Contains(*branch, "..") {
			return nil, fmt.Errorf("invalid branch %q", *branch)
		}
		if _, err := s.db.Exec(`UPDATE projects SET branch = ?, updated_at = ? WHERE id = ?`, *branch, time.Now(), id); err != nil {
			return nil, err
		}
	}
	if startCommand != nil {
		if err := validateStartCommand(*startCommand); err != nil {
			return nil, fmt.Errorf("invalid start_command: %w", err)
		}
		if _, err := s.db.Exec(`UPDATE projects SET start_command = ?, updated_at = ? WHERE id = ?`, *startCommand, time.Now(), id); err != nil {
			return nil, err
		}
	}
	return s.Get(id)
}

func (s *Service) Delete(id int64, confirm string) error {
	p, err := s.Get(id)
	if err != nil {
		return err
	}
	if p == nil {
		return errors.New("project not found")
	}
	if confirm != p.Name && confirm != "YES" {
		return errors.New("confirmation does not match project name")
	}
	_, err = s.db.Exec(`DELETE FROM projects WHERE id = ?`, id)
	return err
}

// --- Environment variable manager (vault-encrypted values) ---

// EnvVar is a named env var as exposed to the UI. The value is never
// included; the plaintext exists only transiently during a deploy.
type EnvVar struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SetEnvVar seals and stores (or replaces) one env var for a project.
func (s *Service) SetEnvVar(projectID int64, name, value string) error {
	if !envNameRegex.MatchString(name) {
		return fmt.Errorf("invalid env var name %q (must match ^[A-Z_][A-Z0-9_]*$)", name)
	}
	if value == "" {
		return errors.New("env var value must not be empty")
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return errors.New("env var values must not contain newlines")
	}
	if s.cipher == nil {
		return errors.New("env storage requires the vault (no EnvCipher wired); refusing to store plaintext")
	}
	sealed, err := s.cipher.Seal(value)
	if err != nil {
		return fmt.Errorf("seal env var: %w", err)
	}
	now := time.Now()
	_, err = s.db.Exec(
		`INSERT INTO project_env (project_id, name, sealed_value, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT(project_id, name) DO UPDATE SET sealed_value = excluded.sealed_value, updated_at = excluded.updated_at`,
		projectID, name, sealed, now, now,
	)
	return err
}

// DeleteEnvVar removes one env var.
func (s *Service) DeleteEnvVar(projectID int64, name string) error {
	_, err := s.db.Exec(`DELETE FROM project_env WHERE project_id = ? AND name = ?`, projectID, name)
	return err
}

// ListEnvVars returns the env var NAMES for a project (never the values).
func (s *Service) ListEnvVars(projectID int64) ([]EnvVar, error) {
	rows, err := s.db.Query(`SELECT name, created_at, updated_at FROM project_env WHERE project_id = ? ORDER BY name`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnvVar
	for rows.Next() {
		var v EnvVar
		if err := rows.Scan(&v.Name, &v.CreatedAt, &v.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// buildEnvFile unseals all env vars for a project and renders them as a
// dotenv file (KEY=value). Values containing spaces or shell-special
// characters are single-quoted with embedded quotes escaped — the same
// rules docker compose and dotenv libraries use.
func (s *Service) buildEnvFile(projectID int64) (string, error) {
	rows, err := s.db.Query(`SELECT name, sealed_value FROM project_env WHERE project_id = ? ORDER BY name`, projectID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var name, sealed string
		if err := rows.Scan(&name, &sealed); err != nil {
			return "", err
		}
		if s.cipher == nil {
			return "", errors.New("env vars exist but no vault cipher is wired; cannot build .env")
		}
		value, err := s.cipher.Open(sealed)
		if err != nil {
			return "", fmt.Errorf("unseal env var %q: %w", name, err)
		}
		b.WriteString(name)
		b.WriteByte('=')
		if strings.ContainsAny(value, " \t'\"$`\\#") {
			b.WriteByte('\'')
			b.WriteString(strings.ReplaceAll(value, "'", `'\''`))
			b.WriteByte('\'')
		} else {
			b.WriteString(value)
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// --- Deploy keys (private repos) ---

// DeployKeyPublic returns the public half of a project's deploy key in
// authorized_keys format, or "" if none exists.
func (s *Service) DeployKeyPublic(projectID int64) (string, error) {
	var pub string
	err := s.db.QueryRow(`SELECT public_key FROM deploy_keys WHERE project_id = ?`, projectID).Scan(&pub)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return pub, err
}

// GenerateDeployKey creates (or rotates) an ed25519 deploy keypair for a
// project. The private half is vault-sealed; the public half is returned
// once in authorized_keys format for the user to add to GitHub/GitLab.
func (s *Service) GenerateDeployKey(projectID int64) (string, error) {
	if s.cipher == nil {
		return "", errors.New("deploy keys require the vault (no EnvCipher wired); refusing to store a plaintext private key")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate keypair: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal public key: %w", err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "gopilot-deploy-key")
	if err != nil {
		return "", fmt.Errorf("marshal private key: %w", err)
	}
	sealedPriv, err := s.cipher.Seal(string(pem.EncodeToMemory(pemBlock)))
	if err != nil {
		return "", fmt.Errorf("seal private key: %w", err)
	}
	authorizedKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	now := time.Now()
	if _, err := s.db.Exec(
		`INSERT INTO deploy_keys (project_id, public_key, sealed_private_key, created_at) VALUES (?, ?, ?, ?)
                 ON CONFLICT(project_id) DO UPDATE SET public_key = excluded.public_key, sealed_private_key = excluded.sealed_private_key, created_at = excluded.created_at`,
		projectID, authorizedKey, sealedPriv, now,
	); err != nil {
		return "", fmt.Errorf("store deploy key: %w", err)
	}
	return authorizedKey, nil
}

// loadDeployKeyPEM unseals the project's private deploy key ("" if none).
func (s *Service) loadDeployKeyPEM(projectID int64) (string, error) {
	var sealed string
	err := s.db.QueryRow(`SELECT sealed_private_key FROM deploy_keys WHERE project_id = ?`, projectID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if s.cipher == nil {
		return "", errors.New("deploy key exists but no vault cipher is wired")
	}
	return s.cipher.Open(sealed)
}

// Deploy triggers a deployment with zero-downtime symlink swap, service
// restart, and a health check that gates the NEW release (with automatic
// rollback on failure).
//
// Fixes applied:
//   - LOG-9: release name includes a random suffix to avoid same-second collisions.
//   - LOG-7: triggeredBy uses the actual user ID (passed by the handler).
//   - v0.1.1: health check runs AFTER the swap + restart; failure rolls the
//     symlink back to the previous release.
func (s *Service) Deploy(projectID int64, triggeredBy, triggerIP string) (*Deployment, error) {
	return s.DeployCommit(projectID, triggeredBy, triggerIP, "")
}

// DeployCommit is Deploy with an optional commit hash recorded on the
// deployment row (used by the webhook, which knows the pushed commit).
// Runs SYNCHRONOUSLY (used by tests and the webhook worker).
func (s *Service) DeployCommit(projectID int64, triggeredBy, triggerIP, commit string) (*Deployment, error) {
	dep, p, err := s.startDeploymentRow(projectID, triggeredBy, triggerIP, commit)
	if err != nil {
		return nil, err
	}
	defer s.dropLog(dep.ID)
	return s.runDeployment(dep, p)
}

// dropLog forgets the in-memory log of a finished deployment; it has been
// saved on the deployment row by then.
func (s *Service) dropLog(depID int64) {
	s.logsMu.Lock()
	delete(s.logs, depID)
	s.logsMu.Unlock()
}

// StartDeploy begins a deployment IN THE BACKGROUND and returns the running
// deployment row immediately (v0.1.1: deploys no longer block the HTTP
// request for minutes of build time). The UI follows progress through the
// live step log (GET .../deployments/:deploymentId/log, and the
// notification-bus observer streaming each step) and sees the final status
// on the deployment row.
func (s *Service) StartDeploy(projectID int64, triggeredBy, triggerIP, commit string) (*Deployment, error) {
	dep, p, err := s.startDeploymentRow(projectID, triggeredBy, triggerIP, commit)
	if err != nil {
		return nil, err
	}
	go func() {
		defer s.dropLog(dep.ID)
		_, _ = s.runDeployment(dep, p)
	}()
	return dep, nil
}

// startDeploymentRow validates the request, loads the project and inserts
// the "running" deployment row.
func (s *Service) startDeploymentRow(projectID int64, triggeredBy, triggerIP, commit string) (*Deployment, *Project, error) {
	if commit != "" && !commitHashRegex.MatchString(commit) {
		return nil, nil, fmt.Errorf("invalid commit hash %q", commit)
	}
	p, err := s.Get(projectID)
	if err != nil {
		return nil, nil, err
	}
	if p == nil {
		return nil, nil, errors.New("project not found")
	}
	// LOG-9 fix: append a short random suffix to avoid same-second collisions.
	release := time.Now().UTC().Format("20060102-150405") + "-" + randHex(4)
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO deployments (project_id, release, commit_hash, status, started_at, triggered_by, trigger_ip, created_at)
                 VALUES (?, ?, ?, 'running', ?, ?, ?, ?)`,
		projectID, release, nilIfEmpty(commit), now, triggeredBy, triggerIP, now,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("insert deployment: %w", err)
	}
	depID, _ := res.LastInsertId()
	dep := &Deployment{ID: depID, ProjectID: projectID, Release: release, CommitHash: commit, Status: "running", StartedAt: now, TriggeredBy: triggeredBy, TriggerIP: triggerIP, CreatedAt: now}
	return dep, p, nil
}

// runDeployment executes the deploy pipeline: prepare secrets, build the
// release, swap the symlink, restart, health-check the NEW release, and roll
// back automatically on failure. Every step appends a progress line to the
// live log.
func (s *Service) runDeployment(dep *Deployment, p *Project) (*Deployment, error) {
	projectID := p.ID
	depID := dep.ID
	release := dep.Release
	log := func(format string, args ...any) {
		s.appendLog(depID, fmt.Sprintf(format, args...))
	}

	fail := func(stage, msg string) (*Deployment, error) {
		log("%s: %s", stage, msg)
		s.finishDeploymentLog(depID, "failed", "") // the reason is already the last log line
		dep.Status = "failed"
		s.notifyDeploy(p.Name, release, "failed", stage+": "+msg)
		return dep, fmt.Errorf("%s: %s", stage, msg)
	}

	log("deploy %s started (release %s, branch %s)", p.Name, release, p.Branch)

	// Prepare secrets for the wizard: .env content and (for SSH source
	// URLs) the private deploy key. Fail the deploy BEFORE touching the
	// server if the vault cannot unseal them.
	envContent, err := s.buildEnvFile(projectID)
	if err != nil {
		return fail("prepare env", err.Error())
	}
	p.envContent = envContent
	p.commit = dep.CommitHash
	if strings.HasPrefix(p.SourceURL, "ssh://") {
		keyPEM, err := s.loadDeployKeyPEM(projectID)
		if err != nil {
			return fail("load deploy key", err.Error())
		}
		if keyPEM == "" {
			return fail("load deploy key", "the source URL is SSH but this project has no deploy key; generate one first")
		}
		p.deployKeyPEM = keyPEM
	}

	// 1. Build the new release (the wizard streams progress via log).
	// v0.1.3: re-validate the stored start command at deploy time — rows
	// persisted before the Exec-prefix fix fail fast here instead of after
	// a full build at the agent's write-unit step.
	if err := validateStartCommand(p.StartCommand); err != nil {
		return fail("start command", err.Error())
	}
	wizard := s.getWizard(p.Runtime)
	if wizard == nil {
		return fail("wizard", fmt.Sprintf("no wizard for runtime %q", p.Runtime))
	}
	log("building release %s (runtime %s)", release, p.Runtime)
	stepLog := func(line string) { s.appendLog(depID, line) }
	if err := wizard.Run(p, release, stepLog); err != nil {
		return fail("build", err.Error())
	}
	log("build completed")

	previous := p.CurrentRelease

	// 2. Atomic symlink swap to the new release.
	log("swapping current -> releases/%s", release)
	if _, err := s.agent.SendCommand(p.ServerID, "file.symlink", map[string]any{
		"target": p.RootPath + "/releases/" + release,
		"link":   p.RootPath + "/current",
	}); err != nil {
		return fail("symlink swap", err.Error())
	}

	// rollBack restores the previous release after a failed restart or
	// health check, and describes the outcome for the failure message.
	rollBack := func(reason string) string {
		if previous == "" {
			return "no previous release to roll back to"
		}
		log("%s failed; rolling back to %s", reason, previous)
		if err := s.activateRelease(p, previous); err != nil {
			return "rollback failed: " + err.Error()
		}
		return "rolled back to " + previous
	}

	// 3. Restart the service (the unit runs from <root>/current).
	log("restarting gopilot-%s.service", p.Name)
	if err := s.restartService(p); err != nil {
		return fail("service restart ("+rollBack("service restart")+")", err.Error())
	}

	// 4. Health-check the NEW release. If it fails, roll the symlink
	//    back to the previous release and restart again.
	if p.Port != nil {
		log("health check (http://127.0.0.1:%d/healthz)", *p.Port)
	}
	if err := s.healthCheck(p); err != nil {
		return fail("health check ("+rollBack("health check")+")", err.Error())
	}

	_, _ = s.db.Exec(`UPDATE projects SET current_release = ?, status = 'running', updated_at = ? WHERE id = ?`, release, time.Now(), projectID)
	log("deploy %s succeeded (release %s)", p.Name, release)
	s.finishDeploymentLog(depID, "success", "")
	dep.Status = "success"
	s.notifyDeploy(p.Name, release, "success", "")
	return dep, nil
}

// notifyDeploy is a safe wrapper: if no notifier is wired (dev/test), this is
// a no-op. Never blocks the deploy pipeline.
func (s *Service) notifyDeploy(projectName, release, status, logTail string) {
	if s == nil || s.notify == nil {
		return
	}
	s.notify.NotifyDeployResult(projectName, release, status, logTail)
}

// Rollback rolls back to the previous successful release and health-checks
// the result. Because the units run from <root>/current, the symlink swap
// actually changes the running code.
func (s *Service) Rollback(projectID int64, triggeredBy string) (*Deployment, error) {
	p, err := s.Get(projectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("project not found")
	}
	prevRelease, err := s.previousRelease(projectID, p.CurrentRelease)
	if err != nil {
		return nil, err
	}
	if prevRelease == "" {
		return nil, errors.New("no previous release to roll back to")
	}
	if err := s.activateRelease(p, prevRelease); err != nil {
		return nil, fmt.Errorf("rollback: %w", err)
	}
	_, _ = s.db.Exec(`UPDATE projects SET current_release = ?, updated_at = ? WHERE id = ?`, prevRelease, time.Now(), projectID)
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO deployments (project_id, release, status, started_at, finished_at, triggered_by, created_at)
                 VALUES (?, ?, 'rolled_back', ?, ?, ?, ?)`,
		projectID, prevRelease, now, now, triggeredBy, now,
	)
	if err != nil {
		return nil, fmt.Errorf("record rollback: %w", err)
	}
	depID, _ := res.LastInsertId()
	dep := &Deployment{ID: depID, ProjectID: projectID, Release: prevRelease, Status: "rolled_back", StartedAt: now, TriggeredBy: triggeredBy, CreatedAt: now}
	// Health-check the restored release so the UI can report an honest
	// status instead of assuming the rollback worked.
	if err := s.healthCheck(p); err != nil {
		dep.Status = "rolled_back_unhealthy"
		s.finishDeployment(depID, "rolled_back_unhealthy", "health check failed after rollback: "+err.Error())
	} else {
		s.finishDeployment(depID, "rolled_back", "")
	}
	return dep, nil
}

// previousRelease finds the newest successful release that was deployed before
// the currently running one. Looking only at "not the current release" would
// make a second rollback jump forward to the release just rolled back from.
func (s *Service) previousRelease(projectID int64, current string) (string, error) {
	var prevRelease string
	err := s.db.QueryRow(
		`SELECT release FROM deployments
		 WHERE project_id = ? AND status = 'success' AND release != ?
		   AND id < COALESCE((SELECT MAX(id) FROM deployments
		                      WHERE project_id = ? AND release = ? AND status = 'success'), 9223372036854775807)
		 ORDER BY id DESC LIMIT 1`,
		projectID, current, projectID, current,
	).Scan(&prevRelease)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return prevRelease, err
}

// activateRelease points <root>/current at a release and restarts the service.
func (s *Service) activateRelease(p *Project, release string) error {
	if _, err := s.agent.SendCommand(p.ServerID, "file.symlink", map[string]any{
		"target": p.RootPath + "/releases/" + release,
		"link":   p.RootPath + "/current",
	}); err != nil {
		return fmt.Errorf("symlink: %w", err)
	}
	if err := s.restartService(p); err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	return nil
}

func (s *Service) restartService(p *Project) error {
	_, err := s.agent.SendCommand(p.ServerID, "systemd.restart", map[string]any{
		"unit": "gopilot-" + p.Name + ".service",
	})
	return err
}

// healthCheck waits for the app to answer on its port. The Agent reports an
// unhealthy app as {"ok": false} in a successful reply, so the reply itself
// must be inspected. The check is retried because an app needs a moment to
// start listening after a restart. A 404 counts as healthy: the app is up and
// simply has no /healthz route.
func (s *Service) healthCheck(p *Project) error {
	if p.Port == nil {
		return nil
	}
	var last error
	for attempt := 0; attempt < s.healthAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(s.healthInterval)
		}
		reply, err := s.agent.SendCommand(p.ServerID, "health.check", map[string]any{
			"url": fmt.Sprintf("http://127.0.0.1:%d/healthz", *p.Port),
		})
		if err != nil {
			return err
		}
		var res struct {
			OK     *bool  `json:"ok"`
			Status int    `json:"status"`
			Error  string `json:"error"`
		}
		if json.Unmarshal([]byte(reply), &res) != nil || res.OK == nil || *res.OK || res.Status == 404 {
			return nil
		}
		if res.Error != "" {
			last = errors.New(res.Error)
		} else {
			last = fmt.Errorf("the app answered with HTTP %d", res.Status)
		}
	}
	return last
}

func (s *Service) finishDeployment(id int64, status, logMsg string) {
	now := time.Now()
	_, _ = s.db.Exec(`UPDATE deployments SET status = ?, finished_at = ?, log_path = ? WHERE id = ?`, status, now, logMsg, id)
}

// finishDeploymentLog persists the full collected step log (live lines +
// the final status line) onto the deployments row.
func (s *Service) finishDeploymentLog(id int64, status, finalMsg string) {
	s.logsMu.Lock()
	lines := append([]string{}, s.logs[id]...)
	s.logsMu.Unlock()
	if finalMsg != "" {
		lines = append(lines, finalMsg)
	}
	now := time.Now()
	_, _ = s.db.Exec(`UPDATE deployments SET status = ?, finished_at = ?, log_path = ? WHERE id = ?`,
		status, now, strings.Join(lines, "\n"), id)
}

func (s *Service) ListDeployments(projectID int64) ([]Deployment, error) {
	rows, err := s.db.Query(
		`SELECT id, project_id, release, commit_hash, status, started_at, finished_at, log_path, triggered_by, trigger_ip, created_at FROM deployments WHERE project_id = ? ORDER BY started_at DESC`,
		projectID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		var d Deployment
		var commit, logPath, triggerIP sql.NullString
		var finishedAt sql.NullTime
		if err := rows.Scan(&d.ID, &d.ProjectID, &d.Release, &commit, &d.Status, &d.StartedAt, &finishedAt, &logPath, &d.TriggeredBy, &triggerIP, &d.CreatedAt); err != nil {
			return nil, err
		}
		d.CommitHash = commit.String
		d.LogPath = logPath.String
		d.TriggerIP = triggerIP.String
		if finishedAt.Valid {
			t := finishedAt.Time
			d.FinishedAt = &t
		}
		out = append(out, d)
	}
	return out, nil
}

func nilIfZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// randHex returns n random bytes as a lowercase hex string (2n chars).
// LOG-9 fix: used to generate a unique release suffix.
func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// Fallback to a timestamp-based suffix if CSPRNG fails.
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// SetWebhookSecret records a project's webhook-secret hash and enables the
// webhook. VAL-5/H-02 fix: the plaintext is NO LONGER written to the settings
// table in the clear — callers that have access to a vault must use
// SetWebhookSecretVaulted, which stores a vault-encrypted envelope
// ({"ct": b64, "n": b64, "wk": b64}) under the "webhook_secret_<id>" settings
// key instead. This variant exists for callers that only manage the hash
// (e.g. rotating the hash without a vault) and deliberately never persists
// the plaintext anywhere.
func (s *Service) SetWebhookSecret(projectID int64, secret string) error {
	now := time.Now()
	_, err := s.db.Exec(`UPDATE projects SET webhook_enabled = 1, webhook_secret_hash = ?, updated_at = ? WHERE id = ?`,
		hashForWebhookSecret(secret), now, projectID)
	return err
}

// SetWebhookSecretVaulted stores a project's webhook secret end-to-end:
//   - projects.webhook_secret_hash = SHA-256 hex of the plaintext,
//   - projects.webhook_enabled = 1,
//   - settings["webhook_secret_<id>"] = encJSON, the vault-encrypted envelope
//     produced by the caller (vault.Encrypt -> JSON {"ct": b64, "n": b64,
//     "wk": b64}, exactly like the TOTP encryptor adapter in
//     cmd/master/helpers.go). The plaintext is NEVER persisted.
//
// H-02 fix: the old SetWebhookSecret stored the raw plaintext in the settings
// table, contradicting the envelope-encrypted vault claim. The caller owns
// encryption so this package stays free of vault dependencies; the plaintext
// lives only in the caller's memory and in the response shown once.
func (s *Service) SetWebhookSecretVaulted(projectID int64, plaintext, encJSON string) error {
	if plaintext == "" {
		return errors.New("webhook secret is empty")
	}
	if encJSON == "" {
		return errors.New("vault envelope is empty")
	}
	if err := s.SetWebhookSecret(projectID, plaintext); err != nil {
		return err
	}
	now := time.Now()
	_, err := s.db.Exec(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, ?)`,
		webhookSecretSettingsKey(projectID), encJSON, now)
	return err
}

// WebhookSecretSettingsKey returns the settings-table key under which a
// project's vault-encrypted webhook secret envelope is stored.
func WebhookSecretSettingsKey(projectID int64) string {
	return webhookSecretSettingsKey(projectID)
}

func webhookSecretSettingsKey(projectID int64) string {
	return "webhook_secret_" + fmt.Sprintf("%d", projectID)
}

// hashForWebhookSecret returns a SHA-256 hex of the secret for verification.
func hashForWebhookSecret(s string) string {
	// Reuse the existing sha256 import path via the deploy package's own helper.
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// BranchMatches returns true if the pushed git ref (e.g. "refs/heads/main")
// matches the project's tracked branch. Auto-deploy only fires on a match —
// previously ANY push on ANY branch deployed.
func BranchMatches(ref, projectBranch string) bool {
	if projectBranch == "" {
		projectBranch = "main"
	}
	return ref == "refs/heads/"+projectBranch
}
