// Package docker implements Docker project management .
//
// Design (see docs/ARCHITECTURE.md and docs/THREAT_MODEL.md section 10.6):
//
//   - Extends the existing deploy projects with a Docker deploy mode.
//     Direct Go projects remain unchanged.
//   - Docker sources: (i) Upload Dockerfile, (ii) Build from GitHub repo,
//     (iii) Pull from Docker Hub image. Supports pinning by digest.
//   - Docker Hub credentials: vault-encrypted, shown once, login via
//     --password-stdin with a temporary DOCKER_CONFIG dir (never in args/logs).
//   - Each Docker project runs in its own container with hardening flags.
//   - docker.sock is NEVER exposed to the web, containers, or users.
//   - Optional Trivy scan.
//   - Rollback to previous image tag; cleanup of old images/containers.
package docker

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

type DockerProject struct {
	ID             int64  `json:"id"`
	ProjectID      int64  `json:"project_id"`
	Image          string `json:"image,omitempty"`
	ImageDigest    string `json:"image_digest,omitempty"`
	DockerfilePath string `json:"dockerfile_path,omitempty"`
	ContainerName  string `json:"container_name"`
	NetworkName    string `json:"network_name"`
	MemLimit       string `json:"mem_limit"`
	CPULimit       string `json:"cpu_limit"`
	PIDLimit       int    `json:"pid_limit"`
	RestartPolicy  string `json:"restart_policy"`
	HealthCheck    string `json:"health_check,omitempty"`
	ReadOnlyRoot   bool   `json:"read_only_root"`
}

type Settings struct {
	ID              int64  `json:"id"`
	ServerID        int64  `json:"server_id"`
	HubUsername     string `json:"hub_username"`
	HubTokenVaultID *int64 `json:"hub_token_vault_id,omitempty"`
}

var (
	imageRegex         = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*(:[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127})?$`)
	digestRegex        = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	containerNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	memLimitRegex      = regexp.MustCompile(`^\d+[kmg]$`)
	// networkNameRegex: user-defined bridge networks (and the default
	// "bridge"). "host" is rejected explicitly — it removes ALL container
	// isolation (shared network namespace = the container can bind any host
	// port and reach every localhost-only service).
	networkNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,30}$`)
)

// ValidateNetworkName accepts the default bridge or any user-defined network
// name, and rejects host/none/container:* (isolation-removing values).
func ValidateNetworkName(name string) error {
	if name == "" {
		return errors.New("network name is required (use the default \"bridge\" if unsure)")
	}
	if strings.EqualFold(name, "host") || strings.EqualFold(name, "none") || strings.HasPrefix(name, "container:") {
		return fmt.Errorf("network %q is not allowed (host/none/container networking removes isolation; use a user-defined bridge network)", name)
	}
	if !networkNameRegex.MatchString(name) {
		return fmt.Errorf("invalid network name %q", name)
	}
	return nil
}

func ValidateImage(image string) error {
	if image == "" {
		return errors.New("image is required")
	}
	if !imageRegex.MatchString(image) {
		return fmt.Errorf("invalid image %q", image)
	}
	return nil
}

func ValidateDigest(digest string) error {
	if digest == "" {
		return nil
	}
	if !digestRegex.MatchString(digest) {
		return fmt.Errorf("invalid digest %q", digest)
	}
	return nil
}

func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d", port)
	}
	return nil
}

func ValidateContainerName(name string) error {
	if !containerNameRegex.MatchString(name) {
		return fmt.Errorf("invalid container name %q", name)
	}
	return nil
}

func ValidateMemLimit(lim string) error {
	if !memLimitRegex.MatchString(strings.ToLower(lim)) {
		return fmt.Errorf("invalid memory limit %q", lim)
	}
	return nil
}

// RunArgs is the input to BuildRunArgs.
type RunArgs struct {
	Image         string
	Digest        string
	ContainerName string
	NetworkName   string
	PortHost      int
	PortContainer int
	MemLimit      string
	CPULimit      string
	PIDLimit      int
	RestartPolicy string
	ReadOnlyRoot  bool
	Env           map[string]string
}

// BuildRunArgs constructs the `docker run` argument array with ALL hardening
// flags always present. Ports are ALWAYS bound to 127.0.0.1.
func BuildRunArgs(a RunArgs) ([]string, error) {
	if err := ValidateImage(a.Image); err != nil {
		return nil, err
	}
	if err := ValidateContainerName(a.ContainerName); err != nil {
		return nil, err
	}
	if err := ValidatePort(a.PortHost); err != nil {
		return nil, err
	}
	if err := ValidatePort(a.PortContainer); err != nil {
		return nil, err
	}
	if err := ValidateMemLimit(a.MemLimit); err != nil {
		return nil, err
	}
	// NET fix: an unvalidated NetworkName let callers pass "host", which
	// shares the host network namespace and defeats the 127.0.0.1 binding
	// guarantee entirely (the container could bind 0.0.0.0:22 etc.).
	if err := ValidateNetworkName(a.NetworkName); err != nil {
		return nil, err
	}
	if a.PIDLimit < 1 {
		a.PIDLimit = 100
	}
	if a.RestartPolicy == "" {
		a.RestartPolicy = "unless-stopped"
	}
	imageRef := a.Image
	if a.Digest != "" {
		if err := ValidateDigest(a.Digest); err != nil {
			return nil, err
		}
		imageRef = a.Image + "@" + a.Digest
	}
	args := []string{
		"run", "-d",
		"--name", a.ContainerName,
		"--network", a.NetworkName,
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", a.PortHost, a.PortContainer),
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--memory", a.MemLimit,
		"--cpus", a.CPULimit,
		"--pids-limit", fmt.Sprintf("%d", a.PIDLimit),
		"--restart", a.RestartPolicy,
	}
	if a.ReadOnlyRoot {
		args = append(args, "--read-only")
	}
	for k, v := range a.Env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(args, imageRef)
	return args, nil
}

type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

type Service struct {
	db    *sql.DB
	agent CommandSender
}

func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

func (s *Service) CreateDockerProject(projectID int64, image, dockerfilePath, containerName, networkName string) (*DockerProject, error) {
	if err := ValidateContainerName(containerName); err != nil {
		return nil, err
	}
	if image == "" && dockerfilePath == "" {
		return nil, errors.New("either image or dockerfile_path is required")
	}
	if image != "" {
		if err := ValidateImage(image); err != nil {
			return nil, err
		}
	}
	dp := &DockerProject{
		ProjectID: projectID, Image: image, DockerfilePath: dockerfilePath,
		ContainerName: containerName, NetworkName: networkName,
		MemLimit: "512m", CPULimit: "1.0", PIDLimit: 100,
		RestartPolicy: "unless-stopped", ReadOnlyRoot: true,
	}
	_, err := s.db.Exec(
		`INSERT INTO docker_projects (project_id, image, dockerfile_path, container_name, network_name, mem_limit, cpu_limit, pid_limit, restart_policy, read_only_root, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		dp.ProjectID, dp.Image, dp.DockerfilePath, dp.ContainerName, dp.NetworkName,
		dp.MemLimit, dp.CPULimit, dp.PIDLimit, dp.RestartPolicy, dp.ReadOnlyRoot,
	)
	if err != nil {
		return nil, fmt.Errorf("insert docker_project: %w", err)
	}
	return dp, nil
}

func (s *Service) GetDockerProject(projectID int64) (*DockerProject, error) {
	var dp DockerProject
	var readOnly int
	err := s.db.QueryRow(
		`SELECT id, project_id, image, image_digest, dockerfile_path, container_name, network_name, mem_limit, cpu_limit, pid_limit, restart_policy, health_check, read_only_root FROM docker_projects WHERE project_id = ?`,
		projectID,
	).Scan(&dp.ID, &dp.ProjectID, &dp.Image, &dp.ImageDigest, &dp.DockerfilePath, &dp.ContainerName, &dp.NetworkName, &dp.MemLimit, &dp.CPULimit, &dp.PIDLimit, &dp.RestartPolicy, &dp.HealthCheck, &readOnly)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dp.ReadOnlyRoot = readOnly != 0
	return &dp, nil
}

func (s *Service) Pull(serverID int64, image, digest string) (string, error) {
	if err := ValidateImage(image); err != nil {
		return "", err
	}
	if digest != "" {
		if err := ValidateDigest(digest); err != nil {
			return "", err
		}
	}
	return s.agent.SendCommand(serverID, "docker.pull", map[string]any{"image": image, "digest": digest})
}

func (s *Service) Login(serverID int64, registry, username, password string) error {
	_, err := s.agent.SendCommand(serverID, "docker.login", map[string]any{
		"registry": registry, "username": username, "password_stdin": password,
	})
	return err
}

func (s *Service) Run(serverID int64, args RunArgs) error {
	argArray, err := BuildRunArgs(args)
	if err != nil {
		return err
	}
	_, err = s.agent.SendCommand(serverID, "docker.run", map[string]any{"args": argArray})
	return err
}

func (s *Service) Scan(serverID int64, image, digest string) (string, error) {
	return s.agent.SendCommand(serverID, "docker.scan", map[string]any{"image": image, "digest": digest})
}

func (s *Service) SaveSettings(serverID int64, hubUsername string, hubTokenVaultID *int64) error {
	_, err := s.db.Exec(
		`INSERT INTO docker_settings (server_id, hub_username, hub_token_vault_id, created_at, updated_at)
                 VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                 ON CONFLICT(server_id) DO UPDATE SET hub_username = excluded.hub_username, hub_token_vault_id = excluded.hub_token_vault_id, updated_at = CURRENT_TIMESTAMP`,
		serverID, hubUsername, hubTokenVaultID,
	)
	return err
}

func (s *Service) GetSettings(serverID int64) (*Settings, error) {
	var st Settings
	var hubTokenVaultID sql.NullInt64
	err := s.db.QueryRow(
		`SELECT id, server_id, hub_username, hub_token_vault_id FROM docker_settings WHERE server_id = ?`,
		serverID,
	).Scan(&st.ID, &st.ServerID, &st.HubUsername, &hubTokenVaultID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if hubTokenVaultID.Valid {
		id := hubTokenVaultID.Int64
		st.HubTokenVaultID = &id
	}
	return &st, nil
}
