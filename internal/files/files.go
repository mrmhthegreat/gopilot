// Package files implements the file manager .
//
// Upload, download, edit, delete — restricted to allowed base paths (path
// traversal protection). git pull, zip auto-extract, .env editor
// (vault-encrypted).
package files

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// AllowedBases are the base directories the file manager may operate within.
var AllowedBases = []string{"/var/www", "/etc/nginx/sites-available", "/etc/gopilot"}

// ValidatePath checks that a path resolves within one of the AllowedBases.
// This is the path-traversal protection (THREAT_MODEL section 10.6).
func ValidatePath(p string) error {
	if p == "" {
		return errors.New("path is required")
	}
	// Reject any .. component.
	cleaned := filepath.Clean(p)
	if strings.Contains(cleaned, "..") {
		return fmt.Errorf("path %q contains .. (traversal blocked)", p)
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return err
	}
	for _, base := range AllowedBases {
		if strings.HasPrefix(abs, base+string(filepath.Separator)) || abs == base {
			return nil
		}
	}
	return fmt.Errorf("path %q is outside allowed bases %v", abs, AllowedBases)
}

// SafeName validates a filename (no path separators, no control chars).
var safeNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,254}$`)

func ValidateName(name string) error {
	if !safeNameRegex.MatchString(name) {
		return fmt.Errorf("invalid filename %q", name)
	}
	return nil
}

// EnvVar validates an env var key.
var envKeyRegex = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)

func ValidateEnvKey(k string) error {
	if !envKeyRegex.MatchString(k) {
		return fmt.Errorf("invalid env key %q", k)
	}
	return nil
}

// CommandSender sends typed actions to the Agent.
type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

// Service manages files on a server via the Agent.
type Service struct {
	agent CommandSender
}

func NewService(agent CommandSender) *Service {
	return &Service{agent: agent}
}

// Read reads a file.
func (s *Service) Read(serverID int64, path string) (string, error) {
	if err := ValidatePath(path); err != nil {
		return "", err
	}
	return s.agent.SendCommand(serverID, "file.read", map[string]any{"path": path})
}

// Write writes a file.
func (s *Service) Write(serverID int64, path, content string) error {
	if err := ValidatePath(path); err != nil {
		return err
	}
	_, err := s.agent.SendCommand(serverID, "file.write", map[string]any{"path": path, "content": content})
	return err
}

// Delete deletes a file.
func (s *Service) Delete(serverID int64, path string) error {
	if err := ValidatePath(path); err != nil {
		return err
	}
	_, err := s.agent.SendCommand(serverID, "file.delete", map[string]any{"path": path, "confirm": "YES"})
	return err
}

// List lists a directory.
func (s *Service) List(serverID int64, path string) (string, error) {
	if err := ValidatePath(path); err != nil {
		return "", err
	}
	return s.agent.SendCommand(serverID, "file.list", map[string]any{"path": path})
}

// GitPull runs git pull in a directory.
func (s *Service) GitPull(serverID int64, path string) error {
	if err := ValidatePath(path); err != nil {
		return err
	}
	_, err := s.agent.SendCommand(serverID, "file.git-pull", map[string]any{"path": path})
	return err
}

// Mkdir creates a directory on the server.
func (s *Service) Mkdir(serverID int64, path string) error {
	if err := ValidatePath(path); err != nil {
		return err
	}
	_, err := s.agent.SendCommand(serverID, "file.mkdir", map[string]any{"path": path})
	return err
}

// Rename renames/moves a file or directory on the server.
func (s *Service) Rename(serverID int64, from, to string) error {
	if err := ValidatePath(from); err != nil {
		return err
	}
	if err := ValidatePath(to); err != nil {
		return err
	}
	_, err := s.agent.SendCommand(serverID, "file.rename", map[string]any{"from": from, "to": to})
	return err
}

// DownloadResult is a file.download response.
type DownloadResult struct {
	ContentB64 string `json:"content_b64"`
	Size       int    `json:"size"`
	Path       string `json:"path"`
}

// Download reads a file from the server (agent caps it at 8 MiB) and
// returns base64 content.
func (s *Service) Download(serverID int64, path string) (*DownloadResult, error) {
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	respJSON, err := s.agent.SendCommand(serverID, "file.download", map[string]any{"path": path})
	if err != nil {
		return nil, err
	}
	var res DownloadResult
	if err := json.Unmarshal([]byte(respJSON), &res); err != nil {
		return nil, fmt.Errorf("parse file.download response: %w", err)
	}
	return &res, nil
}

// Upload writes base64 content to a file on the server.
func (s *Service) Upload(serverID int64, path, contentB64 string) error {
	if err := ValidatePath(path); err != nil {
		return err
	}
	_, err := s.agent.SendCommand(serverID, "file.upload", map[string]any{"path": path, "content_b64": contentB64})
	return err
}

// Extract extracts a zip safely (zip-slip protected by the Agent).
func (s *Service) Extract(serverID int64, zipPath, dest string) error {
	if err := ValidatePath(zipPath); err != nil {
		return err
	}
	if err := ValidatePath(dest); err != nil {
		return err
	}
	_, err := s.agent.SendCommand(serverID, "file.extract", map[string]any{"zip_path": zipPath, "dest": dest})
	return err
}
