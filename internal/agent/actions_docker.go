package agent

// actions_docker.go: Docker management actions.
//
// The Agent talks to Docker via the `docker` CLI with exec.Command (never a
// shell). The docker.sock is never exposed to the web UI or containers.
// Ports are always bound to 127.0.0.1. Hardening flags are always present.

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// dockerRun runs a container with the provided argument array. The Master
// constructs the args via docker.BuildRunArgs (which always includes the
// hardening flags). The Agent re-validates them here — defense in depth:
// even if a compromised master (or a crafted request) ships extra flags,
// the isolation-removing ones are refused.
//
// DOCKER-ESCAPE fix (v0.1.1): the old check just verified that the args
// CONTAIN "--cap-drop" and "127.0.0.1:" anywhere — trivially satisfied by
// an attacker appending `--privileged -v /:/host --network host` on top.
// validateDockerRunArgs now walks the argument array and rejects:
//
//   - --privileged, --cap-add, --device
//   - --network/--net host|none|container:*
//   - --pid/--ipc host
//   - bind mounts (-v/--volume with a host path, --mount type=bind):
//     only NAMED volumes are allowed
//   - --user/-u 0 or root (the container must not run as root)
//   - --security-opt anything other than no-new-privileges
//   - --publish/-p values not bound to 127.0.0.1
//   - --cap-drop ALL must still be present
func (e *Executor) dockerRun(ctx context.Context, params map[string]any) (any, error) {
	argsAny, ok := params["args"].([]any)
	if !ok {
		return nil, fmt.Errorf("args is required (string array)")
	}
	args := make([]string, 0, len(argsAny))
	for _, a := range argsAny {
		s, ok := a.(string)
		if !ok {
			return nil, fmt.Errorf("args must be strings")
		}
		args = append(args, s)
	}
	if err := validateDockerRunArgs(args); err != nil {
		return nil, fmt.Errorf("docker.run rejected: %w", err)
	}
	out, err := runCommand(ctx, "docker", args...) // #nosec G204 -- args re-validated by validateDockerRunArgs (isolation-removing flags rejected)
	if err != nil {
		return nil, fmt.Errorf("docker run: %w", err)
	}
	return map[string]any{"output": out}, nil
}

// forbiddenDockerFlags are boolean/value flags that remove container
// isolation. --security-opt is NOT here: its value is checked by a dedicated
// case below (only no-new-privileges is allowed).
var forbiddenDockerFlags = map[string]bool{
	"--privileged": true,
	"--cap-add":    true,
	"--device":     true,
	"--pid":        true, // "--pid host"
	"--ipc":        true, // "--ipc host"
	"--user":       true,
	"-u":           true,
	"--tmpfs":      true,
	"--gpus":       true,
	"--workdir":    true, // harmless alone, but refuse unreviewed surface
}

// validateDockerRunArgs walks a docker run argument array and enforces the
// hardening policy. Returns the first violation found.
func validateDockerRunArgs(args []string) error {
	if len(args) < 2 || args[0] != "run" {
		return fmt.Errorf("args must start with \"run\"")
	}
	sawCapDropAll := false
	sawLoopbackPublish := false
	sawPublish := false

	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case forbiddenDockerFlags[a]:
			// --security-opt is special-cased below; reaching here means
			// it appeared twice, which is itself rejected.
			return fmt.Errorf("flag %q is not allowed in docker.run", a)

		case strings.HasPrefix(a, "--cap-drop"):
			if a == "--cap-drop" {
				if i+1 < len(args) && args[i+1] == "ALL" {
					sawCapDropAll = true
				}
			} else if a == "--cap-drop=ALL" {
				sawCapDropAll = true
			}

		case strings.HasPrefix(a, "--security-opt"):
			val := ""
			if a == "--security-opt" {
				if i+1 >= len(args) {
					return fmt.Errorf("--security-opt with no value")
				}
				i++
				val = args[i]
			} else {
				val = strings.TrimPrefix(a, "--security-opt=")
			}
			if val != "no-new-privileges" {
				return fmt.Errorf("security-opt %q not allowed (only no-new-privileges)", val)
			}

		case strings.HasPrefix(a, "--network") || strings.HasPrefix(a, "--net"):
			val := ""
			if a == "--network" || a == "--net" {
				if i+1 >= len(args) {
					return fmt.Errorf("--network with no value")
				}
				i++
				val = args[i]
			} else {
				val = strings.TrimPrefix(a, "--network=")
				val = strings.TrimPrefix(val, "--net=")
			}
			if strings.EqualFold(val, "host") || strings.EqualFold(val, "none") || strings.HasPrefix(val, "container:") {
				return fmt.Errorf("network %q not allowed (use a user-defined bridge network)", val)
			}

		case strings.HasPrefix(a, "--pid=") || strings.HasPrefix(a, "--ipc="):
			return fmt.Errorf("flag %q is not allowed in docker.run", a)

		case a == "-v" || a == "--volume":
			if i+1 >= len(args) {
				return fmt.Errorf("%s with no value", a)
			}
			i++
			spec := args[i]
			// [host:]container[:mode]. Named volumes have a single leading
			// token without "/"; a bind mount's host part starts with "/"
			// (or "."), or the whole spec may be an anonymous volume.
			parts := strings.Split(spec, ":")
			hostPart := ""
			if len(parts) >= 2 {
				hostPart = parts[0]
			}
			if strings.HasPrefix(hostPart, "/") || strings.HasPrefix(hostPart, ".") {
				return fmt.Errorf("bind mount %q not allowed (host directories must not be mounted into containers)", spec)
			}

		case strings.HasPrefix(a, "--mount"):
			val := ""
			if a == "--mount" {
				if i+1 >= len(args) {
					return fmt.Errorf("--mount with no value")
				}
				i++
				val = args[i]
			} else {
				val = strings.TrimPrefix(a, "--mount=")
			}
			if strings.Contains(val, "type=bind") {
				return fmt.Errorf("--mount type=bind not allowed")
			}

		case a == "-p" || a == "--publish" || strings.HasPrefix(a, "--publish="):
			val := ""
			if a == "-p" || a == "--publish" {
				if i+1 >= len(args) {
					return fmt.Errorf("%s with no value", a)
				}
				i++
				val = args[i]
			} else {
				val = strings.TrimPrefix(a, "--publish=")
			}
			sawPublish = true
			if !strings.HasPrefix(val, "127.0.0.1:") {
				return fmt.Errorf("publish %q not allowed: host ports must be bound to 127.0.0.1 (put nginx in front)", val)
			}
			sawLoopbackPublish = true
		}
	}

	if !sawCapDropAll {
		return fmt.Errorf("--cap-drop ALL is required (hardening)")
	}
	if sawPublish && !sawLoopbackPublish {
		// unreachable: any publish is checked to be loopback; kept for clarity
		return fmt.Errorf("published ports must bind 127.0.0.1")
	}
	return nil
}

// dockerStop stops a container.
func (e *Executor) dockerStop(ctx context.Context, params map[string]any) (any, error) {
	name := getString(params, "name")
	if !safeNameRegex.MatchString(name) {
		return nil, fmt.Errorf("invalid container name %q", name)
	}
	out, err := runCommand(ctx, "docker", "stop", name)
	if err != nil {
		return nil, fmt.Errorf("docker stop: %w", err)
	}
	return map[string]any{"output": out}, nil
}

// dockerRemove removes a container.
func (e *Executor) dockerRemove(ctx context.Context, params map[string]any) (any, error) {
	name := getString(params, "name")
	if !safeNameRegex.MatchString(name) {
		return nil, fmt.Errorf("invalid container name %q", name)
	}
	out, err := runCommand(ctx, "docker", "rm", "-f", name)
	if err != nil {
		return nil, fmt.Errorf("docker rm: %w", err)
	}
	return map[string]any{"output": out}, nil
}

// dockerPull pulls an image. If a digest is provided, pulls exactly that;
// otherwise pulls by tag and returns the resolved digest.
func (e *Executor) dockerPull(ctx context.Context, params map[string]any) (any, error) {
	image := getString(params, "image")
	digest := getString(params, "digest")
	if !imageRegex.MatchString(image) {
		return nil, fmt.Errorf("invalid image %q", image)
	}
	ref := image
	if digest != "" {
		ref = image + "@" + digest
	}
	out, err := runCommand(ctx, "docker", "pull", ref)
	if err != nil {
		return nil, fmt.Errorf("docker pull: %w", err)
	}
	// If no digest was provided, inspect to resolve it.
	if digest == "" {
		inspectOut, _ := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{index .RepoDigests 0}}", image).Output()
		digest = strings.TrimSpace(string(inspectOut))
	}
	return map[string]any{"output": out, "digest": digest}, nil
}

// dockerBuild builds an image from a Dockerfile.
func (e *Executor) dockerBuild(ctx context.Context, params map[string]any) (any, error) {
	contextPath := getString(params, "context_path")
	dockerfilePath := getString(params, "dockerfile_path")
	name := getString(params, "name")
	if err := validatePath(contextPath); err != nil {
		return nil, err
	}
	if !safeNameRegex.MatchString(name) {
		return nil, fmt.Errorf("invalid image name %q", name)
	}
	args := []string{"build", "-t", name}
	if dockerfilePath != "" {
		args = append(args, "-f", dockerfilePath)
	}
	args = append(args, contextPath)
	out, err := runCommand(ctx, "docker", args...)
	if err != nil {
		return nil, fmt.Errorf("docker build: %w", err)
	}
	return map[string]any{"output": out}, nil
}

// dockerLogin logs in to a registry using --password-stdin (never in args).
func (e *Executor) dockerLogin(ctx context.Context, params map[string]any) (any, error) {
	registry := getString(params, "registry")
	username := getString(params, "username")
	password := getString(params, "password_stdin")
	if username == "" || password == "" {
		return nil, fmt.Errorf("username and password_stdin are required")
	}
	cmd := exec.CommandContext(ctx, "docker", "login", "--username", username, "--password-stdin", registry)
	cmd.Stdin = strings.NewReader(password)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("docker login: %w: %s", err, string(out))
	}
	return map[string]any{"output": string(out)}, nil
}

// containsArg checks if an arg array contains a given prefix.
func containsArg(args []string, prefix string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) || a == prefix {
			return true
		}
	}
	return false
}
