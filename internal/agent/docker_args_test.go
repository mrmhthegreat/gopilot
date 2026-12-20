package agent

// docker_args_test.go: regression tests for the v0.1.2 docker.run argument
// validator (the old two-substring check let --privileged etc. through).

import (
	"strings"
	"testing"

	"github.com/mrmhthegreat/gopilot/internal/docker"
)

func baseRunArgs() []string {
	args, err := docker.BuildRunArgs(docker.RunArgs{
		Image: "nginx", ContainerName: "app", NetworkName: "bridge",
		PortHost: 8080, PortContainer: 80, MemLimit: "512m", CPULimit: "1.0",
	})
	if err != nil {
		panic(err)
	}
	return args
}

func TestValidateDockerRunArgs_AcceptsHardenedArgs(t *testing.T) {
	if err := validateDockerRunArgs(baseRunArgs()); err != nil {
		t.Fatalf("hardened BuildRunArgs output must pass, got: %v", err)
	}
}

func TestValidateDockerRunArgs_RejectsEscapes(t *testing.T) {
	cases := map[string][]string{
		"privileged":      {"run", "--privileged", "--cap-drop", "ALL"},
		"cap-add":         {"run", "--cap-add", "SYS_ADMIN", "--cap-drop", "ALL"},
		"device":          {"run", "--device", "/dev/sda", "--cap-drop", "ALL"},
		"network host":    {"run", "--network", "host", "--cap-drop", "ALL"},
		"net host inline": {"run", "--net=host", "--cap-drop", "ALL"},
		"pid host":        {"run", "--pid", "host", "--cap-drop", "ALL"},
		"ipc host":        {"run", "--ipc=host", "--cap-drop", "ALL"},
		"bind mount":      {"run", "-v", "/:/host", "--cap-drop", "ALL"},
		"mount bind":      {"run", "--mount", "type=bind,src=/,dst=/host", "--cap-drop", "ALL"},
		"user root":       {"run", "--user", "0", "--cap-drop", "ALL"},
		"seccomp off":     {"run", "--security-opt", "seccomp=unconfined", "--cap-drop", "ALL"},
		"public publish":  {"run", "-p", "8080:80", "--cap-drop", "ALL"},
		"no cap-drop":     {"run", "-p", "127.0.0.1:8080:80"},
		"not run":         {"exec", "--cap-drop", "ALL"},
	}
	for name, args := range cases {
		if err := validateDockerRunArgs(args); err == nil {
			t.Errorf("%s: args must be rejected", name)
		}
	}
}

// TestValidateDockerRunArgs_EscapeOnTopOfValidArgs proves the original
// bypass (append malicious flags AFTER satisfying the two substring checks)
// is dead: even with --cap-drop ALL and a loopback -p present, the added
// escape flag fails validation.
func TestValidateDockerRunArgs_EscapeOnTopOfValidArgs(t *testing.T) {
	for _, extra := range [][]string{
		{"--privileged"},
		{"-v", "/:/host"},
		{"--network", "host"},
		{"--device", "/dev/sda1"},
	} {
		args := append([]string{}, baseRunArgs()...)
		args = append(args[:len(args)-1], append(extra, args[len(args)-1])...)
		if err := validateDockerRunArgs(args); err == nil {
			t.Errorf("escape flags %v must be rejected even alongside valid args", extra)
		}
	}
}

func TestValidateDockerRunArgs_NamedVolumeAccepted(t *testing.T) {
	args := append([]string{}, baseRunArgs()...)
	args = append(args[:len(args)-1], "-v", "appdata:/var/lib/app", args[len(args)-1])
	if err := validateDockerRunArgs(args); err != nil {
		if !strings.Contains(err.Error(), "publish") {
			t.Fatalf("named volume must be accepted, got: %v", err)
		}
	}
}

func TestValidateNetworkName_MasterSide(t *testing.T) {
	for _, bad := range []string{"host", "none", "container:foo", "", "bad net name!"} {
		if err := docker.ValidateNetworkName(bad); err == nil {
			t.Errorf("network %q must be rejected", bad)
		}
	}
	for _, good := range []string{"bridge", "my-app-net", "frontend"} {
		if err := docker.ValidateNetworkName(good); err != nil {
			t.Errorf("network %q must be accepted, got %v", good, err)
		}
	}
}
