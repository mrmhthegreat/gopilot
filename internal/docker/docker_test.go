package docker

import "testing"

// TestBuildRunArgs_AlwaysHasHardening verifies the hardening flags are always present.
func TestBuildRunArgs_AlwaysHasHardening(t *testing.T) {
	args, err := BuildRunArgs(RunArgs{
		Image: "nginx", ContainerName: "myapp", NetworkName: "mynet",
		PortHost: 8080, PortContainer: 80, MemLimit: "512m", CPULimit: "1.0",
		PIDLimit: 100, RestartPolicy: "unless-stopped", ReadOnlyRoot: true,
	})
	if err != nil {
		t.Fatalf("BuildRunArgs: %v", err)
	}
	// Verify all hardening flags are present.
	mustContain(t, args, "--cap-drop")
	mustContain(t, args, "ALL")
	mustContain(t, args, "--security-opt")
	mustContain(t, args, "no-new-privileges")
	mustContain(t, args, "--memory")
	mustContain(t, args, "512m")
	mustContain(t, args, "--cpus")
	mustContain(t, args, "--pids-limit")
	mustContain(t, args, "--restart")
	mustContain(t, args, "--read-only")
	// Port must be bound to 127.0.0.1.
	mustContain(t, args, "127.0.0.1:8080:80")
}

// TestBuildRunArgs_BindsLocalhostOnly verifies the port is always 127.0.0.1.
func TestBuildRunArgs_BindsLocalhostOnly(t *testing.T) {
	args, _ := BuildRunArgs(RunArgs{
		Image: "nginx", ContainerName: "app", NetworkName: "net",
		PortHost: 3000, PortContainer: 3000, MemLimit: "1g", CPULimit: "0.5",
	})
	for _, a := range args {
		if a == "3000:3000" {
			t.Fatal("port must be bound to 127.0.0.1, not 0.0.0.0")
		}
	}
	mustContain(t, args, "127.0.0.1:3000:3000")
}

// TestBuildRunArgs_RejectsInvalidImage verifies bad image names are rejected.
func TestBuildRunArgs_RejectsInvalidImage(t *testing.T) {
	for _, img := range []string{"", "UPPER", "evil;rm -rf"} {
		_, err := BuildRunArgs(RunArgs{Image: img, ContainerName: "c", NetworkName: "n", PortHost: 80, PortContainer: 80, MemLimit: "512m"})
		if err == nil {
			t.Errorf("image %q should be rejected", img)
		}
	}
}

// TestBuildRunArgs_RejectsInvalidPort verifies bad ports are rejected.
func TestBuildRunArgs_RejectsInvalidPort(t *testing.T) {
	for _, p := range []int{0, -1, 70000, 99999} {
		_, err := BuildRunArgs(RunArgs{Image: "nginx", ContainerName: "c", NetworkName: "n", PortHost: p, PortContainer: 80, MemLimit: "512m"})
		if err == nil {
			t.Errorf("port %d should be rejected", p)
		}
	}
}

// TestBuildRunArgs_WithDigest verifies digest pinning.
func TestBuildRunArgs_WithDigest(t *testing.T) {
	args, err := BuildRunArgs(RunArgs{
		Image: "nginx", Digest: "sha256:" + repeat("a", 64),
		ContainerName: "c", NetworkName: "n", PortHost: 80, PortContainer: 80, MemLimit: "512m",
	})
	if err != nil {
		t.Fatalf("BuildRunArgs: %v", err)
	}
	mustContain(t, args, "nginx@sha256:"+repeat("a", 64))
}

// TestValidateDigest verifies digest validation.
func TestValidateDigest(t *testing.T) {
	if err := ValidateDigest("sha256:" + repeat("a", 64)); err != nil {
		t.Errorf("valid digest rejected: %v", err)
	}
	if err := ValidateDigest("sha256:short"); err == nil {
		t.Error("short digest should be rejected")
	}
	if err := ValidateDigest("invalid"); err == nil {
		t.Error("non-sha256 digest should be rejected")
	}
}

func mustContain(t *testing.T, args []string, want string) {
	t.Helper()
	for _, a := range args {
		if a == want {
			return
		}
	}
	t.Errorf("args %v missing %q", args, want)
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}
