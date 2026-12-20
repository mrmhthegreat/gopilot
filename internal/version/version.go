// Package version holds build information. The release workflow stamps these
// values at link time:
//
//	-X github.com/mrmhthegreat/gopilot/internal/version.Version=1.2.3
//	-X github.com/mrmhthegreat/gopilot/internal/version.Commit=<git sha>
package version

// Version is the release version ("dev" for local builds).
var Version = "dev"

// Commit is the git commit the binary was built from.
var Commit = "none"

// String returns a one-line description suitable for a --version flag.
func String() string {
	return Version + " (" + Commit + ")"
}
