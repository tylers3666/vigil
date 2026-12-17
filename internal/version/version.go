// Package version holds build information, set at link time with
//
//	-ldflags "-X github.com/tylers3666/vigil/internal/version.Version=v0.1.0"
package version

var (
	// Version is the release tag, or "dev" for local builds.
	Version = "dev"
	// Commit is the git commit the binary was built from.
	Commit = "none"
)

// String returns a human-readable version string.
func String() string { return Version + " (" + Commit + ")" }
