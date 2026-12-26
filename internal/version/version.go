package version

import (
	"runtime"

	"github.com/venuspcs/cybervault"
)


// BuildTarget is optionally set at build time (e.g. "linux-x86_64", "windows-x64").
var BuildTarget = ""

// AppName is the canonical product name.
const AppName = "CyberVault"

// Version returns the single-source-of-truth version embedded from /VERSION.
func Version() string {
	return cybervault.Version()
}

// Target returns the runtime OS/Arch label.
func Target() string {
	if BuildTarget != "" {
		return BuildTarget
	}
	return runtime.GOOS + "-" + runtime.GOARCH
}
