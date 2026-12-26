package cybervault

import (
	"embed"
	"strings"
)

//go:embed VERSION
var rawVersion string

//go:embed web/*
var WebFS embed.FS

// Version returns the single-source-of-truth application version from /VERSION.
func Version() string {
	return strings.TrimSpace(rawVersion)
}
