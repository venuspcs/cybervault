//go:build windows

package vault

import (
	"os"
	"strings"
)

func dirKey(p string, info os.FileInfo) string {
	return strings.ToLower(p)
}
