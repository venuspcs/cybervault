//go:build !windows

package vault

import (
	"fmt"
	"os"
	"syscall"
)

func dirKey(p string, info os.FileInfo) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
	}
	return p
}
