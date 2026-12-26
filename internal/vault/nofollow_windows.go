//go:build windows

package vault

// Windows has no O_NOFOLLOW; WriteFileSafe still refuses an existing symlink via Lstat.
const noFollowFlag = 0
