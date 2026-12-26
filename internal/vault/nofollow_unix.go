//go:build !windows

package vault

import "syscall"

const noFollowFlag = syscall.O_NOFOLLOW
