//go:build !windows

package cmd

import (
	"os"
	"syscall"
)

func lockIdentity(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
