//go:build linux || darwin

package agent

import (
	"os"
	"syscall"
	"unsafe"
)

func stdinIsTerminal() bool {
	return IsTermsTerminal(os.Stdin)
}

// IsTermsTerminal reports whether the installer can prompt on the input file.
func IsTermsTerminal(in *os.File) bool {
	var termios syscall.Termios
	_, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, in.Fd(), ioctlReadTermios, uintptr(unsafe.Pointer(&termios)), 0, 0, 0)
	return errno == 0
}
