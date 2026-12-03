package update

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// VerifyInstalled uses the same root-managed GnuPG locations as the recovery
// LaunchDaemon. The root agent never executes GnuPG from Homebrew's PATH.
func VerifyInstalled(checksums, sig, pubkey []byte, allow []string) error {
	for _, candidate := range []string{"/usr/local/MacGPG2/bin/gpg", "/usr/bin/gpg"} {
		program, err := filepath.EvalSymlinks(candidate)
		if err == nil && protectedDarwinPath(candidate) && protectedDarwinPath(program) {
			return gpgVerify(program, checksums, sig, pubkey, allow)
		}
	}
	return fmt.Errorf("%w: root-managed GnuPG is unavailable", ErrRejected)
}

func protectedDarwinPath(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || !rootOwned(info) {
		return false
	}
	for dir := filepath.Dir(path); dir != "/"; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || !rootOwned(info) {
			return false
		}
	}
	return true
}

func rootOwned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0022 == 0
}
