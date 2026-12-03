package update

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// MacRecoveryConfig is provisioned by the signed installer independently of
// the registration's reviewed agent.env and LaunchDaemon files.
const MacRecoveryConfig = "/private/etc/hypermesh/recovery-watchdog.json"

func macUpdateTrust(path string) (string, []byte, []string) {
	if !protectedDarwinPath(path) {
		return "", nil, nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", nil, nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !rootOwned(info) {
		return "", nil, nil
	}
	const limit = 256 << 10
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	var trust struct {
		Channel      string
		Key          []byte
		Fingerprints []string
	}
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &trust) != nil ||
		(trust.Channel != ChannelTest && trust.Channel != ChannelProd) || len(trust.Key) == 0 {
		return "", nil, nil
	}
	fingerprints, err := ParseFingerprints(strings.Join(trust.Fingerprints, ","))
	if err != nil || len(fingerprints) == 0 {
		return "", nil, nil
	}
	return trust.Channel, trust.Key, fingerprints
}

// InstalledMacUpdateTrust returns the channel and signing trust installed
// for the standard macOS enrollment.
func InstalledMacUpdateTrust() (string, []byte, []string) {
	return macUpdateTrust(MacRecoveryConfig)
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
