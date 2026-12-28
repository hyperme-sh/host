package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// portableAccess supplies numeric device groups without depending on image
// group names. Keep the image's unprivileged default for public model files.
// For private files use the mounted file's owner inside the workload jail,
// without granting the container any capabilities or changing the host mode.
func portableAccess(ref, model, backend string, devices ...string) []string {
	if _, official := llamaChannelTag(ref); !official || (backend != BackendHIPROCm && backend != BackendLlamaCppCPU && backend != BackendLlamaCppVulkan) {
		return nil
	}
	var args []string
	if model == "" {
		model = DefaultGGUFPath
	}
	if info, err := os.Stat(model); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0004 == 0 {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			args = append(args, fmt.Sprintf("--user=%d:%d", stat.Uid, stat.Gid))
		}
	}
	return append(args, deviceGroups(backend, devices)...)
}

func deviceGroups(backend string, devices []string) []string {
	var args, nodes []string
	switch backend {
	case BackendLlamaCppVulkan:
		for _, arg := range devices {
			if raw, ok := strings.CutPrefix(arg, "--device="); ok {
				path, _, _ := strings.Cut(raw, ":")
				nodes = append(nodes, path)
			}
		}
	case BackendHIPROCm:
		nodes, _ = filepath.Glob("/dev/dri/renderD*")
		nodes = append(nodes, kfdDevice)
	}
	seen := map[uint32]bool{}
	for _, path := range nodes {
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeCharDevice == 0 {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if ok && stat.Gid != 0 && !seen[stat.Gid] {
			args = append(args, fmt.Sprintf("--group-add=%d", stat.Gid))
			seen[stat.Gid] = true
		}
	}
	return args
}
