//go:build linux

package installer

import (
	"context"
	"os"
	"os/exec"
)

const (
	systemWireguardGo = "/usr/bin/wireguard-go"
	systemModprobe    = "/usr/sbin/modprobe"
	systemToolPath    = "/usr/sbin:/usr/bin:/sbin:/bin"
)

func wireguardProbeTool(name string) string {
	switch name {
	case "ip":
		return "/usr/sbin/ip"
	case "wg":
		return "/usr/bin/wg"
	case "ping":
		return "/usr/bin/ping"
	default:
		return ""
	}
}

func wireguardCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=" + systemToolPath}
	return cmd
}

func systemWireguardGoInstalled() bool {
	info, err := os.Stat(systemWireguardGo)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}
