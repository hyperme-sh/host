//go:build linux

package installer

import (
	"context"
	"reflect"
	"testing"
)

func TestWireguardCommandsUseSystemPaths(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tool := range []struct{ path, want string }{
		{wireguardProbeTool("ip"), "/usr/sbin/ip"},
		{wireguardProbeTool("wg"), "/usr/bin/wg"},
		{wireguardProbeTool("ping"), "/usr/bin/ping"},
		{systemWireguardGo, "/usr/bin/wireguard-go"},
		{systemModprobe, "/usr/sbin/modprobe"},
	} {
		command := wireguardCommand(context.Background(), tool.path, "status")
		if command.Path != tool.want || !reflect.DeepEqual(command.Args, []string{tool.want, "status"}) {
			t.Errorf("expected %s, got path %q and args %q", tool.want, command.Path, command.Args)
		}
		if !reflect.DeepEqual(command.Env, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}) {
			t.Errorf("%s command has unexpected environment %q", tool.want, command.Env)
		}
	}
	if path := wireguardProbeTool("unlisted"); path != "" {
		t.Errorf("unlisted command resolves to %q", path)
	}
}
