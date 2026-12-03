package update

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
)

const (
	StandardAgentBinary = "/usr/local/bin/hypermesh-agent"
	StandardAgentState  = "/var/lib/hypermesh"
	MacAgentService     = "system/com.fyberlabs.hypermesh-agent"
)

type serviceRestart struct {
	program string
	args    []string
}

// InstalledAgentRestart binds a restart to the local installer-owned profile.
// A channel response cannot supply its commands, paths, or service identity.
func InstalledAgentRestart(binary, state, channel string) (func(context.Context) error, error) {
	command, err := installedAgentRestart(runtime.GOOS, binary, state, channel)
	if err != nil {
		return nil, err
	}
	return command.run, nil
}

func installedAgentRestart(platform, binary, state, channel string) (serviceRestart, error) {
	channel, err := ParseChannel(channel)
	if err != nil {
		return serviceRestart{}, err
	}
	binary, state = filepath.Clean(binary), filepath.Clean(state)
	switch platform {
	case "linux":
		var unit string
		switch {
		case binary == StandardAgentBinary && state == StandardAgentState:
			unit = AgentUnit
		case channel == ChannelTest && binary == "/etc/hypermesh-halo-test/hypermesh-agent" && state == "/var/lib/hypermesh-halo-test":
			unit = "hypermesh-halo-test-agent.service"
		case channel == ChannelTest && binary == "/etc/hypermesh-forum-test/hypermesh-agent" && state == "/var/lib/hypermesh-forum-test":
			unit = "hypermesh-forum-test-agent.service"
		}
		if unit != "" {
			return serviceRestart{"/usr/bin/systemctl", []string{"--no-block", "restart", unit}}, nil
		}
	case "darwin":
		// macOS provides /var as a system alias for /private/var.
		if binary == StandardAgentBinary && (state == StandardAgentState || state == "/private"+StandardAgentState) {
			return serviceRestart{"/bin/launchctl", []string{"kickstart", "-k", MacAgentService}}, nil
		}
	}
	return serviceRestart{}, fmt.Errorf("hypermesh update: no restart for the installed profile")
}

func (r serviceRestart) run(ctx context.Context) error {
	if err := exec.CommandContext(ctx, r.program, r.args...).Run(); err != nil {
		return fmt.Errorf("hypermesh update: restart %s: %w", r.args[len(r.args)-1], err)
	}
	return nil
}
