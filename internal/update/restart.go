package update

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/google/uuid"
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

// host-health publishes one UUID state directory per managed TEST enrollment.
func managedTestProfile(platform, binary, state, channel string) bool {
	if channel != ChannelTest || binary != "/usr/local/lib/host-health/hypermesh-agent-test" {
		return false
	}
	dir, slot := filepath.Dir(state), filepath.Base(state)
	if dir != "/var/lib/hypermesh-test" && !(platform == "darwin" && dir == "/private/var/lib/hypermesh-test") {
		return false
	}
	id, err := uuid.Parse(slot)
	return err == nil && id != uuid.Nil && id.String() == slot
}

func installedAgentRestart(platform, binary, state, channel string) (serviceRestart, error) {
	channel, err := ParseChannel(channel)
	if err != nil {
		return serviceRestart{}, err
	}
	binary, state = filepath.Clean(binary), filepath.Clean(state)
	managed := managedTestProfile(platform, binary, state, channel)
	switch platform {
	case "linux":
		var unit string
		switch {
		case managed:
			unit = "hypermesh-agent-test.service"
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
		if managed {
			return serviceRestart{"/bin/launchctl", []string{"kickstart", "-k", "system/com.fyberlabs.hypermesh-agent-test"}}, nil
		}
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
