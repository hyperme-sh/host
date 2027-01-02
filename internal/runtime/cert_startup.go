package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
)

// Report only typed Docker state for the exact temporary container.
// Deliberately ignore State.Error, which can include private paths.
type startupState struct {
	Running   bool
	Status    string
	OOMKilled bool
	ExitCode  int
}

func VulkanDeviceUnavailable(err error) bool { return errors.Is(err, errVulkanRenderNode) }

func (s startupState) failure(h *Handle) string {
	if s.Running {
		return ""
	}
	if s.OOMKilled {
		return "runtime_oom"
	}
	if s.Status != "exited" && s.Status != "dead" {
		return ""
	}
	// The Vulkan launcher reserves 78 for its RADV preflight.
	if h.Backend == BackendLlamaCppVulkan && s.ExitCode == 78 {
		return "runtime_driver_manifest_missing"
	}
	if s.ExitCode < 0 || s.ExitCode > 255 {
		return "certification container is not running"
	}
	return "runtime_exit_" + strconv.Itoa(s.ExitCode)
}

func (n *NVIDIA) CertificationFailure(ctx context.Context, h *Handle) string {
	return certificationFailure(ctx, n.run, h)
}
func (hip *HIP) CertificationFailure(ctx context.Context, h *Handle) string {
	return certificationFailure(ctx, hip.run, h)
}

func certificationFailure(ctx context.Context, run DockerRunner, h *Handle) string {
	if h == nil || h.ContainerID == "" {
		return ""
	}
	raw, err := run(ctx, "container", "inspect", "--format", "{{json .State}}", h.ContainerID)
	var state startupState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		return ""
	}
	return state.failure(h)
}
