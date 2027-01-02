package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// CertificationEndpoint resolves only the exact temporary container on the
// isolated workload bridge. Internal networks may ignore Docker port publishing;
// the host can still reach their bridge address without adding workload egress.
func (n *NVIDIA) CertificationEndpoint(ctx context.Context, h *Handle) (string, error) {
	return certificationEndpoint(ctx, n.run, h)
}
func (h *HIP) CertificationEndpoint(ctx context.Context, handle *Handle) (string, error) {
	return certificationEndpoint(ctx, h.run, handle)
}

var containerImageID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// CertificationImageID reads the immutable image ID of the started container.
func (n *NVIDIA) CertificationImageID(ctx context.Context, handle *Handle) (string, error) {
	return certificationImageID(ctx, n.run, handle)
}

func (h *HIP) CertificationImageID(ctx context.Context, handle *Handle) (string, error) {
	return certificationImageID(ctx, h.run, handle)
}

// CertificationManifestDigest reports Docker's selected platform manifest.
// Older Docker daemons and classic image stores can omit the descriptor.
func (n *NVIDIA) CertificationManifestDigest(ctx context.Context, handle *Handle) string {
	return certificationManifestDigest(ctx, n.run, handle)
}

func (h *HIP) CertificationManifestDigest(ctx context.Context, handle *Handle) string {
	return certificationManifestDigest(ctx, h.run, handle)
}

func certificationManifestDigest(ctx context.Context, run DockerRunner, handle *Handle) string {
	if handle == nil || strings.TrimSpace(handle.ContainerID) == "" {
		return ""
	}
	out, err := run(ctx, "container", "inspect", "--format", "{{json .ImageManifestDescriptor}}", handle.ContainerID)
	var descriptor struct{ Digest string }
	if err != nil || json.Unmarshal(out, &descriptor) != nil || !containerImageID.MatchString(descriptor.Digest) {
		return ""
	}
	return descriptor.Digest
}

func certificationImageID(ctx context.Context, run DockerRunner, handle *Handle) (string, error) {
	if handle == nil || strings.TrimSpace(handle.ContainerID) == "" {
		return "", fmt.Errorf("missing certification container identity")
	}
	out, err := run(ctx, "container", "inspect", "--format", "{{.Image}}", handle.ContainerID)
	if err != nil {
		return "", fmt.Errorf("cannot inspect certification image identity: %w", err)
	}
	id := strings.TrimSpace(string(out))
	if !containerImageID.MatchString(id) {
		return "", fmt.Errorf("invalid certification image identity")
	}
	return id, nil
}

func certificationEndpoint(ctx context.Context, run DockerRunner, h *Handle) (string, error) {
	if h == nil || strings.TrimSpace(h.ContainerID) == "" {
		return "", fmt.Errorf("missing certification container identity")
	}
	out, err := run(ctx, "inspect", "--format", "{{json .}}", h.ContainerID)
	if err != nil {
		return "", fmt.Errorf("cannot inspect certification container")
	}
	var state struct {
		State           startupState
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress string }
		}
	}
	if json.Unmarshal(out, &state) != nil {
		return "", fmt.Errorf("cannot inspect certification container")
	}
	if reason := state.State.failure(h); reason != "" {
		return "", fmt.Errorf("%s", reason)
	}
	if !state.State.Running {
		return "", fmt.Errorf("certification container is not running")
	}
	networks := state.NetworkSettings.Networks
	endpoint, ok := networks[WorkloadNetworkName]
	if !ok || len(networks) != 1 {
		return "", fmt.Errorf("certification container must use only the isolated workload network")
	}
	addr, err := netip.ParseAddr(endpoint.IPAddress)
	if err != nil || !addr.Is4() || !addr.IsPrivate() {
		return "", fmt.Errorf("certification container has no private bridge address")
	}
	return "http://" + net.JoinHostPort(addr.String(), "8080") + "/v1/chat/completions", nil
}
