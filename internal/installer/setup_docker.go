package installer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/deploy"
)

func setupDockerRuntime(profile string) string {
	switch profile {
	case "ubuntu-jetson-cuda":
		return "nvidia"
	case "debian-amd-halo-vulkan", "ubuntu-amd-halo-vulkan":
		return "runc"
	default:
		return ""
	}
}

func (s setupSource) systemExecutable(name string) (string, error) {
	if s.LookPath != nil {
		return s.LookPath(name)
	}
	if filepath.IsAbs(name) {
		return exec.LookPath(name)
	}
	if name == filepath.Base(name) {
		for _, dir := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"} {
			if path, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
				return path, nil
			}
		}
	}
	return "", fmt.Errorf("system executable %q is unavailable", name)
}

func hasNVIDIAContainerRuntime(source setupSource) bool {
	path, err := source.systemExecutable("nvidia-container-runtime")
	return err == nil && path != ""
}

func dockerServiceAbsent(ctx context.Context, source setupSource) error {
	raw, err := source.output(ctx, "systemctl", "show", "docker.service", "-p", "LoadState", "--value")
	if err != nil || strings.TrimSpace(string(raw)) != "not-found" {
		return fmt.Errorf("cannot rule out an existing unmanaged Docker service")
	}
	stat := source.Lstat
	if stat == nil {
		stat = os.Lstat
	}
	if _, err := stat("/var/run/docker.sock"); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot rule out an existing unmanaged Docker socket at /var/run/docker.sock")
	}
	return nil
}

func requireSetupDockerRuntime(ctx context.Context, source setupSource, runtime string) error {
	if runtime == "" {
		return nil
	}
	docker := deploy.Source{
		LookPath: source.systemExecutable,
		Output:   source.dockerInfo,
	}
	reachable, configured := docker.DockerRuntime(ctx, runtime)
	if !reachable {
		return fmt.Errorf("cannot inspect the local Docker daemon for runtime %s. Check docker.service and use an operator with access to /var/run/docker.sock", runtime)
	}
	if configured {
		return nil
	}
	if runtime == "nvidia" {
		if !hasNVIDIAContainerRuntime(source) {
			return fmt.Errorf("Jetson requires the vendor nvidia-container-runtime executable. Restore it from the installed JetPack's supported packages")
		}
		return fmt.Errorf("the local Docker daemon must register nvidia-container-runtime as nvidia. Configure the JetPack-supported NVIDIA Container Toolkit before continuing")
	}
	return fmt.Errorf("the local Docker daemon must expose the runc runtime for AMD Halo. Repair the packaged Docker service before continuing")
}

func (s setupSource) dockerInfo(ctx context.Context, _ string, args ...string) ([]byte, error) {
	if s.Output != nil {
		return s.Output(ctx, "/usr/bin/docker", args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/docker", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/", "LC_ALL=C"}
	var output setupOutput
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
