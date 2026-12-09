package runtime

import (
	"context"
	"os"
	"os/exec"
	goruntime "runtime"
)

// SystemDockerCommand uses package and Docker Desktop locations for Host's
// privileged Docker queries. Neither the executable nor its helpers come
// from the caller's search path.
func SystemDockerCommand(ctx context.Context, args ...string) *exec.Cmd {
	binary := "/usr/bin/docker"
	if goruntime.GOOS == "darwin" {
		binary = "/usr/local/bin/docker"
		if _, err := exec.LookPath(binary); err != nil {
			binary = "/Applications/Docker.app/Contents/Resources/bin/docker"
		}
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), "PATH=/usr/bin:/usr/sbin:/bin:/sbin:/usr/local/bin")
	return cmd
}
