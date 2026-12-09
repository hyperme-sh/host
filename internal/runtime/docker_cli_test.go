package runtime

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSystemDockerCommandIgnoresPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cmd := SystemDockerCommand(context.Background(), "image", "inspect", "example/instance:current")
	if !filepath.IsAbs(cmd.Path) || filepath.Base(cmd.Path) != "docker" {
		t.Fatalf("Docker path is not absolute: %s", cmd.Path)
	}
	if !slices.Equal(cmd.Args[1:], []string{"image", "inspect", "example/instance:current"}) {
		t.Fatalf("Docker arguments changed: %v", cmd.Args)
	}
	for _, entry := range cmd.Environ() {
		if strings.HasPrefix(entry, "PATH=") && entry != "PATH=/usr/bin:/usr/sbin:/bin:/sbin:/usr/local/bin" {
			t.Fatalf("unexpected Docker helper PATH: %s", entry)
		}
	}
}
