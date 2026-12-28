//go:build linux || darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestResumeConfigurationExit(t *testing.T) {
	if os.Getenv("RESUME_CONFIG_CHILD") == "1" {
		os.Args = append([]string{os.Args[0]}, os.Args[3:]...)
		main()
		return
	}
	file := filepath.Join(t.TempDir(), "agent.env")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, override := range []bool{false, true} {
		args := []string{"-test.run=^TestResumeConfigurationExit$", "--"}
		if override {
			args = append(args, "--control-plane-url=https://api.test.hyperme.sh", "--update-channel=test")
		}
		args = append(args, "enroll", "--resume-test-profile")
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = []string{"RESUME_CONFIG_CHILD=1", "HYPERMESH_AGENT_ENV_FILE=" + file, "HYPERMESH_TEST_FIXTURE_TERMS=private-example", "HYPERMESH_ENROLL_TOKEN=private-example", "HYPERMESH_DEVICE_SECRET=private-example", "HYPERMESH_STATE_DIR="}
		out, err := cmd.CombinedOutput()
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 1 {
			t.Fatalf("expected exit 1, got %v", err)
		}
		text := string(out)
		if strings.Contains(text, "private-example") {
			t.Fatal("diagnostic leaked values")
		}
		for _, name := range []string{"TEST_FIXTURE_TERMS", "TENANT_ID", "MANAGED_DEVICE_ID", "HOST_NAME", "WG_IFACE", "STATE_DIR", "ENROLL_TOKEN", "DEVICE_SECRET"} {
			if !strings.Contains(text, "HYPERMESH_"+name) {
				t.Errorf("missing %s", name)
			}
		}
		for _, name := range []string{"UPDATE_CHANNEL", "CONTROL_PLANE_URL"} {
			if strings.Contains(text, "HYPERMESH_"+name) == override {
				t.Errorf("incorrect %s diagnostic with override=%v", name, override)
			}
		}
	}
}
