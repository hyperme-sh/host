//go:build darwin

package installer

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/update"
)

func TestWatchdogMacRollsBackExpiredUpdateOnlyWhenIdle(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(root, "hypermesh-agent")
	backup := binary + ".pre-228"
	markerPath := filepath.Join(root, update.MarkerName)
	previous := []byte("previous signed agent")
	for path, contents := range map[string][]byte{binary: []byte("failed candidate"), backup: previous} {
		if err := os.WriteFile(path, contents, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "device.json"), []byte(`{"device_id":"fixture","device_secret":"fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := update.WriteMarker(markerPath, update.Marker{Binary: binary, Backup: backup, Build: 229, Deadline: now.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	loaded := "\tprogram = " + watchdogAgent + "\n\tstate = spawn scheduled\n"
	h := hostRecovery{
		profile: recoveryProfile{state: root, agent: binary}, config: watchdogConfig{Channel: "test", SHA256: digestSetupBytes(previous)},
		command: func(_ context.Context, executable string, args ...string) ([]byte, error) {
			switch {
			case executable == "/bin/launchctl" && slices.Equal(args, []string{"print", update.MacAgentService}):
				return []byte(loaded), nil
			case executable == "/bin/ps" && slices.Equal(args, []string{"-axo", "comm="}):
				return nil, nil
			default:
				t.Fatalf("unexpected service call %s %v", executable, args)
				return nil, nil
			}
		},
	}
	lease := filepath.Join(root, "lease.json")
	if err := os.WriteFile(lease, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if changed, err := h.rollbackExpiredMacUpdate(context.Background(), now); err != nil || changed {
		t.Fatal("rollback touched a leased profile", changed, err)
	}
	if err := os.Remove(lease); err != nil {
		t.Fatal(err)
	}
	if changed, err := h.rollbackExpiredMacUpdate(context.Background(), now); err != nil || !changed {
		t.Fatal("rollback did not restore the stopped profile", changed, err)
	}
	got, err := os.ReadFile(binary)
	if err != nil || !slices.Equal(got, previous) {
		t.Fatal("restored bytes differ", err)
	}
	if build, err := update.ReadBadBuild(filepath.Join(root, update.BadName)); err != nil || build != 229 {
		t.Fatal("failed build was not quarantined", build, err)
	}
	if marker, err := update.ReadMarker(markerPath); err != nil || marker != nil {
		t.Fatal("pending marker remains", marker, err)
	}
}
