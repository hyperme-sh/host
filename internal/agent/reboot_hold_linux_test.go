package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/api"
)

func TestRebootHoldRequiresVerifiedChangedBoot(t *testing.T) {
	dir := t.TempDir()
	marker, boot := filepath.Join(dir, "required"), filepath.Join(dir, "boot")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(boot, "original-boot")
	if rebootHeld(observeReboot(dir, marker, boot)) {
		t.Fatal("unexpected hold before the OS marker")
	}
	write(marker, "")
	report := observeReboot(dir, marker, boot)
	raw, _ := json.Marshal(report)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil || fields["reboot_required"] != true || fields["post_reboot_ready"] != false {
		t.Fatalf("unexpected heartbeat fields: %s", raw)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := confirmPostRebootReadiness(dir, "original-boot", marker); err == nil {
		t.Fatal("cleared hold on the original boot")
	}
	write(boot, "new-boot")
	if !rebootHeld(observeReboot(dir, marker, boot)) {
		t.Fatal("cleared hold before readiness verification")
	}
	if err := confirmPostRebootReadiness(dir, "new-boot", marker); err != nil {
		t.Fatal(err)
	}
	report = observeReboot(dir, marker, boot)
	if rebootHeld(report) || report.PostRebootReady == nil || !*report.PostRebootReady {
		t.Fatal("verified reboot did not clear the hold")
	}
	write(marker, "")
	if !rebootHeld(observeReboot(dir, marker, boot)) {
		t.Fatal("a new OS reboot requirement did not reinstate the hold")
	}
}

func TestPendingRebootHoldBlocksLeaseStartBeforeRuntime(t *testing.T) {
	dir := t.TempDir()
	if err := writeJSON0600(filepath.Join(dir, rebootHoldFile), rebootHold{PendingBoot: "earlier-boot"}); err != nil {
		t.Fatal(err)
	}
	agent := &Agent{cfg: Config{StateDir: dir}}
	result := agent.leaseStart(context.Background(), api.Job{LeaseID: "new-lease"})
	if result.Passed || result.Reason != "reboot readiness required" {
		t.Fatalf("lease start was not held: %+v", result)
	}
}

func TestManagedRebootPrerequisites(t *testing.T) {
	for _, alias := range []string{"halo395-1", "halo495-1"} {
		t.Run(alias, func(t *testing.T) {
			dir := t.TempDir()
			marker, boot := filepath.Join(dir, "required"), filepath.Join(dir, "boot")
			write := func(path, value string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const id = "cbb164d9-6b66-4d2f-b302-b62fd354e263"
			a := &Agent{cfg: Config{StateDir: dir, ManagedDeviceID: id, HostName: alias, TenantID: id, ControlPlaneURL: "https://test.example", HeartbeatEvery: time.Minute, JobEvery: time.Minute, UpdateChannel: "test"}, state: State{DeviceID: id}}
			count := 0
			health := &api.HostHealth{LeaseContainerCount: &count}
			hb := api.HeartbeatResponse{DeviceID: id, AcceptedAt: time.Now(), PathBState: api.PathBGreen}
			runtimeOK := true
			check := func(want string) {
				t.Helper()
				report := observeReboot(dir, marker, boot)
				if got := a.checkManagedReboot(report, health, "new", "environment", hb, marker, boot, func() bool { return runtimeOK }); got != want {
					t.Fatalf("got %s want %s", got, want)
				}
			}
			write(boot, "old")
			check("checkpoint_missing")
			write(marker, "")
			check("os_reboot_required")
			if err := os.Remove(marker); err != nil {
				t.Fatal(err)
			}
			check("same_boot")
			write(boot, "new")
			count = 1
			check("work_pending")
			count = 0
			runtimeOK = false
			check("runtime_unavailable")
			runtimeOK = true
			check("waiting_certification")
			hb.RebootCertificationCurrent = true
			hb.AcceptedAt = time.Now().Add(-time.Hour)
			check("waiting_heartbeat")
			hb.AcceptedAt = time.Now()
			hb.NativeCertificationDue = true
			check("waiting_certification")
			hb.NativeCertificationDue = false
			hb.DeviceID = "another"
			check("profile_mismatch")
			hb.DeviceID = id
			if !rebootHeld(observeReboot(dir, marker, boot)) {
				t.Fatal("premature clearance")
			}
			check("verified")
			if err := a.saveSell(SellPosture{SellState: api.SellSelling}); err != nil {
				t.Fatal(err)
			}
			if !a.cfg.nativeHaloBootAllowed(marker, boot) {
				t.Fatal("verified selling Halo cannot renew after update")
			}
			write(marker, "")
			if a.cfg.nativeHaloBootAllowed(marker, boot) {
				t.Fatal("OS reboot marker ignored")
			}
			if err := os.Remove(marker); err != nil {
				t.Fatal(err)
			}
			if err := a.saveSell(SellPosture{SellState: api.SellPaused}); err != nil {
				t.Fatal(err)
			}
			if a.cfg.nativeHaloBootAllowed(marker, boot) {
				t.Fatal("paused Halo can renew")
			}
			next := observeReboot(dir, marker, boot)
			if next.PostRebootReady == nil || !*next.PostRebootReady || next.RebootRequired == nil || *next.RebootRequired {
				t.Fatal("missing explicit readiness on next heartbeat")
			}
			write(filepath.Join(dir, rebootHoldFile), "invalid")
			check("checkpoint_invalid")
			if a.cfg.nativeHaloBootAllowed(marker, boot) {
				t.Fatal("invalid checkpoint accepted")
			}
		})
	}
}

func TestNativeFailureReason(t *testing.T) {
	for message, want := range map[string]string{
		"automatic native planning failed":                          "planning_failed",
		"automatic native measurements or result submission failed": "measurement_or_submission_failed",
		"private detail": "native_preparation_failed",
	} {
		if got := nativeFailureReason(errors.New(message)); got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}
