package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/hardware"
)

const rebootHoldFile = "reboot-hold.json"

type rebootHold struct {
	PendingBoot  string `json:"pending_boot"`
	VerifiedBoot string `json:"verified_boot,omitempty"`
}

func readRebootHold(path string) (rebootHold, error) {
	var hold rebootHold
	data, err := os.ReadFile(path)
	if err != nil {
		return hold, err
	}
	if err := json.Unmarshal(data, &hold); err != nil {
		return hold, err
	}
	if hold.PendingBoot == "" || hold.PendingBoot == hold.VerifiedBoot {
		return hold, errors.New("invalid reboot hold")
	}
	return hold, nil
}

func (a *Agent) rebootHealth() api.HostHealth {
	if a.cfg.StateDir == "" {
		return api.HostHealth{}
	}
	return observeReboot(a.cfg.StateDir, osMarker, kernelBoot)
}

func observeReboot(dir, marker, bootFile string) api.HostHealth {
	_, markerErr := os.Lstat(marker)
	path := filepath.Join(dir, rebootHoldFile)
	hold, err := readRebootHold(path)
	if os.IsNotExist(markerErr) && os.IsNotExist(err) {
		return api.HostHealth{}
	}
	data, bootErr := os.ReadFile(bootFile)
	boot := strings.TrimSpace(string(data))
	required := markerErr == nil
	ready := false
	if required && bootErr == nil && boot != "" && (os.IsNotExist(err) || (err == nil && hold.VerifiedBoot != "")) {
		// Remember the boot before reporting a hold. Retries on this boot
		// cannot replace an outstanding checkpoint.
		if err := writeJSON0600(path, rebootHold{PendingBoot: boot}); err != nil {
			return api.HostHealth{RebootRequired: &required, PostRebootReady: &ready}
		}
	}
	if os.IsNotExist(markerErr) && err == nil && bootErr == nil && boot != "" {
		ready = hold.VerifiedBoot == boot
	}
	return api.HostHealth{RebootRequired: &required, PostRebootReady: &ready}
}

// ConfirmPostRebootReadiness records clearance after the installer has
// verified the running installation and fresh Plane readiness.
func ConfirmPostRebootReadiness(dir, boot string) error {
	return confirmPostRebootReadiness(dir, boot, "/run/reboot-required")
}

func confirmPostRebootReadiness(dir, boot, marker string) error {
	path := filepath.Join(dir, rebootHoldFile)
	hold, err := readRebootHold(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		return errors.New("OS reboot requirement must be resolved before resume")
	}
	if boot == "" || boot == hold.PendingBoot {
		return errors.New("reboot hold requires a different verified boot")
	}
	hold.VerifiedBoot = boot
	return writeJSON0600(path, hold)
}

const osMarker = "/run/reboot-required"
const kernelBoot = "/proc/sys/kernel/random/boot_id"

func (a *Agent) managedHalo() bool {
	return a.cfg.ManagedDeviceID != "" && strings.HasPrefix(strings.ToLower(a.cfg.HostName), "halo")
}

// Re-read local facts instead of treating a previous heartbeat as proof of a boot.
func rebootStage(dir, marker, bootFile string) (string, string) {
	if _, err := os.Lstat(marker); err == nil {
		return "os_reboot_required", ""
	} else if !os.IsNotExist(err) {
		return "marker_unreadable", ""
	}
	hold, err := readRebootHold(filepath.Join(dir, rebootHoldFile))
	if os.IsNotExist(err) {
		return "checkpoint_missing", ""
	}
	if err != nil {
		return "checkpoint_invalid", ""
	}
	raw, err := os.ReadFile(bootFile)
	boot := strings.TrimSpace(string(raw))
	if err != nil || boot == "" {
		return "boot_unknown", ""
	}
	if boot == hold.PendingBoot {
		return "same_boot", boot
	}
	if hold.VerifiedBoot == boot {
		return "verified", boot
	}
	return "changed_boot", boot
}

func (a *Agent) managedRebootReason() string {
	if !a.managedHalo() {
		return ""
	}
	stage, _ := rebootStage(a.cfg.StateDir, osMarker, kernelBoot)
	if reason := a.rebootReason.Load(); stage == "changed_boot" && reason != nil {
		return *reason
	}
	return stage
}

func (a *Agent) nativeRebootAllowed() bool {
	if !a.managedHalo() {
		return true
	}
	switch a.managedRebootReason() {
	case "checkpoint_missing", "verified", "waiting_certification":
		return true
	}
	return false
}

func (a *Agent) verifyManagedReboot(ctx context.Context, reboot api.HostHealth, health *api.HostHealth, boot, environment string, hb api.HeartbeatResponse) {
	if !a.managedHalo() {
		return
	}
	reason := a.checkManagedReboot(reboot, health, boot, environment, hb, osMarker, kernelBoot, func() bool {
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		facts := hardware.Detect(probe).Facts
		return probe.Err() == nil && facts.Vulkan && facts.StrixHaloGTTFreeBytes > 0
	})
	a.rebootReason.Store(&reason)
}

func (a *Agent) checkManagedReboot(reboot api.HostHealth, health *api.HostHealth, boot, environment string, hb api.HeartbeatResponse, marker, bootFile string, runtimeReady func() bool) string {
	stage, current := rebootStage(a.cfg.StateDir, marker, bootFile)
	if stage != "changed_boot" {
		return stage
	}
	if !rebootHeld(reboot) || reboot.RebootRequired == nil || *reboot.RebootRequired || current != boot {
		return "waiting_heartbeat"
	}
	if a.cfg.Validate() != nil || !strings.EqualFold(a.state.DeviceID, a.cfg.ManagedDeviceID) || hb.DeviceID != a.state.DeviceID || environment == "" {
		return "profile_mismatch"
	}
	if age := time.Since(hb.AcceptedAt); age < 0 || age > 2*time.Minute {
		return "waiting_heartbeat"
	}
	if a.maintenanceHeld() {
		return "maintenance"
	}
	if health == nil || health.LeaseContainerCount == nil {
		return "occupancy_unknown"
	}
	if _, err := os.Lstat(filepath.Join(a.cfg.StateDir, leaseFile)); !os.IsNotExist(err) || *health.LeaseContainerCount != 0 || a.currentLease() != nil || a.pendingResult.Load() {
		return "work_pending"
	}
	if !runtimeReady() {
		return "runtime_unavailable"
	}
	if hb.EffectiveCertificationState() != api.PathBGreen || hb.NativeCertificationDue || !hb.RebootCertificationCurrent {
		return "waiting_certification"
	}
	if err := confirmPostRebootReadiness(a.cfg.StateDir, boot, marker); err != nil {
		return "checkpoint_write_failed"
	}
	return "verified"
}

// A verified boot needs no recovery. Only an actively selling profile
// may renew on it, and the checkpoint must remain untouched.
func (c Config) nativeHaloBootAllowed(marker, bootFile string) bool {
	stage, _ := rebootStage(c.StateDir, marker, bootFile)
	return stage == "changed_boot" || (stage == "verified" && (&Agent{cfg: c}).loadSell().SellState == api.SellSelling)
}

// ManagedHaloRecovery checks the live signing profile and occupancy again
// before planning, measurement and submission. It cannot release a hold.
func (c Config) ManagedHaloRecovery(ctx context.Context) (State, error) {
	var empty State
	if c.Validate() != nil || !c.syntheticLab() || (c.HostName != "halo395-1" && c.HostName != "halo495-1") {
		return empty, errors.New("managed TEST Halo required")
	}
	st, ok := readDeviceState(c.StateDir)
	if !ok || st.SyntheticTermsVersion != c.TestFixtureTerms || c.validateStateScope(st) != nil || st.DeviceID == "" {
		return empty, errors.New("managed profile mismatch")
	}
	if !c.nativeHaloBootAllowed(osMarker, kernelBoot) {
		return empty, errors.New("managed Halo boot or selling state prevents certification")
	}
	for _, name := range []string{leaseFile, "maintenance.json"} {
		if _, err := os.Lstat(filepath.Join(c.StateDir, name)); !os.IsNotExist(err) {
			return empty, errors.New("local hold or work pending")
		}
	}
	if n, ok := countRunningLeaseContainers(ctx); !ok || n != 0 {
		return empty, errors.New("idle runtime required")
	}
	return st, nil
}
