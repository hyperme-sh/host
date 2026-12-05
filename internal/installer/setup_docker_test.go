package installer

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/hardware"
)

func TestPlanSetupChecksEffectiveDockerRuntime(t *testing.T) {
	for _, tc := range []struct {
		name, runtimes, blocker string
		halo                    bool
	}{
		{name: "Jetson NVIDIA", runtimes: `{"nvidia":{"path":"nvidia-container-runtime"}}`},
		{name: "Jetson wrong wrapper", runtimes: `{"nvidia":{"path":"runc"}}`, blocker: "must register nvidia-container-runtime"},
		{name: "Jetson unregistered", runtimes: `{"runc":{"path":"runc"}}`, blocker: "must register nvidia-container-runtime"},
		{name: "Halo runc", runtimes: `{"runc":{"path":"runc"}}`, halo: true},
		{name: "Halo missing runc", runtimes: `{"nvidia":{}}`, blocker: "must expose the runc runtime", halo: true},
		{name: "Halo inaccessible daemon", blocker: "cannot inspect the local Docker daemon", halo: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, source := setupFixture()
			if tc.halo {
				p.Hardware = hardware.Recommend(hardware.Facts{Arch: "amd64", Processor: "AMD Ryzen AI Max+ 395", Vulkan: true})
				r := &p.Resources.Resources
				r.SystemBytes, r.UMAAllocationBytes, r.UMARuntime.Backend = 128*GiB, 0, "vulkan"
				p.Resources.MemoryMode = haloMemoryMode
				p.Resources.Admission = CheckResources(*r)
			}
			base := source.Output
			source.Output = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == "/usr/bin/docker" {
					if !slices.Equal(args, []string{"--host=unix:///var/run/docker.sock", "info", "--format", "{{json .Runtimes}}"}) {
						t.Fatalf("unexpected Docker probe: %v", args)
					}
					if tc.runtimes == "" {
						return nil, os.ErrPermission
					}
					return []byte(tc.runtimes), nil
				}
				raw, err := base(ctx, name, args...)
				if tc.halo && name == "dpkg-query" {
					raw = append(raw, "mesa-vulkan-drivers:amd64\t26.0\tii \n"...)
				}
				return raw, err
			}
			plan := buildSetupPlan(context.Background(), p, "auto", "kernel", false, source)
			if plan.Reviewable != (tc.blocker == "") || !strings.Contains(strings.Join(plan.Blockers, "\n"), tc.blocker) {
				t.Fatalf("unexpected plan blockers: %v", plan.Blockers)
			}
			if len(plan.Packages) != 0 || len(plan.Changes) != 0 {
				t.Fatal("planning proposed changes to existing Docker or GPU packages")
			}
		})
	}
}

func TestPlanSetupJetsonDockerInstallGuards(t *testing.T) {
	for _, tc := range []struct{ name, blocker string }{
		{name: "clean install"},
		{name: "existing service", blocker: "unmanaged Docker service"},
		{name: "existing socket", blocker: "unmanaged Docker socket"},
		{name: "missing NVIDIA wrapper", blocker: "requires the vendor nvidia-container-runtime"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, source := setupFixture()
			if tc.name == "existing socket" {
				source.Lstat = func(string) (os.FileInfo, error) { return nil, nil }
			}
			if tc.name == "missing NVIDIA wrapper" {
				source.LookPath = func(string) (string, error) { return "", os.ErrNotExist }
			}
			base := source.Output
			source.Output = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				switch {
				case name == "systemctl" && args[0] == "show":
					if tc.name == "existing service" {
						return []byte("loaded\n"), nil
					}
					return []byte("not-found\n"), nil
				case name == "dpkg-query":
					raw, err := base(ctx, name, args...)
					return []byte(strings.ReplaceAll(string(raw), "docker.io\t26.0\tii \n", "")), err
				case name == "apt-cache" || name == "apt-get":
					if tc.blocker != "" {
						t.Fatalf("unsafe Docker install reached %s", name)
					}
					if name == "apt-cache" {
						return []byte("Candidate: 27.1\n"), nil
					}
					return []byte("Inst docker.io (27.1 Ubuntu [arm64])\nConf docker.io (27.1 Ubuntu [arm64])\n"), nil
				default:
					return base(ctx, name, args...)
				}
			}
			plan := buildSetupPlan(context.Background(), p, "auto", "kernel", false, source)
			if tc.blocker != "" {
				if plan.Reviewable || !strings.Contains(strings.Join(plan.Blockers, "\n"), tc.blocker) || len(plan.Packages) != 0 {
					t.Fatalf("unsafe plan: %+v", plan)
				}
				return
			}
			if !plan.Reviewable || !slices.Equal(plan.Packages, []PackageChange{{Name: "docker.io", To: "27.1"}}) ||
				!strings.Contains(strings.Join(plan.Pending, "\n"), "Register the installed NVIDIA container runtime") {
				t.Fatalf("missing reviewed Jetson Docker package or runtime follow-up: %+v", plan)
			}
		})
	}
}

func TestApplySetupDockerInstallResumesAfterRuntimeIsReady(t *testing.T) {
	f := newApplyFixture(t, false, false)
	delete(f.installed, "docker.io")
	base := f.deps.Source.Output
	registered := false
	f.deps.Source.Output = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "systemctl" && args[0] == "show":
			return []byte("not-found\n"), nil
		case name == "apt-cache":
			return []byte("Candidate: 27.1\n"), nil
		case name == "apt-get":
			return []byte("Inst docker.io (27.1 Ubuntu [arm64])\nConf docker.io (27.1 Ubuntu [arm64])\n"), nil
		case name == "/usr/bin/docker" && !registered:
			return []byte(`{"runc":{"path":"runc"}}`), nil
		default:
			return base(ctx, name, args...)
		}
	}
	plan := buildSetupPlan(context.Background(), f.plan.Preflight, "auto", f.plan.WireGuardMode, false, f.deps.Source)
	plan.ReadinessURL = f.plan.ReadinessURL
	plan.PlanSHA256 = setupPlanDigest(plan)
	if !plan.Reviewable {
		t.Fatal(plan.Blockers)
	}
	f.plan = plan
	f.journal.PlanSHA256 = plan.PlanSHA256
	f.deps.Run = func(_ context.Context, args []string) error {
		if args[0] != "apt-get" || !slices.Contains(args, "docker.io=27.1") {
			return fmt.Errorf("unexpected mutation: %v", args)
		}
		f.calls = append(f.calls, args[0])
		f.installed["docker.io"] = "27.1"
		return nil
	}
	for range 2 {
		if err := f.apply(); err == nil || !strings.Contains(err.Error(), "must register nvidia-container-runtime") || f.journal.State != "failed" || len(f.calls) != 1 {
			t.Fatalf("setup should wait for the live NVIDIA runtime after one package install: %+v calls=%v error=%v", f.journal, f.calls, err)
		}
	}
	registered = true
	if err := f.apply(); err != nil || len(f.calls) != 1 || f.journal.State != "complete" {
		t.Fatalf("setup could not resume without repeating the package install: %+v calls=%v error=%v", f.journal, f.calls, err)
	}
}
