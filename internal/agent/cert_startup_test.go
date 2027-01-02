package agent

import (
	"context"
	"testing"
	"time"
)

func TestBoundedStartupReasons(t *testing.T) {
	for input, want := range map[string]string{
		"runtime_exit_1":                  "runtime_exit_1",
		"runtime_exit_256":                "fleet_workload_failed",
		"runtime_exit_1 private":          "fleet_workload_failed",
		"runtime_device_unavailable":      "runtime_device_unavailable",
		"runtime_driver_manifest_missing": "runtime_driver_manifest_missing",
		"runtime_oom":                     "runtime_oom",
		"certification runtime not ready": "runtime_not_ready",
		"certification model is missing; pull the pinned model first": "model_missing",
	} {
		if got := fleetFailureReason(input); got != want {
			t.Fatalf("%s: %s", input, got)
		}
	}
}

func TestCertificationReadinessStopsOnExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	probes := 0
	probe := func(context.Context) bool { probes++; return false }
	if got := awaitCertification(ctx, probe, func(context.Context) string { return "runtime_exit_1" }); got != "runtime_exit_1" || probes != 1 {
		t.Fatal(got, probes)
	}
	if got := awaitCertification(ctx, func(context.Context) bool { return true }, nil); got != "" {
		t.Fatal(got)
	}
	expired, stop := context.WithTimeout(ctx, 0)
	defer stop()
	if got := awaitCertification(expired, probe, nil); got != "certification runtime not ready" {
		t.Fatal(got)
	}
}
