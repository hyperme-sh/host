package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
)

func TestMetalAssignment(t *testing.T) {
	j := api.Job{Kind: api.KindCompactCert, Runtime: "metal", Backend: "metal", SuiteID: pathb.SuitePackV1, CertificationContextTokens: 16384,
		Benchmark: &api.FleetBenchmark{Approval: &api.FleetApproval{RuntimeHash: strings.Repeat("a", 64), Task: "chat", Runner: metalFleetRunner, MinMS: 60000}}}
	if !metalAssignment(j) {
		t.Fatal("reviewed native job rejected")
	}
	for _, mutate := range []func(*api.Job){
		func(j *api.Job) { j.Runtime = "cpu" }, func(j *api.Job) { j.Backend = "cpu" }, func(j *api.Job) { j.ImageRef = "container" },
		func(j *api.Job) { j.CertificationContextTokens = 0 }, func(j *api.Job) { j.SuiteID = pathb.SuiteThinV1 }, func(j *api.Job) { j.Benchmark = nil },
	} {
		bad := j
		mutate(&bad)
		if metalAssignment(bad) {
			t.Fatal("accepted incompatible assignment")
		}
	}
	j.Benchmark.Approval.RuntimeHash = ""
	if !metalAssignment(j) || !matchesFleetRuntime(j, strings.Repeat("b", 64)) {
		t.Fatal("channel approval rejected")
	}
	j.Benchmark.Approval.RuntimeHash = "bad"
	if metalAssignment(j) {
		t.Fatal("invalid pin")
	}
}

func TestStageMetalModelIsIndependentOfCache(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "model.gguf")
	if err := os.WriteFile(cache, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path, err := stageMetalModel(dir, cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "original" || filepath.Dir(path) != dir {
		t.Fatal("private snapshot changed", err)
	}
	if _, err := stageMetalModel(dir, cache); err == nil {
		t.Fatal("overwrote staged model")
	}
}

func TestMetalFailureRelay(t *testing.T) {
	for code, want := range map[string]string{
		"active_lease":                                    "metal_lease_blocked",
		"model_unavailable_or_pin_mismatch":               "model_identity_mismatch",
		"metal_runtime_signature_or_architecture_invalid": "runtime_identity_mismatch",
		"insufficient_observed_memory":                    "backend_or_memory_unavailable",
		"input_or_hardware_drift":                         "metal_input_drift",
		"workload_failed_or_timeout":                      "metal_workload_failed",
		"invalid_measurement":                             "metal_report_invalid",
		"private diagnostic":                              "metal_collector_failed",
		"":                                                "metal_collector_failed",
	} {
		if got := fleetFailureReason(metalFailure(code)); got != want {
			t.Errorf("code %q got %q, want %q", code, got, want)
		}
	}
}

func TestMetalAdmissionRelay(t *testing.T) {
	for _, category := range []string{"metal_trust_missing", "metal_pointer_unavailable", "metal_signature_rejected",
		"metal_checkpoint_unavailable", "metal_pin_mismatch", "metal_floor_failed", "metal_asset_failed"} {
		if fleetFailureReason(category) != category || fleetFailureReason(category+" private") != "fleet_workload_failed" {
			t.Fatalf("unexpected relay for %s", category)
		}
	}
}
