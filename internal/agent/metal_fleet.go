package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
)

const metalFleetRunner = "host-fleet-metal-decode-v1"

func metalAssignment(j api.Job) bool {
	if !j.ReviewedFleet() || j.Kind != api.KindCompactCert || j.Backend != "metal" || j.Runtime != "metal" ||
		j.ImageRef != "" || j.SuiteID != pathb.SuitePackV1 || j.CertificationContextTokens < 512 || conflictingFleet(j) {
		return false
	}
	p := j.Benchmark.Approval
	return p.Runner == metalFleetRunner && p.Task == "chat" && (p.RuntimeHash == "" || validFleetDigest(p.RuntimeHash)) && p.MinMS > 0 && p.MinMS <= 3600000 &&
		(len(j.Benchmark.Artifact) == 0 || string(j.Benchmark.Artifact) == "null")
}

// Darwin registers the signed native collector. Other builds never route Metal to CPU.
var nativeFleetMeasure func(context.Context, api.Job, string, string) pathb.Result

// Snapshot the cache entry inside the private job directory. The collector
// verifies this copy against the assignment before invoking llama-bench.
func stageMetalModel(dir, model string) (string, error) {
	initial, err := os.Lstat(model)
	if err != nil || !initial.Mode().IsRegular() {
		return "", os.ErrInvalid
	}
	src, err := os.Open(model)
	if err != nil {
		return "", err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !os.SameFile(initial, info) {
		return "", os.ErrInvalid
	}
	path := filepath.Join(dir, "model.gguf")
	dst, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	_, copyErr := io.CopyN(dst, src, info.Size())
	closeErr := dst.Close()
	if copyErr != nil {
		return "", copyErr
	}
	return path, closeErr
}

// Keep collector diagnostics local. Only fixed categories reach Plane.
func metalFailure(code string) string {
    switch code {
    case "active_lease", "lease_state_unavailable":
        return "metal_lease_blocked"
    case "model_unavailable_or_pin_mismatch":
        return "model_identity_mismatch"
    case "runtime_unavailable_or_pin_mismatch", "metal_runtime_signature_or_architecture_invalid":
        return "runtime_identity_mismatch"
    case "insufficient_observed_memory", "unsupported_backend", "device_backend_mismatch":
        return "backend_or_memory_unavailable"
    case "input_drift", "input_or_hardware_drift":
        return "metal_input_drift"
    case "workload_failed_or_timeout":
        return "metal_workload_failed"
    case "invalid_measurement":
        return "metal_report_invalid"
    default:
        return "metal_collector_failed"
    }
}
