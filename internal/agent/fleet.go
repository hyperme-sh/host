package agent

import (
	"context"
	"errors"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
	"github.com/FyberLabs/hypermesh-host/internal/runtime"
)

const fleetRunner = "host-fleet-decode-v1"

type fleetInspector interface {
	CertificationImageID(context.Context, *runtime.Handle) (string, error)
}

func matchesFleetRuntime(job api.Job, observed string) bool {
	expected := job.Benchmark.Approval.RuntimeHash
	if expected != "" {
		return observed == expected
	}
	channel := job.Runtime == "nvidia" || metalAssignment(job) ||
		(job.Runtime == "vulkan" && job.Backend == runtime.BackendLlamaCppVulkan && job.ImageRef == runtime.VulkanTestImage)
	return channel && validFleetDigest(observed)
}

func validFleetDigest(observed string) bool {
	return len(observed) == 64 && strings.Trim(observed, "0123456789abcdef") == ""
}

func measureFleet(ctx context.Context, runner pathb.Runner, starter any, handle *runtime.Handle, job api.Job, hash string) pathb.Result {
	inspector, ok := starter.(fleetInspector)
	if !ok {
		return pathb.Result{Reason: "runtime_identity_unavailable"}
	}
	identity, err := inspector.CertificationImageID(ctx, handle)
	approval := job.Benchmark.Approval
	digest := strings.TrimPrefix(identity, "sha256:")
	if err != nil || identity != "sha256:"+digest || len(digest) != 64 || !matchesFleetRuntime(job, digest) {
		return pathb.Result{Reason: "runtime_identity_mismatch"}
	}
	if len(job.Benchmark.Artifact) > 0 && string(job.Benchmark.Artifact) != "null" {
		return pathb.Result{Reason: "unsupported_fleet_runner"}
	}
	if usesFleetAdapter(job) {
		ms, m, err := runner.FleetObservation(ctx, job)
		if err != nil {
			return pathb.Result{Reason: "unsupported_fleet_runner"}
		}
		local, supported := fleetExecution(job)
		if !supported || (m.Backend != local.Backend && m.Backend != job.Backend) {
			return pathb.Result{Reason: "fleet_backend_mismatch"}
		}
		// Bench reports the local runner name. Plane verifies the assignment name.
		m.Backend = job.Backend
		m.Revision, m.RuntimeHash, m.FileHash = job.Benchmark.Revision, digest, hash
		res := pathb.Result{Passed: true, Measured: true, ImageHash: hash, SampleMs: ms, Fleet: m}
		if approval.Task == "chat" {
			res.DecodeTokS = m.Rate
		}
		return res
	}
	ms, count, rate, err := runner.FleetDecode(ctx, job.SuiteID, approval.MinMS)
	if err != nil {
		return pathb.Result{Reason: "fleet_measurement_failed"}
	}
	observation := &api.FleetMeasurement{Revision: job.Benchmark.Revision, FileHash: hash, Runner: fleetRunner,
		RuntimeHash: digest, Backend: job.Backend, Metric: "tokens_per_second", Rate: rate, Samples: count, Passed: true}
	return pathb.Result{Passed: true, Measured: true, ImageHash: hash, SampleMs: ms, DecodeTokS: rate, Fleet: observation}
}

func fleetEligible(job api.Job, res pathb.Result) bool {
	if !job.ReviewedFleet() || job.Kind != api.KindCompactCert || !res.Passed || !res.Measured || !res.WorkloadVerified || res.Fleet == nil {
		return false
	}
	m, p := res.Fleet, job.Benchmark.Approval
	metric := map[string]string{"chat": "tokens_per_second", "speech": "audio_seconds_per_second", "vision": "frames_per_second", "embedding": "embeddings_per_second"}[p.Task]
	return job.EnvironmentHash != "" && job.EnvironmentHash == res.EnvironmentHash &&
		job.FileHash != "" && job.FileHash == res.MeasuredGGUFHash && m.FileHash == job.FileHash &&
		m.Revision != "" && m.Revision == job.Benchmark.Revision && m.Runner == p.Runner && matchesFleetRuntime(job, m.RuntimeHash) &&
		m.Backend == job.Backend && metric != "" && m.Metric == metric && m.Samples > 0 && !m.Stub && m.Passed &&
		m.Signature == "" && res.SampleMs > 0 && res.SampleMs >= p.MinMS && m.Rate >= p.MinRate && m.Rate > 0 &&
		!math.IsInf(m.Rate, 0) && (p.Task != "chat" || m.Rate == res.DecodeTokS)
}

func (a *Agent) relayFleet(ctx context.Context, job api.Job, res pathb.Result) error {
	if !fleetEligible(job, res) || job.DeviceID != a.state.DeviceID {
		return errors.New("unverified_fleet_measurement")
	}
	until, err := time.Parse(time.RFC3339Nano, job.Until)
	if err != nil || !until.After(a.clock()) {
		return errors.New("expired_fleet_assignment")
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	sample := *res.Fleet
	report := api.ScorecardReport{Measurement: &sample, CertificationJobID: job.JobID,
		DeviceID: job.DeviceID, CatalogID: job.CatalogID, EnvironmentHash: res.EnvironmentHash,
		ImageHash: res.MeasuredGGUFHash, Runtime: job.Runtime, PromptPack: job.SuiteID, ImageRef: job.ImageRef,
		SampleMs: res.SampleMs, DecodeTokS: res.DecodeTokS, ThermalC: res.ThermalC, Sustained: true}
	signature, err := a.client.VerifyFleet(ctx, job, report)
	if waitForVerifier(ctx, err) {
		signature, err = a.client.VerifyFleet(ctx, job, report)
	}
	if err != nil {
		return errors.New("fleet_verifier_rejected")
	}
	sample.Signature = signature
	err = a.client.PostScorecard(ctx, report)
	if retryFleetUpload(ctx, err) {
		// The verifier has already signed this exact immutable sample.
		err = a.client.PostScorecard(ctx, report)
	}
	if err != nil {
		return errors.New("fleet_scorecard_rejected")
	}
	return nil
}

func usesFleetAdapter(job api.Job) bool {
	return job.ReviewedFleet() && (job.Benchmark.Approval.Task != "chat" || job.Benchmark.Approval.Runner != fleetRunner)
}

func conflictingFleet(job api.Job) bool {
	return job.ReviewedFleet() && (job.Kind != api.KindCompactCert || job.MeasurementProtocol != "" || pathb.IsSustainedProtocol(job.SuiteID))
}

func waitForVerifier(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	delay := 250 * time.Millisecond
	var status *api.StatusError
	var network net.Error
	switch {
	case errors.As(err, &status):
		if status.StatusCode != 429 && status.StatusCode != 503 {
			return false
		}
		if status.HasRetryAfter {
			delay = status.RetryAfter
		}
	case errors.As(err, &network) && network.Timeout():
		// A response timeout can leave a live assignment.
	default:
		return false
	}
	// Never retry earlier than requested or beyond the assignment.
	if deadline, ok := ctx.Deadline(); delay < 0 || delay > 2*time.Second || (ok && time.Until(deadline) <= delay) {
		return false
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func retryFleetUpload(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var status *api.StatusError
	if errors.As(err, &status) {
		return status.StatusCode >= 500 && !status.HasRetryAfter
	}
	var network net.Error
	return errors.As(err, &network) && network.Timeout()
}

// fleetExecution maps Plane's fleet vocabulary only at the local runner boundary.
// The original job remains the identity used for verification and reporting.
func fleetExecution(job api.Job) (api.Job, bool) {
	if job.Kind != api.KindCompactCert || job.Benchmark == nil {
		return job, true
	}
	if raw := strings.TrimSpace(string(job.Benchmark.Artifact)); raw != "" && raw != "null" {
		// A GGUF runner cannot execute a compiled vendor bundle.
		return job, false
	}
	switch job.Backend {
	case "cpu":
		if job.Runtime != "cpu" {
			return job, false
		}
		job.Backend, job.Runtime = runtime.BackendLlamaCppCPU, "runc"
	case "rocm":
		if job.Runtime != "rocm" {
			return job, false
		}
		job.Backend, job.Runtime = runtime.BackendHIPROCm, "runc"
	case runtime.BackendLlamaCppVulkan:
		if job.Runtime != "vulkan" && job.Runtime != "runc" {
			return job, false
		}
		job.Runtime = "runc"
	case runtime.BackendCUDAJetson:
		return job, job.Runtime == "nvidia"
	default:
		return job, false
	}
	return job, true
}

// fleetFailureReason keeps local error details out of Plane job results.
func fleetFailureReason(reason string) string {
	switch reason {
	case "metal_trust_missing", "metal_pointer_unavailable", "metal_signature_rejected",
		"metal_checkpoint_unavailable", "metal_pin_mismatch", "metal_floor_failed", "metal_asset_failed":
		return reason
	case "metal_staging_failed", "metal_report_invalid", "metal_collector_failed",
		"metal_lease_blocked", "metal_input_drift", "metal_workload_failed",
		"backend_or_memory_unavailable", "model_identity_mismatch":
		return reason
	case "runtime_identity_unavailable", "runtime_identity_mismatch", "unsupported_fleet_runner",
		"fleet_measurement_failed", "expired_fleet_assignment", "fleet_backend_mismatch":
		return reason
	case "requested backend or available memory cannot fit the selected model":
		return "backend_or_memory_unavailable"
	case "certification model is missing; pull the pinned model first":
		return "model_missing"
	case "certification model hash mismatch", "certification model changed during execution":
		return "model_identity_mismatch"
	case "pinned certification requires a supported container runtime":
		return "unsupported_fleet_runner"
	case "runtime_oom", "runtime_device_unavailable", "runtime_driver_manifest_missing":
		return reason
	case "certification runtime start failed":
		return "runtime_start_failed"
	case "certification runtime not ready":
		return "runtime_not_ready"
	case "certification observation timed out":
		return "fleet_measurement_timeout"
	case "software changed during certification or differs from assigned environment", "certification environment is unknown or differs from assigned environment":
		return "environment_changed"
	default:
		if strings.HasPrefix(reason, "runtime_exit_") {
			code, err := strconv.ParseUint(strings.TrimPrefix(reason, "runtime_exit_"), 10, 8)
			if err == nil && reason == "runtime_exit_"+strconv.Itoa(int(code)) {
				return reason
			}
		}
		return "fleet_workload_failed"
	}
}
