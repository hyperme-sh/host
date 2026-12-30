package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
	"github.com/FyberLabs/hypermesh-host/internal/runtime"
)

func TestFleetRelay(t *testing.T) {
	job := api.Job{Kind: api.KindCompactCert, JobID: "job", DeviceID: "box", FileHash: "sha256:" + strings.Repeat("a", 64), EnvironmentHash: "env", Backend: "cuda-jetson", Until: time.Now().Add(time.Minute).Format(time.RFC3339Nano),
		Benchmark: &api.FleetBenchmark{Revision: "revision", Approval: &api.FleetApproval{Runner: fleetRunner, RuntimeHash: strings.Repeat("f", 64), MinMS: 500, MinRate: 1, Task: "chat"}}}
	result := pathb.Result{Measured: true, Passed: true, WorkloadVerified: true, EnvironmentHash: "env", MeasuredGGUFHash: job.FileHash, SampleMs: 1000, DecodeTokS: 20,
		Fleet: &api.FleetMeasurement{FileHash: job.FileHash, Revision: "revision", Backend: job.Backend, Rate: 20, Metric: "tokens_per_second", Samples: 2, Passed: true, Runner: fleetRunner, RuntimeHash: job.Benchmark.Approval.RuntimeHash}}
	for _, mode := range []string{"pass", "refresh", "busy", "retry", "replay", "revision", "missing", "refused", "scorecard", "stub", "expired", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			calls := make(chan string, 10)
			signature := strings.Repeat("ab", 64)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls <- r.URL.Path
				if mode == "refresh" && len(calls) == 1 {
					if r.Header.Get("Authorization") != "Bearer hm_msi_stale" {
						t.Error("expected cached machine token")
					}
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if r.Header.Get("Authorization") != "Bearer hm_msi_fixture" {
					t.Error("unexpected credential")
				}
				switch r.URL.Path {
				case "/api/v1/oracles/fleet/verify":
					var request map[string]any
					if json.NewDecoder(r.Body).Decode(&request) != nil || request["job_id"] != "job" || request["purpose"] != "plane-fleet-benchmark-v1" {
						t.Error("incorrect binding")
					}
					if mode == "busy" || (mode == "retry" && len(calls) == 1) {
						w.Header().Set("Retry-After", "0")
						if mode == "busy" {
							w.WriteHeader(503)
						} else {
							w.WriteHeader(429)
						}
						return
					}
					if mode == "refused" {
						w.WriteHeader(403)
						return
					}
					reply := map[string]string{"job_id": "job", "revision_id": "revision", "algorithm": "Ed25519", "signature": signature}
					if mode == "replay" {
						reply["job_id"] = "different"
					}
					if mode == "revision" {
						reply["revision_id"] = "different"
					}
					if mode == "missing" {
						delete(reply, "signature")
					}
					_ = json.NewEncoder(w).Encode(reply)
				case api.PathScorecard:
					var report api.ScorecardReport
					if json.NewDecoder(r.Body).Decode(&report) != nil || report.Measurement == nil || report.Measurement.Signature != signature || !report.Sustained || report.ImageHash != job.FileHash {
						t.Error("wrong scorecard")
					}
					if mode == "scorecard" {
						w.WriteHeader(409)
					}
				default:
					t.Error("unexpected path")
				}
			}))
			defer server.Close()
			c := api.NewClient(server.URL, "tenant")
			c.DeviceID, c.DeviceSecret, c.HTTP = job.DeviceID, "fixture", server.Client()
			stale := mode == "refresh"
			c.InvalidateCredential = func(_ context.Context, token string) error {
				if !stale || token != "hm_msi_stale" {
					t.Error("unexpected invalidation")
				}
				stale = false
				return nil
			}
			c.Credential = func(context.Context) (string, error) {
				if stale {
					return "hm_msi_stale", nil
				}
				if mode == "legacy" {
					return c.DeviceSecret, nil
				}
				return "hm_msi_fixture", nil
			}
			a := Agent{client: c}
			a.state.DeviceID = job.DeviceID
			j, res := job, result
			sample := *res.Fleet
			res.Fleet = &sample
			if mode == "stub" {
				sample.Stub = true
			}
			if mode == "expired" {
				j.Until = time.Now().Add(-time.Minute).Format(time.RFC3339Nano)
			}
			err := a.relayFleet(context.Background(), j, res)
			if (err == nil) != (mode == "pass" || mode == "refresh" || mode == "retry") {
				t.Fatalf("relay error %v", err)
			}
			if mode == "busy" || mode == "refresh" || mode == "retry" {
				if len(calls) < 2 || <-calls != "/api/v1/oracles/fleet/verify" {
					t.Fatal("missing verifier retry")
				}
			}
			expected := 1
			if mode == "pass" || mode == "refresh" || mode == "retry" || mode == "scorecard" {
				expected = 2
			}
			if mode == "stub" || mode == "expired" || mode == "legacy" {
				expected = 0
			}
			if len(calls) != expected || expected > 0 && <-calls != "/api/v1/oracles/fleet/verify" || expected == 2 && <-calls != api.PathScorecard {
				t.Error("wrong relay sequence")
			}
			if sample.Signature != "" {
				t.Error("mutated original observation")
			}
		})
	}
}

func TestFleetProtocols(t *testing.T) {
	job := api.Job{Kind: api.KindCompactCert, SuiteID: pathb.SuiteThinV1, Benchmark: &api.FleetBenchmark{Approval: &api.FleetApproval{Runner: fleetRunner, Task: "chat"}}}
	if conflictingFleet(job) || usesFleetAdapter(job) {
		t.Fatal("expected native decode")
	}
	job.Benchmark.Approval.Task = "speech"
	if !usesFleetAdapter(job) {
		t.Fatal("speech requires adapter")
	}
	for _, p := range []string{pathb.SustainedDecodeProtocol, pathb.SustainedSeriesProtocol} {
		job.MeasurementProtocol = p
		if !conflictingFleet(job) {
			t.Fatal("mixed protocols")
		}
		a := Agent{}
		if got := a.runCertWorkload(context.Background(), job, nil); got.Passed || got.Reason != "conflicting_fleet_protocol" {
			t.Fatal(got.Reason)
		}
	}
	job.Benchmark = nil
	if conflictingFleet(job) {
		t.Fatal("legacy sustained certification blocked")
	}
}

func TestFleetRejectsTamperingAndFailedObservations(t *testing.T) {
	j := api.Job{Kind: api.KindCompactCert, EnvironmentHash: "env", FileHash: "file", Backend: "gpu",
		Benchmark: &api.FleetBenchmark{Revision: "v1", Approval: &api.FleetApproval{Runner: "runner", Task: "chat", RuntimeHash: "runtime", MinMS: 10, MinRate: 1}}}
	r := pathb.Result{Passed: true, Measured: true, WorkloadVerified: true, EnvironmentHash: "env", MeasuredGGUFHash: "file", SampleMs: 10, DecodeTokS: 2,
		Fleet: &api.FleetMeasurement{Passed: true, Samples: 2, Revision: "v1", FileHash: "file", Runner: "runner", RuntimeHash: "runtime", Backend: "gpu", Rate: 2, Metric: "tokens_per_second"}}
	if !fleetEligible(j, r) {
		t.Fatal("invalid fixture")
	}
	for _, change := range []func(*api.FleetMeasurement){
		func(m *api.FleetMeasurement) { m.Passed = false },
		func(m *api.FleetMeasurement) { m.Rate++ },
		func(m *api.FleetMeasurement) { m.RuntimeHash = "other" },
		func(m *api.FleetMeasurement) { m.Backend = "cpu" },
		func(m *api.FleetMeasurement) { m.FileHash = "other" },
		func(m *api.FleetMeasurement) { m.Signature = "replayed" },
	} {
		copy := r
		sample := *r.Fleet
		change(&sample)
		copy.Fleet = &sample
		if fleetEligible(j, copy) {
			t.Fatal("accepted changed observation")
		}
	}
}

func TestFleetRunnerNamesStayLocal(t *testing.T) {
	for _, tc := range []struct{ backend, engine, local, engineLocal string }{
		{"cpu", "cpu", "llama-cpp-cpu", "runc"},
		{"rocm", "rocm", "hip-rocm", "runc"},
		{"llama-cpp-vulkan", "vulkan", "llama-cpp-vulkan", "runc"},
		{"cuda-jetson", "nvidia", "cuda-jetson", "nvidia"},
	} {
		job := api.Job{Kind: api.KindCompactCert, Backend: tc.backend, Runtime: tc.engine, Benchmark: &api.FleetBenchmark{}}
		local, ok := fleetExecution(job)
		if !ok || local.Backend != tc.local || local.Runtime != tc.engineLocal || job.Backend != tc.backend || job.Runtime != tc.engine {
			t.Fatal(tc, local)
		}
		job.Benchmark.Artifact = json.RawMessage(`{"backend":"rkllm"}`)
		if _, ok := fleetExecution(job); ok {
			t.Fatal("compiled bundle routed to GGUF")
		}
	}
	for _, backend := range []string{"", "cpu", "metal", "rknn"} {
		job := api.Job{Kind: api.KindCompactCert, Backend: backend, Runtime: "rocm", Benchmark: &api.FleetBenchmark{}}
		if _, ok := fleetExecution(job); ok {
			t.Fatal("runtime mismatch allowed", backend)
		}
		job.Benchmark = nil
		if local, ok := fleetExecution(job); !ok || local.Backend != backend {
			t.Fatal("non-fleet job changed")
		}
	}
}

type observedImage string

func (id observedImage) CertificationImageID(context.Context, *runtime.Handle) (string, error) {
	return string(id), nil
}

func TestFleetAdapterBackendBinding(t *testing.T) {
	for _, tc := range []struct {
		assigned, observed string
		pass               bool
	}{
		{"rocm", "hip-rocm", true}, {"cpu", "llama-cpp-cpu", true}, {"rocm", "rocm", true},
		{"rocm", "llama-cpp-cpu", false}, {"cpu", "hip-rocm", false}, {"rocm", "metal", false},
	} {
		t.Run(tc.assigned+"/"+tc.observed, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"schema": "fleet-observation-v1", "run_id": "job", "sample_ms": 1000, "sustained": true, "samples": 2, "metric": "audio_seconds_per_second", "rate": 12, "runner_version": "r1", "backend": tc.observed, "passed": true, "stub": false})
			}))
			defer s.Close()
			runner := pathb.Runner{Endpoint: s.URL, VerifiedContainerEndpoint: s.URL, HTTP: s.Client()}
			digest := strings.Repeat("a", 64)
			job := api.Job{JobID: "job", Kind: api.KindCompactCert, Backend: tc.assigned, Runtime: tc.assigned, Benchmark: &api.FleetBenchmark{Revision: "v1", Approval: &api.FleetApproval{Runner: "r1", Task: "speech", RuntimeHash: digest}}}
			result := measureFleet(context.Background(), runner, observedImage("sha256:"+digest), nil, job, "model")
			if result.Passed != tc.pass || (tc.pass && (result.Fleet == nil || result.Fleet.Backend != tc.assigned || result.Fleet.Rate != 12)) || (!tc.pass && result.Reason != "fleet_backend_mismatch") {
				t.Fatalf("%+v", result)
			}
		})
	}
}

func TestFleetFailureReason(t *testing.T) {
	for reason, want := range map[string]string{
		"fleet_backend_mismatch":    "fleet_backend_mismatch",
		"runtime_identity_mismatch": "runtime_identity_mismatch",
		"requested backend or available memory cannot fit the selected model":        "backend_or_memory_unavailable",
		"certification model hash mismatch":                                          "model_identity_mismatch",
		"certification model changed during execution":                               "model_identity_mismatch",
		"certification runtime not ready":                                            "runtime_not_ready",
		"certification observation timed out":                                        "fleet_measurement_timeout",
		"software changed during certification or differs from assigned environment": "environment_changed",
		"runtime error reading /private/model.gguf":                                  "fleet_workload_failed",
		"": "fleet_workload_failed",
	} {
		if got := fleetFailureReason(reason); got != want {
			t.Errorf("%q got %q, want %q", reason, got, want)
		}
	}
}

func TestFleetRuntimeChannel(t *testing.T) {
	job := api.Job{Runtime: "nvidia", Benchmark: &api.FleetBenchmark{Approval: &api.FleetApproval{}}}
	for _, build := range []string{"a", "b"} {
		if !matchesFleetRuntime(job, strings.Repeat(build, 64)) {
			t.Fatal("expected measured channel build")
		}
	}
	if matchesFleetRuntime(job, "") || matchesFleetRuntime(job, strings.Repeat("x", 64)) {
		t.Fatal("invalid measurement")
	}
	job.Benchmark.Approval.RuntimeHash = strings.Repeat("b", 64)
	if matchesFleetRuntime(job, strings.Repeat("a", 64)) {
		t.Fatal("ignored pinned runtime")
	}
}

func TestFleetVulkanChannel(t *testing.T) {
	job := api.Job{Runtime: "vulkan", Backend: runtime.BackendLlamaCppVulkan, ImageRef: runtime.VulkanTestImage, Benchmark: &api.FleetBenchmark{Approval: &api.FleetApproval{}}}
	if !matchesFleetRuntime(job, strings.Repeat("a", 64)) {
		t.Fatal("channel rejected")
	}
	job.ImageRef = "ghcr.io/hyperme-sh/llama-runtime:latest"
	if matchesFleetRuntime(job, strings.Repeat("a", 64)) {
		t.Fatal("accepted wrong channel")
	}
}

func TestVerifierRetryBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	busy := &api.StatusError{StatusCode: 503, HasRetryAfter: true, RetryAfter: time.Second}
	if waitForVerifier(ctx, busy) || waitForVerifier(ctx, context.DeadlineExceeded) {
		t.Fatal("retry would exceed deadline")
	}
	busy.RetryAfter = 3 * time.Second
	if waitForVerifier(context.Background(), busy) || waitForVerifier(context.Background(), &api.StatusError{StatusCode: 500}) {
		t.Fatal("unexpected retry")
	}
	if !waitForVerifier(context.Background(), context.DeadlineExceeded) {
		t.Fatal("transport timeout should retry with live context")
	}
}
