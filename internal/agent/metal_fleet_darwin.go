package agent

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/certmeasure"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
	"github.com/FyberLabs/hypermesh-host/internal/runtime"
)

func init() { nativeFleetMeasure = measureMetalFleet }

func measureMetalFleet(ctx context.Context, job api.Job, model, state string) pathb.Result {
	fail := pathb.Result{Reason: "metal_staging_failed"}
	// Always use a private job directory below the system root home.
	// Neither agent state nor environment selects the executable path.
	dir, err := os.MkdirTemp("/private/var/root", "fleet-metal-")
	if err != nil {
		return fail
	}
	defer os.RemoveAll(dir)
	p := job.Benchmark.Approval
	binary, observed, err := runtime.StageTestMetalBench(ctx, dir, state, p.RuntimeHash)
	if err != nil {
		return pathb.Result{Reason: "runtime_identity_unavailable"}
	}
	model, err = stageMetalModel(dir, model)
	if err != nil {
		return fail
	}
	args := []string{"--backend", "metal", "--runtime-file", binary, "--runtime-sha256", observed,
		"--model-file", model, "--model-sha256", strings.TrimPrefix(job.FileHash, "sha256:"), "--state-dir", state,
		"--context-tokens", strconv.Itoa(job.CertificationContextTokens), "--generated-tokens", "512", "--artifact-dir", dir}
	fail.Reason = "metal_report_invalid"
	var elapsed float64
	var count int
	var collector string
	// Discard one warmup and count only measured decode time, excluding model loads.
	warm := true
	for int(elapsed*1000) < p.MinMS || count < 2 {
		var out strings.Builder
		if ctx.Err() != nil {
            return pathb.Result{Reason: "certification observation timed out"}
        }
        exit := certmeasure.Run(ctx, args, &out, io.Discard)
        if out.Len() == 0 {
            return pathb.Result{Reason: "metal_collector_failed"}
        }
		raw, err := os.ReadFile(strings.TrimSpace(out.String()))
		var r certmeasure.Report
		if err != nil || json.Unmarshal(raw, &r) != nil {
            return fail
        }
        if exit != 0 {
            return pathb.Result{Reason: metalFailure(r.FailureCode)}
        }
        if r.FailureCode != "" || r.MeasurementState != "passed" || r.Backend != "metal" ||
			r.EnvironmentHash != job.EnvironmentHash || r.RuntimeSHA256 != observed || "sha256:"+r.ModelSHA256 != job.FileHash ||
			len(r.CollectorCommit) != 40 || len(r.Samples) != 3 || r.ContextTokens != job.CertificationContextTokens || r.GeneratedTokens != 512 {
			return fail
		}
		collector = r.CollectorCommit
		for _, s := range r.Samples {
			if warm {
				warm = false
				continue
			}
			if s.TokensPerSecond <= 0 {
				return fail
			}
			elapsed += float64(r.GeneratedTokens) / s.TokensPerSecond
			count++
		}
	}
	rate := float64(count*512) / elapsed
	m := &api.FleetMeasurement{FileHash: job.FileHash, Revision: job.Benchmark.Revision, Runner: metalFleetRunner, RuntimeHash: observed, Collector: &collector, Backend: "metal", Samples: count, Metric: "tokens_per_second", Rate: rate, Passed: true}
	return pathb.Result{Passed: true, Measured: true, ImageHash: job.FileHash, SampleMs: int(elapsed * 1000), DecodeTokS: rate, Fleet: m}
}
