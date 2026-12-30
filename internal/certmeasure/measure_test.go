package certmeasure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/hardware"
)

func fixture(t *testing.T) ([]string, dependencies, *bytes.Buffer, string) {
	t.Helper()
	dir := t.TempDir()
	model := filepath.Join(dir, "model.gguf")
	binary := filepath.Join(dir, "llama-bench")
	content := []byte("GGUFfixture")
	if err := os.WriteFile(model, content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, content, 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	pin := hex.EncodeToString(sum[:])
	artifacts := filepath.Join(dir, "evidence")
	args := []string{"--model-file", model, "--runtime-file", binary, "--model-sha256", pin, "--runtime-sha256", pin, "--backend", "cpu", "--state-dir", dir, "--artifact-dir", artifacts}
	profile := hardware.Profile{SystemID: "radxa-rock-5", Fingerprint: "stable", Backend: "cpu", ModelBudgetBytes: 1 << 30, Facts: hardware.Facts{AvailableBytes: 4 << 30}}
	deps := dependencies{inventory: func(context.Context) (string, *float64) { c := 62.5; return "sha256:inventory", &c }, detect: func(context.Context) hardware.Profile { return profile }, execute: func(ctx context.Context, path string, args []string) ([]byte, time.Duration, error) {
		raw, _ := json.Marshal([]map[string]any{{"model_filename": model, "n_prompt": 0, "n_gen": 32, "n_depth": 480, "n_gpu_layers": 0, "backends": "CPU", "devices": "none", "avg_ns": 1000000000, "samples_ns": []int{1000000000}}})
		return raw, 2 * time.Second, nil
	}}
	return args, deps, &bytes.Buffer{}, artifacts
}
func readReport(t *testing.T, out *bytes.Buffer) Report {
	t.Helper()
	b, err := os.ReadFile(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	if err = json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}
func TestMeasurementsNeedNoEnrollmentOrBaseline(t *testing.T) {
	args, deps, out, _ := fixture(t)
	var diagnostic bytes.Buffer
	if code := run(context.Background(), args, out, &diagnostic, deps); code != 0 {
		t.Fatalf("%d %s", code, diagnostic.String())
	}
	r := readReport(t, out)
	if r.SystemID != "" || r.MeasurementState != "passed" || len(r.Samples) != 3 || r.CertificationState != "not_evaluated" || r.PhysicalAcceptance {
		t.Fatalf("%+v", r)
	}
}
func TestMissingModelRetainsFailure(t *testing.T) {
	args, deps, out, _ := fixture(t)
	os.Remove(args[1])
	if run(context.Background(), args, out, &bytes.Buffer{}, deps) != 1 {
		t.Fatal("missing model passed")
	}
	r := readReport(t, out)
	if r.FailureCode != "model_unavailable_or_pin_mismatch" || r.MeasurementState != "failed" {
		t.Fatalf("%+v", r)
	}
}
func TestLeaseNeverInterrupted(t *testing.T) {
	args, deps, out, _ := fixture(t)
	state := args[11]
	if err := os.WriteFile(filepath.Join(state, "lease.json"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	deps.execute = func(context.Context, string, []string) ([]byte, time.Duration, error) {
		t.Fatal("ran with a lease")
		return nil, 0, nil
	}
	if run(context.Background(), args, out, &bytes.Buffer{}, deps) != 1 {
		t.Fatal("lease ignored")
	}
	if readReport(t, out).FailureCode != "active_lease" {
		t.Fatal(out.String())
	}
}
func TestPartialSamplesRetained(t *testing.T) {
	args, deps, out, _ := fixture(t)
	original := deps.execute
	calls := 0
	deps.execute = func(c context.Context, p string, a []string) ([]byte, time.Duration, error) {
		calls++
		if calls == 2 {
			return []byte("invalid"), time.Second, nil
		}
		return original(c, p, a)
	}
	if run(context.Background(), args, out, &bytes.Buffer{}, deps) != 1 {
		t.Fatal("invalid sample passed")
	}
	r := readReport(t, out)
	if len(r.Samples) != 1 || r.FailureCode != "invalid_measurement" {
		t.Fatalf("%+v", r)
	}
}
func TestBenchmarkMustMatchActualRequestedBackendAndContext(t *testing.T) {
	o := options{model: "/model", backend: "metal", context: 512, generated: 32}
	valid := map[string]any{"model_filename": "/model", "n_prompt": 0, "n_gen": 32, "n_depth": 480, "n_gpu_layers": 99, "backends": "Metal,BLAS", "devices": "MTL0", "avg_ns": 1e9, "samples_ns": []float64{1e9}}
	for _, key := range []string{"valid", "model_filename", "n_gen", "n_depth", "n_gpu_layers", "backends", "devices", "avg_ns", "samples_ns"} {
		t.Run(key, func(t *testing.T) {
			row := map[string]any{}
			for k, v := range valid {
				row[k] = v
			}
			if key != "valid" {
				delete(row, key)
			}
			raw, _ := json.Marshal([]any{row})
			_, err := decodeBatch(raw, o, 2*time.Second, 1)
			if (err == nil) != (key == "valid") {
				t.Fatalf("%s: %v", key, err)
			}
		})
	}
}
func TestInputMutationCannotPass(t *testing.T) {
	args, deps, out, _ := fixture(t)
	original := deps.execute
	deps.execute = func(c context.Context, p string, a []string) ([]byte, time.Duration, error) {
		raw, elapsed, err := original(c, p, a)
		os.WriteFile(args[1], []byte("changed"), 0600)
		return raw, elapsed, err
	}
	if run(context.Background(), args, out, &bytes.Buffer{}, deps) != 1 {
		t.Fatal("mutation passed")
	}
	if readReport(t, out).FailureCode != "input_or_hardware_drift" {
		t.Fatal(out.String())
	}
}

func TestMetalUpstreamAbbreviation(t *testing.T) {
	raw := []byte(`[{"model_filename":"/model","n_prompt":0,"n_gen":32,"n_depth":480,"n_gpu_layers":99,"backends":"MTL,BLAS","devices":"MTL0","avg_ns":1000000000,"samples_ns":[1000000000]}]`)
	if _, err := decodeBatch(raw, options{model: "/model", backend: "metal", context: 512, generated: 32}, 2*time.Second, 1); err != nil {
		t.Fatal(err)
	}
}

func TestRequestedCPUBudgetIgnoresDetectedAccelerator(t *testing.T) {
	for _, backend := range []string{"cuda", "hip", "vulkan"} {
		p := hardware.Profile{Backend: backend, ModelBudgetBytes: 0, Facts: hardware.Facts{AvailableBytes: 16 << 30, AcceleratorFreeBytes: 1 << 30}}
		if got := memoryBudget(p, "cpu"); got != 12<<30 {
			t.Fatalf("%s: %d", backend, got)
		}
	}
}
func TestBareRuntimeIsResolvedBeforeExecution(t *testing.T) {
	args, deps, out, _ := fixture(t)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(filepath.Dir(args[3])); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(cwd)
	absolute, err := filepath.EvalSymlinks(args[3])
	if err != nil {
		t.Fatal(err)
	}
	args[3] = "llama-bench"
	original := deps.execute
	deps.execute = func(c context.Context, p string, a []string) ([]byte, time.Duration, error) {
		if p != absolute || !filepath.IsAbs(p) {
			t.Fatalf("unpinned PATH lookup: %s", p)
		}
		return original(c, p, a)
	}
	if code := run(context.Background(), args, out, &bytes.Buffer{}, deps); code != 0 {
		t.Fatal(code)
	}
}
func TestDeviceSelectionRejectsWrongAccelerator(t *testing.T) {
	o := options{model: "/model", backend: "vulkan", context: 512, generated: 32}
	raw := []byte(`[{"model_filename":"/model","n_prompt":0,"n_gen":32,"n_depth":480,"n_gpu_layers":99,"devices":"CUDA0","backends":"CUDA,Vulkan","avg_ns":1000000000,"samples_ns":[1000000000]}]`)
	if _, err := decodeBatch(raw, o, 2*time.Second, 1); err == nil {
		t.Fatal("accepted CUDA under Vulkan label")
	}
	if !validDevice("metal", "MTL0") || validDevice("metal", "CUDA0") || validDevice("cuda", "CUDA0,Vulkan0") {
		t.Fatal("incorrect device binding")
	}
	args := batchArguments(o, 1)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-dev Vulkan0") {
		t.Fatal(joined)
	}
}

func TestMetalBenchRejectsMissingSignature(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "metal")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if verifyMetalBench(f, "not-signed") == nil {
		t.Fatal("accepted unsigned Metal runtime")
	}
}

func TestAutoDoesNotFallBackToCPU(t *testing.T) {
	for _, mode := range []string{"default", "auto"} {
		t.Run(mode, func(t *testing.T) {
			args, deps, out, _ := fixture(t)
			args = append(args[:8], args[10:]...)
			if mode == "auto" {
				args = append(args, "--backend", "auto")
			}
			deps.execute = func(context.Context, string, []string) ([]byte, time.Duration, error) {
				t.Fatal("unexpected CPU execution")
				return nil, 0, nil
			}
			if run(context.Background(), args, out, &bytes.Buffer{}, deps) != 1 {
				t.Fatal("automatic CPU measurement passed")
			}
			report := readReport(t, out)
			if report.FailureCode != "cpu_requires_explicit_backend" || len(report.Samples) != 0 || report.MeasurementState != "failed" {
				t.Fatalf("%+v", report)
			}
		})
	}
}

func TestSustainedNativeDecode(t *testing.T) {
	for _, load := range []time.Duration{2 * time.Second, 60 * time.Second, 90 * time.Second} {
		t.Run(load.String(), func(t *testing.T) { checkNativeBatch(t, load) })
	}
}

func TestBatchDeadlineAfterPrefill(t *testing.T) {
	durations := []time.Duration{800 * time.Millisecond, time.Second}
	if got := nextBatch(90*time.Second+1800*time.Millisecond, durations, 100*time.Second); got != 9 {
		t.Fatal(got)
	}
	if got := nextBatch(90*time.Second+1800*time.Millisecond, durations, 10*time.Minute); got != 120 {
		t.Fatal(got)
	}
}

func checkNativeBatch(t *testing.T, load time.Duration) {
	args, deps, out, _ := fixture(t)
	args = append(args, "--context-tokens", "16384")
	original := deps.execute
	calls := 0
	var decoded time.Duration
	deps.execute = func(ctx context.Context, path string, argv []string) ([]byte, time.Duration, error) {
		calls++
		raw, _, err := original(ctx, path, argv)
		if err != nil {
			t.Fatal(err)
		}
		reps, err := strconv.Atoi(argv[slices.Index(argv, "-r")+1])
		if err != nil {
			t.Fatal(err)
		}
		var rows []map[string]any
		if err = json.Unmarshal(raw, &rows); err != nil {
			t.Fatal(err)
		}
		// 32 tokens at 40 tokens/s with a long prefilled context.
		if argv[slices.Index(argv, "-d")+1] != "16352" {
			t.Fatal(argv)
		}
		rows[0]["n_depth"] = 16352
		times := make([]int64, reps)
		for i := range times {
			times[i] = 800000000
		}
		// Keep the batch mean unchanged, but distinguish the measured tail
		// from the priming repetitions in the final process.
		if decoded >= 600*time.Second && reps >= 3 {
			copy(times[reps-3:], []int64{400000000, 800000000, 1200000000})
		}
		decoded += time.Duration(reps) * 800 * time.Millisecond
		rows[0]["samples_ns"] = times
		rows[0]["avg_ns"] = 800000000
		raw, err = json.Marshal(rows)
		return raw, load + time.Duration(reps)*800*time.Millisecond, err
	}
	deps.hwmonRoot = t.TempDir()
	gpu := filepath.Join(deps.hwmonRoot, "hwmon7")
	if err := os.Mkdir(gpu, 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"name": "amdgpu\n", "temp1_input": "71250\n"} {
		if err := os.WriteFile(filepath.Join(gpu, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now().UTC()
	if run(context.Background(), append(args, "--sustained"), out, &bytes.Buffer{}, deps) != 0 {
		t.Fatal(out.String())
	}
	after := time.Now().UTC()
	r := readReport(t, out)
	if calls > 12 || r.WarmupDecodeMS < 600000 || r.WarmupRuns < 750 || len(r.Samples) != 3 || r.PhysicalAcceptance {
		t.Fatalf("calls=%d warmup=%d samples=%d", calls, r.WarmupDecodeMS, len(r.Samples))
	}
	for i, ms := range []int64{400, 800, 1200} {
		if r.Samples[i].ElapsedMS != ms || r.Samples[i].TokensPerSecond != 32/(float64(ms)/1000) {
			t.Fatalf("unexpected measured sample %d: %d ms, %g tokens/s", i, r.Samples[i].ElapsedMS, r.Samples[i].TokensPerSecond)
		}
	}
	rawReport, readErr := os.ReadFile(strings.TrimSpace(out.String()))
	if readErr != nil {
		t.Fatal(readErr)
	}
	var saved struct {
		SystemID  string `json:"system_id"`
		OS        string `json:"os"`
		Arch      string `json:"arch"`
		Started   string `json:"started_at"`
		Completed string `json:"completed_at"`
		Batches   []struct {
			GPU *float64 `json:"amdgpu_hwmon_max_c"`
		} `json:"batches"`
	}
	if err := json.Unmarshal(rawReport, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.SystemID != "radxa-rock-5" {
		t.Fatalf("unexpected system ID %q", saved.SystemID)
	}
	if saved.OS != runtime.GOOS || saved.Arch != runtime.GOARCH {
		t.Fatalf("saved platform %s/%s, want %s/%s", saved.OS, saved.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if saved.Started != r.StartedAt.UTC().Format(time.RFC3339Nano) ||
		saved.Completed != r.CompletedAt.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("expected UTC report timestamps ending in Z, got %q and %q", saved.Started, saved.Completed)
	}
	if r.StartedAt.Before(before) || r.CompletedAt.Before(r.StartedAt) || r.CompletedAt.After(after) {
		t.Fatalf("invalid saved run interval %v to %v", saved.Started, saved.Completed)
	}
	if len(saved.Batches) != calls {
		t.Fatalf("saved %d batches for %d calls", len(saved.Batches), calls)
	}
	for i, batch := range saved.Batches {
		if runtime.GOOS == "linux" {
			if batch.GPU == nil || *batch.GPU != 71.25 {
				t.Fatalf("batch %d missing expected AMD GPU reading", i)
			}
		} else if batch.GPU != nil {
			t.Fatalf("unexpected AMD GPU reading on %s", runtime.GOOS)
		}
	}
	last := r.Batches[len(r.Batches)-1]
	if last.Phase != "measured" || last.Repetitions < 100 || last.ThermalC == nil || *last.ThermalC != 62.5 {
		t.Fatal(last)
	}
}

func TestInvalidWarmupOutputRetained(t *testing.T) {
	args, deps, out, _ := fixture(t)
	deps.execute = func(context.Context, string, []string) ([]byte, time.Duration, error) {
		return []byte("broken"), time.Second, nil
	}
	if run(context.Background(), append(args, "--sustained"), out, &bytes.Buffer{}, deps) != 1 || readReport(t, out).FailureCode != "invalid_measurement" {
		t.Fatal(out.String())
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(strings.TrimSpace(out.String())), "warmup-0001.stdout"))
	if err != nil || string(raw) != "broken" {
		t.Fatal(err)
	}
}

func TestSustainedInterruptedBeforeSampling(t *testing.T) {
	args, deps, out, _ := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	original := deps.execute
	deps.execute = func(ctx context.Context, path string, argv []string) ([]byte, time.Duration, error) {
		cancel()
		return original(ctx, path, argv)
	}
	if run(ctx, append(args, "--sustained"), out, &bytes.Buffer{}, deps) != 1 {
		t.Fatal("cancelled warmup passed")
	}
	r := readReport(t, out)
	if len(r.Samples) != 0 || r.FailureCode != "interrupted" {
		t.Fatalf("%+v", r)
	}
}

func TestSustainedRejectsLeaseDuringBatch(t *testing.T) {
	args, deps, out, _ := fixture(t)
	original := deps.execute
	deps.execute = func(ctx context.Context, path string, argv []string) ([]byte, time.Duration, error) {
		if err := os.WriteFile(filepath.Join(args[11], "lease.json"), []byte("active"), 0600); err != nil {
			t.Fatal(err)
		}
		return original(ctx, path, argv)
	}
	if run(context.Background(), append(args, "--sustained"), out, &bytes.Buffer{}, deps) != 1 || readReport(t, out).FailureCode != "active_lease" {
		t.Fatal(out.String())
	}
}

func TestSlowSustainedBatchDeadline(t *testing.T) {
	args, deps, out, _ := fixture(t)
	original := deps.execute
	calls := 0
	deps.execute = func(ctx context.Context, path string, argv []string) ([]byte, time.Duration, error) {
		calls++
		reps, _ := strconv.Atoi(argv[slices.Index(argv, "-r")+1])
		elapsed := time.Duration(reps) * 200 * time.Second
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) < elapsed {
			t.Fatalf("insufficient budget for %d slow decodes", reps)
		}
		raw, _, _ := original(ctx, path, argv)
		var rows []map[string]any
		if err := json.Unmarshal(raw, &rows); err != nil {
			t.Fatal(err)
		}
		times := make([]int64, reps)
		for i := range times {
			times[i] = (200 * time.Second).Nanoseconds()
		}
		rows[0]["samples_ns"] = times
		rows[0]["avg_ns"] = times[0]
		raw, err := json.Marshal(rows)
		return raw, elapsed, err
	}
	if run(context.Background(), append(args, "--sustained"), out, &bytes.Buffer{}, deps) != 0 || calls != 4 {
		t.Fatal(calls, out.String())
	}
}

func TestBenchmarkSystem(t *testing.T) {
	for _, tc := range []struct{ model, want string }{
		{"Radxa ROCK 5 ITX+", "radxa-rock-5-itx-plus"},
		{"Radxa ROCK 5 ITX Plus", "radxa-rock-5-itx-plus"},
		{"Radxa ROCK 5 ITX", "radxa-rock-5-itx-plus"},
		{"Radxa ROCK 5 ITX Pro", "radxa-rock-5"},
		{"Radxa ROCK 5B+", "radxa-rock-5"},
	} {
		profile := hardware.Recommend(hardware.Facts{Model: tc.model, Arch: "arm64"})
		if profile.SystemID != "radxa-rock-5" || benchmarkSystem(profile) != tc.want {
			t.Fatalf("%s: family %q, benchmark %q", tc.model, profile.SystemID, benchmarkSystem(profile))
		}
	}
}
