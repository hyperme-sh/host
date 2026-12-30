// Package certmeasure collects model measurements independently of enrollment,
// class baselines and certificate issuance. It never changes host eligibility.
package certmeasure

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/buildinfo"
	"github.com/FyberLabs/hypermesh-host/internal/hardware"
	"github.com/FyberLabs/hypermesh-host/internal/telem"
)

type Sample struct {
	CapturedAt      time.Time       `json:"captured_at"`
	ElapsedMS       int64           `json:"elapsed_ms"`
	TokensPerSecond float64         `json:"tokens_per_second"`
	Raw             json.RawMessage `json:"raw"`
}
type BatchReading struct {
	AMDGPUMaxC  *float64 `json:"amdgpu_hwmon_max_c,omitempty"`
	Phase       string   `json:"phase"`
	Repetitions int      `json:"repetitions"`
	ElapsedMS   int64    `json:"elapsed_ms"`
	ThermalC    *float64 `json:"thermal_c,omitempty"`
}
type Report struct {
	Batches            []BatchReading `json:"batches,omitempty"`
	CollectorCommit    string         `json:"collector_commit"`
	Device             string         `json:"device,omitempty"`
	RuntimeImage       string         `json:"runtime_image,omitempty"`
	EnvironmentHash    string         `json:"environment_hash"`
	Schema             string         `json:"schema"`
	RunID              string         `json:"run_id"`
	StartedAt          time.Time      `json:"started_at"`
	CompletedAt        time.Time      `json:"completed_at,omitempty"`
	OS                 string         `json:"os"`
	Arch               string         `json:"arch"`
	SystemID           string         `json:"system_id,omitempty"`
	Hardware           string         `json:"hardware_fingerprint"`
	Backend            string         `json:"backend"`
	ModelSHA256        string         `json:"model_sha256"`
	RuntimeSHA256      string         `json:"runtime_sha256"`
	ContextTokens      int            `json:"context_tokens"`
	GeneratedTokens    int            `json:"generated_tokens"`
	WarmupDecodeMS     int64          `json:"warmup_decode_ms,omitempty"`
	WarmupRuns         int            `json:"warmup_runs,omitempty"`
	Samples            []Sample       `json:"samples"`
	MeasurementState   string         `json:"measurement_state"`
	FailureCode        string         `json:"failure_code,omitempty"`
	CertificationState string         `json:"certification_state"`
	PhysicalAcceptance bool           `json:"physical_acceptance"`
}

// Bench distinguishes boards that share the same Host release family.
func benchmarkSystem(profile hardware.Profile) string {
	if profile.SystemID == "radxa-rock-5" {
		model := strings.ToLower(strings.Join(strings.Fields(profile.Facts.Model), " "))
		switch model {
		// ITX and ITX+ share a device-tree model. This selects benchmark candidates only.
		case "radxa rock 5 itx", "radxa rock 5 itx+", "radxa rock 5 itx plus":
			return "radxa-rock-5-itx-plus"
		}
	}
	return profile.SystemID
}

type options struct {
	model, binary, modelPin, runtimePin, backend, dir, state, image, device string
	samples, context, generated                                             int
	timeout                                                                 time.Duration
}
type dependencies struct {
	hwmonRoot string
	inventory func(context.Context) (string, *float64)
	detect    func(context.Context) hardware.Profile
	execute   func(context.Context, string, []string) ([]byte, time.Duration, error)
}

// Run retains a report even when inputs are missing or a sample fails. No
// network credential or trusted reference is needed to collect local evidence.
func Run(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	return run(ctx, args, out, diagnostic, dependencies{hwmonRoot: "/sys/class/hwmon", inventory: func(ctx context.Context) (string, *float64) {
		snapshot, err := telem.Default().Collect(ctx)
		if err != nil {
			return "", nil
		}
		return snapshot.EnvironmentHash, snapshot.ThermalC
	}, detect: hardware.Detect, execute: execute})
}
func run(ctx context.Context, args []string, out, diagnostic io.Writer, d dependencies) int {
	var o options
	var sustained bool
	f := flag.NewFlagSet("measure-certification", flag.ContinueOnError)
	f.SetOutput(diagnostic)
	f.BoolVar(&sustained, "sustained", false, "native: accumulate 600 seconds of verified decode before sampling")
	f.StringVar(&o.model, "model-file", "", "local GGUF; never downloaded implicitly")
	f.StringVar(&o.image, "runtime-image", "", "optional pinned NVIDIA OCI image; Linux only, uses the existing isolated workload runner")
	f.StringVar(&o.binary, "runtime-file", "", "local llama-bench executable")
	f.StringVar(&o.modelPin, "model-sha256", "", "expected model SHA256 (hex)")
	f.StringVar(&o.runtimePin, "runtime-sha256", "", "expected executable or Docker image configuration SHA256 (hex)")
	f.StringVar(&o.device, "device", "", "native accelerator device (defaults to backend device 0; CPU uses none)")
	f.StringVar(&o.backend, "backend", "auto", "auto (accelerators only), cpu, metal, cuda, hip or vulkan")
	f.StringVar(&o.dir, "artifact-dir", "", "private output directory; each invocation creates a fresh run")
	f.StringVar(&o.state, "state-dir", "/var/lib/hypermesh", "host state directory; an active lease prevents interference")
	f.IntVar(&o.samples, "samples", 3, "independent model loads (1 to 30)")
	f.IntVar(&o.context, "context-tokens", 512, "prefilled context plus generated tokens")
	f.IntVar(&o.generated, "generated-tokens", 32, "timed decode tokens")
	f.DurationVar(&o.timeout, "timeout", 10*time.Minute, "per-sample deadline, at most one hour")
	if err := f.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 || o.dir == "" || o.samples < 1 || o.samples > 30 || o.generated < 1 || o.context < o.generated || o.context > 131072 || o.timeout <= 0 || o.timeout > time.Hour {
		fmt.Fprintln(diagnostic, "require artifact directory, 1–30 samples, valid context and timeout")
		return 2
	}
	var pathErr error
	if o.model != "" {
		o.model, pathErr = filepath.Abs(o.model)
		if pathErr != nil {
			fmt.Fprintln(diagnostic, pathErr)
			return 2
		}
	}
	if o.binary != "" {
		o.binary, pathErr = filepath.Abs(o.binary)
		if pathErr != nil {
			fmt.Fprintln(diagnostic, pathErr)
			return 2
		}
	}
	if err := os.MkdirAll(o.dir, 0700); err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	id := hex.EncodeToString(nonce[:])
	dir := filepath.Join(o.dir, id)
	if err := os.Mkdir(dir, 0700); err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	profile := d.detect(ctx)
	environment, _ := d.inventory(ctx)
	explicitCPU := o.backend == "cpu"
	if o.backend == "auto" {
		o.backend = profile.Backend
	}
	if o.image == "" && o.device == "" {
		o.device = defaultDevice(o.backend)
	}
	report := Report{CollectorCommit: buildinfo.Current(), Device: o.device, RuntimeImage: o.image, EnvironmentHash: environment, Schema: "hypermesh-certification-measurements-v1", RunID: id, StartedAt: time.Now().UTC(), OS: runtime.GOOS, Arch: runtime.GOARCH, Hardware: profile.Fingerprint, Backend: o.backend, ModelSHA256: o.modelPin, RuntimeSHA256: o.runtimePin, ContextTokens: o.context, GeneratedTokens: o.generated, Samples: []Sample{}, MeasurementState: "running", CertificationState: "not_evaluated"}
	if sustained {
		report.SystemID = benchmarkSystem(profile)
	}
	save := func() error {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		temp := filepath.Join(dir, "report.tmp")
		if err = os.WriteFile(temp, b, 0600); err != nil {
			return err
		}
		return os.Rename(temp, filepath.Join(dir, "report.json"))
	}
	finish := func(code string) int {
		report.CompletedAt = time.Now().UTC()
		report.FailureCode = code
		report.MeasurementState = "passed"
		result := 0
		if code != "" {
			report.MeasurementState = "failed"
			result = 1
		}
		if err := save(); err != nil {
			fmt.Fprintln(diagnostic, err)
			return 1
		}
		fmt.Fprintln(out, filepath.Join(dir, "report.json"))
		return result
	}
	if o.image != "" {
		report.GeneratedTokens = 0
		report.RuntimeSHA256 = ""
	}
	if err := save(); err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	if sustained && o.image != "" {
		return finish("sustained_requires_native_runner")
	}
	if o.backend == "cpu" && !explicitCPU {
		return finish("cpu_requires_explicit_backend")
	}
	if !supportedBackend(o.backend) || (o.backend == "metal" && (runtime.GOOS != "darwin" || runtime.GOARCH != "arm64")) {
		return finish("unsupported_backend")
	}
	model, err := pin(o.model, o.modelPin, false)
	if err != nil {
		return finish("model_unavailable_or_pin_mismatch")
	}
	defer model.Close()
	var binary *os.File
	if o.image == "" {
		binary, err = pin(o.binary, o.runtimePin, true)
		if err != nil {
			return finish("runtime_unavailable_or_pin_mismatch")
		}
		defer binary.Close()
		if o.backend == "metal" && verifyMetalBench(binary, o.runtimePin) != nil {
			return finish("metal_runtime_signature_or_architecture_invalid")
		}
	} else if err = validateContainer(o); err != nil {
		return finish("unsupported_container_request")
	}
	if o.image == "" && !validDevice(o.backend, o.device) {
		return finish("device_backend_mismatch")
	}
	modelInfo, statErr := model.Stat()
	budget := memoryBudget(profile, o.backend)
	if statErr != nil || budget <= 0 || modelInfo.Size() > budget {
		return finish("insufficient_observed_memory")
	}
	var warmup time.Duration
	reps := 1
	var binaryInfo os.FileInfo
	if binary != nil {
		binaryInfo, err = binary.Stat()
		if err != nil {
			return finish("input_drift")
		}
	}
	stable := func(full bool) bool {
		if !sustained || full {
			return unchanged(model, o.model, o.modelPin) && (binary == nil || unchanged(binary, o.binary, o.runtimePin))
		}
		return sameInput(o.model, modelInfo) && sameInput(o.binary, binaryInfo)
	}
	for len(report.Samples) < o.samples {
		i := len(report.Samples)
		warming := sustained && warmup < 600*time.Second
		if err := ctx.Err(); err != nil {
			return finish("interrupted")
		}
		if _, err := os.Stat(filepath.Join(o.state, "lease.json")); err == nil {
			return finish("active_lease")
		} else if !errors.Is(err, os.ErrNotExist) {
			return finish("lease_state_unavailable")
		}
		if !stable(false) {
			return finish("input_drift")
		}
		budget := o.timeout
		if sustained && !warming {
			// Prime the final load with another adaptive batch, then measure in this same process.
			// One batch budget for priming, plus the original per-sample deadlines.
			budget += time.Duration(o.samples) * o.timeout
			reps += o.samples
		}
		captured := time.Now().UTC()
		sampleCtx, cancel := context.WithTimeout(ctx, budget)
		var raw []byte
		var elapsed time.Duration
		var rate float64
		if o.image != "" {
			raw, elapsed, rate, err = containerSample(sampleCtx, &o, id, i)
			if err == nil {
				report.RuntimeSHA256 = o.runtimePin
			}
		} else {
			raw, elapsed, err = d.execute(sampleCtx, o.binary, batchArguments(o, reps))
		}
		cancel()
		if sustained {
			name := fmt.Sprintf("warmup-%04d.stdout", len(report.Batches)+1)
			if !warming {
				name = "measured.stdout"
			}
			if writeErr := os.WriteFile(filepath.Join(dir, name), raw, 0600); writeErr != nil {
				return finish("output_write_failed")
			}
		}
		if ctx.Err() != nil {
			return finish("interrupted")
		}
		if err != nil {
			return finish("workload_failed_or_timeout")
		}
		if !sustained {
			if writeErr := os.WriteFile(filepath.Join(dir, fmt.Sprintf("sample-%02d.stdout", i+1)), raw, 0600); writeErr != nil {
				return finish("output_write_failed")
			}
		}
		var durations []time.Duration
		if o.image == "" {
			durations, err = decodeBatch(raw, o, elapsed, reps)
			if err != nil {
				return finish("invalid_measurement")
			}
			rate = float64(o.generated) / durations[0].Seconds()
		}
		if warming {
			for _, duration := range durations {
				warmup += duration
			}
			report.WarmupDecodeMS = warmup.Milliseconds()
			report.WarmupRuns += reps
		}
		if sustained {
			if _, leaseErr := os.Stat(filepath.Join(o.state, "lease.json")); leaseErr == nil {
				return finish("active_lease")
			} else if !errors.Is(leaseErr, os.ErrNotExist) {
				return finish("lease_state_unavailable")
			}
		}
		env, thermal := d.inventory(ctx)
		if !stable(!warming || warmup >= 600*time.Second) || d.detect(ctx).Fingerprint != profile.Fingerprint || environment == "" || env != environment {
			return finish("input_or_hardware_drift")
		}
		if sustained {
			phase := "measured"
			if warming {
				phase = "warmup"
			}
			batch := BatchReading{Phase: phase, Repetitions: reps, ElapsedMS: elapsed.Milliseconds(), ThermalC: thermal}
			if runtime.GOOS == "linux" && d.hwmonRoot != "" {
				batch.AMDGPUMaxC = amdgpuMax(d.hwmonRoot)
			}
			report.Batches = append(report.Batches, batch)
			if warming {
				reps = nextBatch(elapsed, durations, o.timeout)
				continue
			}
			for _, duration := range durations[reps-o.samples:] {
				report.Samples = append(report.Samples, Sample{captured, duration.Milliseconds(), float64(o.generated) / duration.Seconds(), raw})
			}
		} else {
			report.Samples = append(report.Samples, Sample{captured, elapsed.Milliseconds(), rate, raw})
		}
		if err = save(); err != nil {
			fmt.Fprintln(diagnostic, err)
			return 1
		}
	}
	return finish("")
}
func supportedBackend(s string) bool {
	return s == "cpu" || s == "metal" || s == "cuda" || s == "hip" || s == "vulkan"
}
func sameInput(path string, original os.FileInfo) bool {
	current, err := os.Lstat(path)
	return err == nil && current.Mode().IsRegular() && os.SameFile(original, current) && original.Size() == current.Size() && original.ModTime().Equal(current.ModTime())
}

// Loading and prefill are paid once per process. Reserve their observed
// cost, then budget decode using the slowest validated repetition.
func nextBatch(elapsed time.Duration, durations []time.Duration, timeout time.Duration) int {
	overhead := elapsed
	var slowest time.Duration
	for _, duration := range durations {
		overhead -= duration
		slowest = max(slowest, duration)
	}
	remaining := timeout - overhead
	if slowest <= 0 || remaining <= slowest {
		return 1
	}
	target := min(2*time.Minute, remaining-remaining/10)
	return int(max(1, min(4096, target/slowest)))
}

func batchArguments(o options, reps int) []string {
	layers := "99"
	if o.backend == "cpu" {
		layers = "0"
	}
	args := []string{"-m", o.model, "-p", "0", "-n", strconv.Itoa(o.generated), "-d", strconv.Itoa(o.context - o.generated), "-ngl", layers, "-dev", selectedDevice(o), "-r", strconv.Itoa(reps), "-o", "json"}
	if o.backend == "cpu" {
		args = append(args, "-nkvo", "1", "-nopo", "1")
	}
	return args
}
func pin(path, want string, executable bool) (*os.File, error) {
	decoded, err := hex.DecodeString(want)
	if err != nil || len(decoded) != 32 || want != strings.ToLower(want) {
		return nil, errors.New("invalid SHA256")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || executable && info.Mode().Perm()&0111 == 0 {
		return nil, errors.New("require regular pinned file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if !unchanged(f, path, want) {
		f.Close()
		return nil, errors.New("file changed or pin mismatch")
	}
	return f, nil
}
func unchanged(f *os.File, path, want string) bool {
	current, err := os.Lstat(path)
	if err != nil || !current.Mode().IsRegular() {
		return false
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(current, opened) {
		return false
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == want
}
func decodeBatch(raw []byte, o options, elapsed time.Duration, reps int) ([]time.Duration, error) {
	var rows []struct {
		Model     string    `json:"model_filename"`
		Prompt    *int      `json:"n_prompt"`
		Generated *int      `json:"n_gen"`
		Depth     *int      `json:"n_depth"`
		Layers    *int      `json:"n_gpu_layers"`
		Backends  string    `json:"backends"`
		Devices   string    `json:"devices"`
		Average   float64   `json:"avg_ns"`
		Samples   []float64 `json:"samples_ns"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != 1 {
		return nil, errors.New("require one benchmark")
	}
	r := rows[0]
	layers := 99
	if o.backend == "cpu" {
		layers = 0
	}
	if r.Devices != selectedDevice(o) || r.Model != o.model || r.Prompt == nil || *r.Prompt != 0 || r.Generated == nil || *r.Generated != o.generated || r.Depth == nil || *r.Depth != o.context-o.generated || r.Layers == nil || *r.Layers != layers || r.Average < 1 || math.IsNaN(r.Average) || math.IsInf(r.Average, 0) || reps < 1 || len(r.Samples) != reps || r.Average > float64(elapsed.Nanoseconds()) {
		return nil, errors.New("benchmark differs from requested load")
	}
	backend := o.backend
	if backend == "metal" {
		backend = "mtl"
	}
	if backend == "hip" {
		backend = "rocm"
	}
	if o.backend != "cpu" && !(strings.Contains(strings.ToLower(r.Backends), backend) || (o.backend == "metal" && strings.Contains(strings.ToLower(r.Backends), "metal"))) {
		return nil, errors.New("accelerator backend not reported")
	}
	var total time.Duration
	durations := make([]time.Duration, reps)
	for i, ns := range r.Samples {
		if ns < 1 || ns != math.Trunc(ns) || ns > float64(elapsed-total) {
			return nil, errors.New("invalid repetition timing")
		}
		durations[i] = time.Duration(ns)
		total += durations[i]
	}
	if math.Abs(float64(total)/float64(reps)-r.Average) >= 1 {
		return nil, errors.New("inconsistent average timing")
	}
	return durations, nil
}

// A registered backend is not proof it executed the workload. Bind execution
// to one named device and require that same selection in the benchmark result.
func defaultDevice(backend string) string {
	switch backend {
	case "metal":
		return "MTL0"
	case "cuda":
		return "CUDA0"
	case "hip":
		return "ROCm0"
	case "vulkan":
		return "Vulkan0"
	case "cpu":
		return "none"
	}
	return ""
}
func selectedDevice(o options) string {
	if o.device != "" {
		return o.device
	}
	return defaultDevice(o.backend)
}
func validDevice(backend, device string) bool {
	if backend == "cpu" {
		return device == "none"
	}
	prefix := strings.TrimSuffix(defaultDevice(backend), "0")
	if prefix == "" || !strings.HasPrefix(device, prefix) {
		return false
	}
	index := strings.TrimPrefix(device, prefix)
	if index == "" {
		return false
	}
	for _, r := range index {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
func memoryBudget(profile hardware.Profile, backend string) int64 {
	if backend != "cpu" {
		if backend != profile.Backend {
			return 0
		}
		return profile.ModelBudgetBytes
	}
	// Explicit CPU runs consume system RAM even when an accelerator is present.
	memory := profile.Facts.AvailableBytes
	reserve := memory / 4
	if reserve < 2<<30 {
		reserve = 2 << 30
	}
	if memory <= reserve {
		return 0
	}
	return memory - reserve
}
