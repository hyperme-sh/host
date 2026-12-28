package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
	"github.com/FyberLabs/hypermesh-host/internal/runtime"
	"github.com/FyberLabs/hypermesh-host/internal/telem"
	"github.com/FyberLabs/hypermesh-host/internal/update"
)

// WorkloadFailure contains a code-owned reason, never raw subprocess output.
type WorkloadFailure struct{ Reason string }

func (e *WorkloadFailure) Error() string { return "pinned workload preflight failed: " + e.Reason }

// WorkloadPreflight is an explicit local check, not an enrollment or agent job.
// The caller must obtain approval, serialize installer work and verify inactivity.
type WorkloadPreflight struct {
	PlanSHA256    string `json:"plan_sha256"`
	CatalogID     string `json:"catalog_id"`
	ImageRef      string `json:"image_ref"`
	ModelPath     string `json:"model_path"`
	FileHash      string `json:"file_hash"`
	ContextTokens int    `json:"context_tokens"`
	FullContext   bool   `json:"full_context,omitempty"`
	SuiteID       string `json:"suite_id,omitempty"`
}

type WorkloadReceipt struct {
	RuntimeSHA256   string            `json:"runtime_sha256,omitempty"`
	Request         WorkloadPreflight `json:"request"`
	HostImageHash   string            `json:"host_image_hash"`
	SampleMS        int               `json:"sample_ms"`
	TokensPerSecond float64           `json:"tokens_per_second"`
	CleanupComplete bool              `json:"cleanup_complete"`
	ThermalC        *float64          `json:"thermal_c,omitempty"`
	ContextFit      *pathb.ContextFit `json:"context_fit,omitempty"`
}

var workloadCatalogRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
var workloadPlanRE = regexp.MustCompile(`^[a-f0-9]{64}$`)

func ValidateWorkloadPreflight(r WorkloadPreflight) error {
	pin, err := normalizeModelID(r.FileHash)
	if !workloadPlanRE.MatchString(r.PlanSHA256) || !workloadCatalogRE.MatchString(r.CatalogID) ||
		!validCertificationImage(r.ImageRef) || err != nil || pin != r.FileHash ||
		!filepath.IsAbs(r.ModelPath) || filepath.Clean(r.ModelPath) != r.ModelPath ||
		strings.ContainsAny(r.ModelPath, ":\r\n\x00") || r.ContextTokens < 512 || r.ContextTokens > 131072 || (r.SuiteID != "" && r.SuiteID != pathb.SuitePackV1 && r.SuiteID != pathb.SuiteThinV1) {
		return fmt.Errorf("invalid pinned workload request")
	}
	return nil
}

// RunWorkloadPreflight reuses the pinned runner without constructing an API
// client, starting a service, reading a credential or changing enrollment.
func RunWorkloadPreflight(ctx context.Context, r WorkloadPreflight, state string,
	run func(context.Context, string, ...string) ([]byte, error)) (WorkloadReceipt, error) {
	return RunWorkloadPreflightWithTrust(ctx, r, state, DefaultEnvFile, run)
}

// RunWorkloadPreflightWithTrust uses the selected installation's key configuration.
func RunWorkloadPreflightWithTrust(ctx context.Context, r WorkloadPreflight, state, trustEnv string,
	run func(context.Context, string, ...string) ([]byte, error)) (WorkloadReceipt, error) {
	return runLocalWorkloadPreflight(ctx, r, state, run, "", trustEnv)
}

func runLocalWorkloadPreflight(ctx context.Context, r WorkloadPreflight, state string,
	run func(context.Context, string, ...string) ([]byte, error), endpoint, trustEnv string) (WorkloadReceipt, error) {
	return runPinnedWorkload(ctx, r, state, run, endpoint, trustEnv, nil)
}

// RunMeasurementPreflight checks the image selected by Docker before starting
// each standalone measurement. Installer preflights retain their own policy.
func RunMeasurementPreflight(ctx context.Context, r WorkloadPreflight, state string,
	run func(context.Context, string, ...string) ([]byte, error), expected string) (WorkloadReceipt, error) {
	if !runtime.ManagedLlamaImage(r.ImageRef) || (expected != "" && !workloadPlanRE.MatchString(expected)) {
		return WorkloadReceipt{}, runtime.ErrFleetIdentity
	}
	return runPinnedWorkload(ctx, r, state, run, "", DefaultEnvFile, &expected)
}

func runPinnedWorkload(ctx context.Context, r WorkloadPreflight, state string,
	run func(context.Context, string, ...string) ([]byte, error), endpoint, trustEnv string, expected *string) (WorkloadReceipt, error) {
	if err := ValidateWorkloadPreflight(r); err != nil {
		return WorkloadReceipt{}, err
	}
	if run == nil {
		return WorkloadReceipt{}, fmt.Errorf("an isolated runtime runner is required")
	}
	// Do not reinterpret a corrupt or stale lease journal as permission to run.
	if _, err := os.Lstat(filepath.Join(state, leaseFile)); !os.IsNotExist(err) {
		return WorkloadReceipt{}, fmt.Errorf("existing lease state must be reconciled before workload preflight")
	}
	src := telem.Default()
	src.ImageHashEnv = ""
	src.ImageHashFile = ""
	// This local check needs filesystem telemetry only, never an inherited executable.
	src.LookPath = func(string) (string, error) { return "", os.ErrNotExist }
	var measured string
	verify := runtime.WorkloadImageVerifier(func(ctx context.Context, ref, imageID, source string) error {
		return verifyInstalledLlamaImage(ctx, state, trustEnv, ref, imageID, source)
	})
	if expected != nil {
		verify = measurementVerifier(*expected, &measured, verify)
	}
	a := &Agent{
		cfg: Config{StateDir: state, GGUFPath: r.ModelPath, ListenPort: "18080",
			LlamaCtxSize: strconv.Itoa(r.ContextTokens), LlamaTimeout: "120", LlamaJinja: "1"},
		pathb: pathb.Runner{Collector: src},
		runtime: &runtime.NVIDIA{
			Docker: "/usr/bin/docker", Run: run, VerifyWorkloadImage: verify,
		},
		log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		certModelPath: r.ModelPath, certEndpoint: endpoint,
	}
	if r.FullContext {
		a.certContextTokens = r.ContextTokens
	}
	suite := r.SuiteID
	if suite == "" {
		suite = pathb.SuitePackV1
	}
	res := a.runCertWorkload(ctx, api.Job{
		JobID: r.PlanSHA256, Kind: api.KindCompactCert, SuiteID: suite,
		CatalogID: r.CatalogID, ImageRef: r.ImageRef, FileHash: r.FileHash,
		Runtime: "nvidia", Backend: "cuda-jetson",
	}, nil)
	if !res.Passed || !res.WorkloadVerified || !res.Measured {
		return WorkloadReceipt{}, &WorkloadFailure{Reason: res.Reason}
	}
	if expected != nil && measured == "" {
		return WorkloadReceipt{}, runtime.ErrFleetIdentity
	}
	return WorkloadReceipt{RuntimeSHA256: measured, Request: r, HostImageHash: res.ImageHash, SampleMS: res.SampleMs, TokensPerSecond: res.DecodeTokS, CleanupComplete: true, ContextFit: res.ContextFit, ThermalC: res.ThermalC}, nil
}

func measurementVerifier(expected string, measured *string, verify runtime.WorkloadImageVerifier) runtime.WorkloadImageVerifier {
	return func(ctx context.Context, ref, imageID, source string) error {
		if expected != "" && imageID != "sha256:"+expected {
			return runtime.ErrFleetIdentity
		}
		if err := verify(ctx, ref, imageID, source); err != nil {
			return err
		}
		*measured = strings.TrimPrefix(imageID, "sha256:")
		return nil
	}
}

func verifyInstalledLlamaImage(ctx context.Context, state, trustEnv, ref, imageID, source string) error {
	key, fingerprints, err := installedRuntimeTrust(trustEnv)
	if err != nil {
		return err
	}
	return runtime.NewLlamaImageVerifier(key, fingerprints, state)(ctx, ref, imageID, source)
}

func installedRuntimeTrust(path string) (string, []string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() > 64*1024 {
		return "", nil, fmt.Errorf("installed Host signing trust is unavailable")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	keyPath := defaultUpdatePubKey
	var fingerprints string
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := parseEnvLine(line)
		if !ok {
			continue
		}
		switch key {
		case "HYPERMESH_UPDATE_PUBKEY":
			keyPath = value
		case "HYPERMESH_UPDATE_FINGERPRINTS":
			fingerprints = value
		}
	}
	allowed, err := update.ParseFingerprints(fingerprints)
	if !filepath.IsAbs(keyPath) || err != nil || len(allowed) == 0 {
		return "", nil, fmt.Errorf("invalid installed Host signing trust")
	}
	return keyPath, allowed, nil
}
