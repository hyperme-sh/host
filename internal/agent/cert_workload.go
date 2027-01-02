package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
	"github.com/FyberLabs/hypermesh-host/internal/runtime"
)

var certImagePin = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$`)

func validCertificationImage(value string) bool {
	if certImagePin.MatchString(value) {
		return true
	}
	_, err := runtime.ChannelRef(value)
	return err == nil
}

// runCertWorkload owns a temporary, pinned workload for this job only.
// Missing pins, an existing lease, failed inference or uncertain cleanup
// cannot be turned into a certification sample. No service activation,
// model download, lease creation or sell-state change happens here.
func (a *Agent) runCertWorkload(ctx context.Context, job api.Job, observe func(context.Context)) (result pathb.Result) {
	if conflictingFleet(job) {
		return pathb.Result{Reason: "conflicting_fleet_protocol"}
	}
	if job.ReviewedFleet() {
		deadline, err := time.Parse(time.RFC3339Nano, job.Until)
		if err != nil || !deadline.After(a.clock()) {
			return pathb.Result{Reason: "expired_fleet_assignment"}
		}
		bounded, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		ctx = bounded
	}
	sustained := pathb.IsSustainedProtocol(job.MeasurementProtocol)
	if job.MeasurementProtocol != "" && !sustained {
		return pathb.Result{Reason: "unsupported measurement protocol"}
	}
	if sustained && (job.SuiteID != job.MeasurementProtocol || job.CertificationContextTokens == 0 || !validCertificationImage(job.ImageRef)) {
		return pathb.Result{Reason: "sustained certification requires explicit suite, context and runtime image"}
	}
	if sustained {
		job.SuiteID = pathb.SuitePackV1
	}
	job.SuiteID = certSuite(job.SuiteID)
	contextWindow := a.certContextTokens
	if job.CertificationContextTokens != 0 {
		if strings.HasPrefix(job.SourceRef, privateModelPrefix) {
			return pathb.Result{Reason: "private certification context belongs to its bound model configuration"}
		}
		if job.CertificationContextTokens < 512 || job.CertificationContextTokens > 131072 || (contextWindow != 0 && contextWindow != job.CertificationContextTokens) {
			return pathb.Result{Reason: "invalid or conflicting certification context window"}
		}
		contextWindow = job.CertificationContextTokens
	}
	fail := func(reason string) pathb.Result { return pathb.Result{Reason: reason} }
	if strings.TrimSpace(job.JobID) == "" || (job.SuiteID != pathb.SuitePackV1 && job.SuiteID != pathb.SuiteThinV1) {
		return fail("certification requires job identity and a supported suite")
	}
	metal := metalAssignment(job) && nativeFleetMeasure != nil
	if strings.TrimSpace(job.CatalogID) == "" || (!metal && !validCertificationImage(job.ImageRef)) {
		return fail("certification requires catalog_id and runtime image_ref")
	}
	pin, err := normalizeModelID(job.FileHash)
	if err != nil || job.FileHash == "" {
		return fail("certification requires pinned file_hash")
	}
	local, supported := fleetExecution(job)
	if !supported && !metal {
		return fail("unsupported_fleet_runner")
	}
	backend, _ := runtime.ResolveBackend(local.Backend)
	// Container backends all bind the verified GGUF and catalog alias.
	if !metal && ((backend != runtime.NVIDIAContainer && backend != runtime.HIPROCm && backend != runtime.CPUContainer && backend != runtime.VulkanContainer) || (backend == runtime.NVIDIAContainer && job.Runtime != "nvidia")) {
		return fail("pinned certification requires a supported container runtime")
	}
	if a.localLease() != nil {
		return fail("certification refused while a lease is recorded")
	}
	if job.SourceRef != "" && a.certModelPath == "" {
		if err := a.checkDemandFit(ctx, job.SizeBytes, local.Backend); err != nil {
			return fail(err.Error())
		}
		result := a.labPull(ctx, artifactPullJob(job))
		if !result.Passed {
			return result
		}
	}
	workloadTimeout := 5 * time.Minute
	if job.ReviewedFleet() {
		workloadTimeout = 75 * time.Minute
	} else if job.MeasurementProtocol == pathb.SustainedSeriesProtocol {
		workloadTimeout = 15 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, workloadTimeout)
	defer cancel()
	gguf := a.cfg.GGUFHostPath()
	if cached, cacheErr := a.cacheDest(pin); cacheErr == nil && a.certModelPath == "" {
		if _, statErr := os.Stat(cached); statErr == nil {
			gguf = cached
		}
	}
	directory := filepath.Dir(gguf)
	if filepath.Base(directory) == cacheDirName {
		directory = filepath.Dir(directory)
	}
	unlock, lockErr := LockModelCache(ctx, directory)
	if lockErr != nil {
		return fail("model cache lock unavailable")
	}
	defer unlock()
	if err := runtime.RequireGGUFFile(gguf); err != nil {
		return fail("certification model is missing; pull the pinned model first")
	}
	if err := a.authorizePrivateCacheFile(ctx, job, gguf); err != nil {
		return fail(err.Error())
	}
	hash, err := certFileHash(ctx, gguf)
	if err != nil || hash != pin {
		return fail("certification model hash mismatch")
	}
	if metal {
		result = nativeFleetMeasure(ctx, job, gguf, a.cfg.StateDir)
		if !result.Passed {
			return result
		}
		after, err := certFileHash(ctx, gguf)
		if err != nil || after != pin || ctx.Err() != nil {
			return fail("certification model changed during execution")
		}
		result.MeasuredGGUFHash, result.WorkloadVerified = after, true
		return result
	}
	jinja, contextTokens, timeout, err := a.modelSettings(job)
	if err != nil {
		return fail("private model configuration binding invalid")
	}
	if contextWindow > 0 {
		contextTokens = strconv.Itoa(contextWindow)
	}
	starter := a.starterFor(backend)
	spec := runtime.Spec{
		LeaseID: certLeaseID + "-" + job.JobID, CatalogID: job.CatalogID,
		ImageRef: job.ImageRef, Runtime: local.Runtime, Backend: local.Backend,
		HostPort: a.cfg.PublishPort(), GGUFPath: gguf,
		// Certification is local only; it never publishes on the host LAN or tunnel.
		BindAddress: "127.0.0.1",
		LlamaJinja:  jinja, LlamaCtxSize: contextTokens,
		LlamaTimeout: timeout,
		SingleSlot:   contextWindow > 0 || strings.HasPrefix(job.SourceRef, privateModelPrefix),
	}
	if job.Benchmark != nil {
		spec.FleetBenchmark = true
		if job.ReviewedFleet() && job.Benchmark.Approval.RuntimeHash != "" {
			spec.ApprovedImageID = "sha256:" + job.Benchmark.Approval.RuntimeHash
		}
	}
	handle, err := starter.Start(ctx, spec)
	if err != nil {
		if runtime.VulkanDeviceUnavailable(err) {
			return fail("runtime_device_unavailable")
		}
		if errors.Is(err, runtime.ErrFleetIdentity) {
			return fail("runtime_identity_mismatch")
		}
		return fail("certification runtime start failed")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if starter.Stop(cleanup, handle) != nil {
			result = fail("certification cleanup failed; inspect the temporary container before retrying")
		}
	}()
	runner := a.pathb
	runner.Model = job.CatalogID
	// The internal bridge may suppress Docker host-port publishing.
	// Resolve the exact started container, never a guessed or saved address.
	resolver, canResolve := starter.(interface {
		CertificationEndpoint(context.Context, *runtime.Handle) (string, error)
	})
	if a.certEndpoint != "" {
		runner.Endpoint = a.certEndpoint
	} else {
		if !canResolve {
			return fail("certification runtime cannot resolve its local endpoint")
		}
		endpoint, err := resolver.CertificationEndpoint(ctx, handle)
		if err != nil {
			return fail(err.Error())
		}
		runner.Endpoint = endpoint
		runner.VerifiedContainerEndpoint = endpoint
		// A host HTTP_PROXY must never receive model prompts or local probes.
		transport := &http.Transport{Proxy: nil}
		defer transport.CloseIdleConnections()
		runner.HTTP = &http.Client{Transport: transport, Timeout: 45 * time.Second}
	}
	wait := a.certReadyWait
	if wait <= 0 {
		wait = 3 * time.Minute
	}
	ready, done := context.WithTimeout(ctx, wait)
	defer done()
	probe := runner.Probe
	adapter := usesFleetAdapter(job)
	if adapter {
		probe = runner.FleetReady
	}
	observer, canObserve := starter.(interface {
		CertificationFailure(context.Context, *runtime.Handle) string
	})
	var check func(context.Context) string
	if canObserve && a.certEndpoint == "" {
		check = func(ctx context.Context) string { return observer.CertificationFailure(ctx, handle) }
	}
	if reason := awaitCertification(ready, probe, check); reason != "" {
		return fail(reason)
	}
	var fit *pathb.ContextFit
	if sustained {
		var imageID string
		if !strings.Contains(job.ImageRef, "@") {
			inspector, ok := starter.(interface {
				CertificationImageID(context.Context, *runtime.Handle) (string, error)
			})
			if !ok {
				return fail("certification runtime cannot identify its image")
			}
			imageID, err = inspector.CertificationImageID(ctx, handle)
			if err != nil {
				return fail("certification image identity unavailable")
			}
		}
		var measurement *pathb.DecodeMeasurement
		fit, measurement, err = runner.MeasureSustained(ctx, contextWindow, job.MeasurementProtocol)
		if err != nil {
			return fail(err.Error())
		}
		snap, collectErr := a.telem.Collect(ctx)
		if collectErr != nil {
			return fail("certification telemetry unavailable")
		}
		measurement.ImageRef = job.ImageRef
		measurement.RuntimeImageID = imageID
		if job.ReportRuntimeIdentity && imageID != "" {
			measurement.JetsonL4TRelease = a.telem.JetsonL4TRelease()
			if inspector, ok := starter.(interface {
				CertificationManifestDigest(context.Context, *runtime.Handle) string
			}); ok {
				measurement.RuntimeManifestDigest = inspector.CertificationManifestDigest(ctx, handle)
			}
		}
		result = pathb.Result{Passed: true, Measured: true, ImageHash: snap.ImageHash, ThermalC: snap.ThermalC,
			MeasurementProtocol: job.MeasurementProtocol, Measurement: measurement}
		if measurement.DecodeElapsedMS > 0 {
			result.SampleMs = int(measurement.DecodeElapsedMS)
			result.DecodeTokS = float64(measurement.DecodeTokens) * 1000 / float64(measurement.DecodeElapsedMS)
		}
	} else {
		if contextWindow > 0 && !adapter {
			fit, err = runner.CheckContextFit(ctx, contextWindow)
			if err != nil {
				return fail("full-context check failed: " + err.Error())
			}
		}
		if job.ReviewedFleet() {
			result = measureFleet(ctx, runner, starter, handle, job, hash)
			if !result.Passed {
				return result
			}
		} else {
			result = a.requireImageHash(job.Kind, runner.Run(ctx, job))
		}
	}
	result.ContextFit = fit
	if !result.Passed || !result.Measured || ctx.Err() != nil {
		return fail("certification requires a real timed completion")
	}
	// Do not accept a measurement if the mounted bytes changed during execution.
	after, err := certFileHash(ctx, gguf)
	if err != nil || after != pin {
		return fail("certification model changed during execution")
	}
	// Admission must observe the workload before deferred cleanup removes it.
	if observe != nil {
		observe(ctx)
	}
	if ctx.Err() != nil {
		return fail("certification observation timed out")
	}
	result.MeasuredGGUFHash = after
	result.WorkloadVerified = true
	return result
}

// Hashing the model participates in the whole workload deadline. The regular
// file read itself uses the OS filesystem semantics; no remote fetch occurs.
func certFileHash(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}

func certSuite(suite string) string {
	if strings.TrimSpace(suite) == "" {
		return pathb.SuiteThinV1
	}
	return strings.TrimSpace(suite)
}

func awaitCertification(ready context.Context, probe func(context.Context) bool, check func(context.Context) string) string {
	var nextCheck time.Time
	for !probe(ready) {
		if check != nil && ready.Err() == nil && !time.Now().Before(nextCheck) {
			inspect, cancelInspect := context.WithTimeout(ready, 2*time.Second)
			reason := check(inspect)
			cancelInspect()
			if reason != "" {
				return reason
			}
			nextCheck = time.Now().Add(time.Second)
		}
		if ready.Err() != nil {
			return "certification runtime not ready"
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ready.Done():
			timer.Stop()
			return "certification runtime not ready"
		case <-timer.C:
		}
	}
	return ""
}
