package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
)

// Persist the negotiated wire shape with the measurement so a retry sends
// the same result even if Plane changes before acknowledging the upload.
type savedSustainedResult struct {
	api.SustainedResult
	ReportRuntimeIdentity bool `json:"report_runtime_identity,omitempty"`
}

func (a *Agent) sustainedPath(job api.Job) string {
	sum := sha256.Sum256([]byte(job.JobID))
	return filepath.Join(a.cfg.StateDir, fmt.Sprintf("cert-result-%x.json", sum))
}
func (a *Agent) retrySustained(ctx context.Context, job api.Job) (bool, error) {
	raw, err := os.ReadFile(a.sustainedPath(job))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	var body savedSustainedResult
	if len(raw) > 65536 || json.Unmarshal(raw, &body) != nil || body.JobID != job.JobID || body.DeviceID != a.state.DeviceID || body.EnvironmentHash != job.EnvironmentHash || body.MeasurementProtocol != job.MeasurementProtocol {
		return true, fmt.Errorf("saved certification result does not match assignment")
	}
	report := body.SustainedResult
	if !body.ReportRuntimeIdentity {
		report.RuntimeImageID = ""
		report.RuntimeManifestDigest = ""
		report.JetsonL4TRelease = ""
	}
	if err := a.client.PostSustainedResult(ctx, report); err != nil {
		return true, err
	}
	if body.RuntimeImageID != "" && a.log != nil {
		a.log.Info("posted sustained certification result", "job_id", body.JobID, "runtime_image_id", body.RuntimeImageID)
	}
	return true, os.Remove(a.sustainedPath(job))
}
func (a *Agent) postSustained(ctx context.Context, job api.Job, result pathb.Result) error {
	if !result.Passed && result.EnvironmentHash == "" {
		result.EnvironmentHash = job.EnvironmentHash
	}
	body := savedSustainedResult{
		ReportRuntimeIdentity: job.ReportRuntimeIdentity,
		SustainedResult: api.SustainedResult{DeviceID: a.state.DeviceID, JobID: job.JobID,
			EnvironmentHash: result.EnvironmentHash, MeasurementProtocol: job.MeasurementProtocol,
			Passed: result.Passed, FileHash: result.MeasuredGGUFHash, ThermalC: result.ThermalC},
	}
	if result.Measurement != nil {
		raw, err := json.Marshal(result.Measurement)
		if err != nil {
			return err
		}
		body.Measurement = raw
		body.RuntimeImageID = result.Measurement.RuntimeImageID
		body.RuntimeManifestDigest = result.Measurement.RuntimeManifestDigest
		body.JetsonL4TRelease = result.Measurement.JetsonL4TRelease
	}
	if err := writeJSON0600(a.sustainedPath(job), body); err != nil {
		return err
	}
	_, err := a.retrySustained(ctx, job)
	return err
}
