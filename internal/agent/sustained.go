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

// Plane binds a sustained result to its assigned tag and rejects additional fields.
type savedSustainedResult struct {
	api.SustainedResult
	RuntimeImageID string `json:"runtime_image_id,omitempty"`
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
	if err := a.client.PostSustainedResult(ctx, body.SustainedResult); err != nil {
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
	body := savedSustainedResult{SustainedResult: api.SustainedResult{DeviceID: a.state.DeviceID, JobID: job.JobID,
		EnvironmentHash: result.EnvironmentHash, MeasurementProtocol: job.MeasurementProtocol,
		Passed: result.Passed, FileHash: result.MeasuredGGUFHash, ThermalC: result.ThermalC}}
	if result.Measurement != nil {
		raw, err := json.Marshal(result.Measurement)
		if err != nil {
			return err
		}
		body.Measurement = raw
		body.RuntimeImageID = result.Measurement.RuntimeImageID
	}
	if err := writeJSON0600(a.sustainedPath(job), body); err != nil {
		return err
	}
	_, err := a.retrySustained(ctx, job)
	return err
}
