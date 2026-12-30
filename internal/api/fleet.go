package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

type FleetBenchmark struct {
	Revision string          `json:"model_revision"`
	Artifact json.RawMessage `json:"artifact"`
	Approval *FleetApproval  `json:"approval"`
}
type FleetApproval struct {
	Task        string  `json:"task"`
	Runner      string  `json:"runner_version"`
	RuntimeHash string  `json:"runtime_sha256"`
	MinMS       int     `json:"min_sample_ms"`
	MinRate     float64 `json:"min_rate"`
	Algorithm   string  `json:"algorithm"`
}
type FleetMeasurement struct {
	Revision    string          `json:"revision_id"`
	FileHash    string          `json:"file_hash"`
	Runner      string          `json:"runner_version"`
	RuntimeHash string          `json:"runtime_sha256"`
	Backend     string          `json:"backend"`
	Metric      string          `json:"metric"`
	Rate        float64         `json:"rate"`
	Samples     int             `json:"samples"`
	Passed      bool            `json:"passed"`
	Stub        bool            `json:"stub"`
	Artifact    json.RawMessage `json:"artifact"`
	Collector   *string         `json:"collector_commit"`
	Signature   string          `json:"signature,omitempty"`
}

func (j Job) ReviewedFleet() bool { return j.Benchmark != nil && j.Benchmark.Approval != nil }

// Only short-lived machine credentials may leave the Plane API prefix.
// Oracles resolves class and assignment policy directly from Plane.
func (c *Client) VerifyFleet(ctx context.Context, j Job, report ScorecardReport) (string, error) {
	base, err := url.Parse(c.BaseURL)
	denied := errors.New("fleet verifier unavailable")
	if err != nil || base.Scheme != "https" || base.Host == "" || c.Credential == nil || !j.ReviewedFleet() || report.Measurement == nil || c.DeviceID != j.DeviceID || report.DeviceID != j.DeviceID || j.JobID != report.CertificationJobID {
		return "", denied
	}
	scoped := *c
	scoped.Credential = func(ctx context.Context) (string, error) {
		token, err := c.Credential(ctx)
		if err != nil || token == c.DeviceSecret || !strings.HasPrefix(token, "hm_msi_") {
			return "", denied
		}
		return token, nil
	}
	algorithm := j.Benchmark.Approval.Algorithm
	if algorithm == "" {
		algorithm = "Ed25519"
	}
	size, ok := map[string]int{"Ed25519": 64, "ES384": 96}[algorithm]
	if !ok {
		return "", denied
	}
	body := map[string]any{"purpose": "plane-fleet-benchmark-v1", "tenant_id": c.TenantID,
		"device_id": j.DeviceID, "job_id": j.JobID, "environment_hash": j.EnvironmentHash,
		"catalog_id": j.CatalogID, "suite_id": j.SuiteID, "runtime": j.Runtime, "image_ref": j.ImageRef,
		"sample_ms": report.SampleMs, "sustained": report.Sustained, "measurement": report.Measurement, "algorithm": algorithm}
	if j.Runtime == "metal" && j.ImageRef == "" {
		body["image_ref"] = nil
	}
	var reply struct {
		JobID     string `json:"job_id"`
		Revision  string `json:"revision_id"`
		Algorithm string `json:"algorithm"`
		Signature string `json:"signature"`
	}
	// The relay owns the two-attempt budget. Do not replay an authorization failure.
	if err := scoped.doJSONAttempt(ctx, http.MethodPost, "/api/v1/oracles/fleet/verify", nil, body, http.StatusOK, &reply, true, false); err != nil {
		return "", err
	}
	raw, err := hex.DecodeString(reply.Signature)
	if err != nil || len(raw) != size || reply.Signature != strings.ToLower(reply.Signature) || reply.Algorithm != algorithm || reply.JobID != j.JobID || reply.Revision != j.Benchmark.Revision {
		return "", denied
	}
	return reply.Signature, nil
}
