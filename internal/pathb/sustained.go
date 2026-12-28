package pathb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/FyberLabs/hypermesh-host/internal/api"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"time"
)

const SustainedDecodeProtocol = "sustained-decode-v2"
const SustainedSeriesProtocol = "sustained-decode-v3"
const sustainedDecodeTokens = 64
const sustainedSeriesSamples = 3

func IsSustainedProtocol(protocol string) bool {
	return protocol == SustainedDecodeProtocol || protocol == SustainedSeriesProtocol
}

type DecodeSample struct {
	DecodeTokens    int   `json:"decode_tokens"`
	DecodeElapsedMS int64 `json:"decode_elapsed_ms"`
}

// DecodeMeasurement keeps server decode time separate from full-window warmup.
// The containing job binds the model and the actual runtime image.
type DecodeMeasurement struct {
	Warmup                 *DecodeSample  `json:"warmup,omitempty"`
	Samples                []DecodeSample `json:"samples,omitempty"`
	ImageRef               string         `json:"image_ref"`
	RuntimeImageID         string         `json:"-"`
	RuntimeManifestDigest  string         `json:"-"`
	JetsonL4TRelease       string         `json:"-"`
	DecodeTokens           int            `json:"decode_tokens,omitempty"`
	DecodeElapsedMS        int64          `json:"decode_elapsed_ms,omitempty"`
	ContextPromptTokens    int            `json:"context_prompt_tokens"`
	ContextGeneratedTokens int            `json:"context_generated_tokens"`
	ContextElapsedMS       int64          `json:"context_elapsed_ms"`
}

// MeasureSustained first verifies the full context, then times 64 deterministic
// generated tokens using llama.cpp decode timing, excluding HTTP and prefill.
func (r Runner) MeasureSustained(ctx context.Context, tokens int, protocol string) (*ContextFit, *DecodeMeasurement, error) {
	fit, err := r.CheckContextFit(ctx, tokens)
	if err != nil {
		return nil, nil, err
	}
	measurement := &DecodeMeasurement{
		ContextPromptTokens:    fit.PromptTokens,
		ContextGeneratedTokens: fit.GeneratedTokens,
		ContextElapsedMS:       fit.ElapsedMS,
	}
	first, err := r.measureDecode(ctx)
	if err != nil {
		return nil, nil, err
	}
	if protocol == SustainedSeriesProtocol {
		measurement.Warmup = &first
		for range sustainedSeriesSamples {
			sample, err := r.measureDecode(ctx)
			if err != nil {
				return nil, nil, err
			}
			measurement.Samples = append(measurement.Samples, sample)
		}
	} else {
		measurement.DecodeTokens, measurement.DecodeElapsedMS = first.DecodeTokens, first.DecodeElapsedMS
	}
	return fit, measurement, nil
}

func (r Runner) measureDecode(ctx context.Context) (DecodeSample, error) {
	base, err := url.Parse(r.endpoint())
	if err != nil {
		return DecodeSample{}, err
	}
	base.Path = "/completion"
	base.RawPath = ""
	body, _ := json.Marshal(map[string]any{
		"model": r.Model, "prompt": "Continue the sequence of integers: 1, 2, 3, 4, 5,",
		"n_predict": sustainedDecodeTokens, "stream": false, "cache_prompt": false,
		"ignore_eos": true, "temperature": 0, "seed": 0, "stop": []string{}, "id_slot": 0,
	})
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String(), bytes.NewReader(body))
	if err != nil {
		return DecodeSample{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := *r.client()
	client.Timeout = 2 * time.Minute
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(req)
	if err != nil {
		return DecodeSample{}, fmt.Errorf("sustained decode transport failed")
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil || len(raw) > 1<<20 || response.StatusCode != 200 {
		return DecodeSample{}, fmt.Errorf("sustained decode response unavailable")
	}
	var out struct {
		Predicted int    `json:"tokens_predicted"`
		Stop      bool   `json:"stop"`
		StopType  string `json:"stop_type"`
		Timings   struct {
			Tokens       int     `json:"predicted_n"`
			Milliseconds float64 `json:"predicted_ms"`
		} `json:"timings"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Predicted != sustainedDecodeTokens || out.Timings.Tokens != sustainedDecodeTokens || !out.Stop || out.StopType != "limit" || math.IsNaN(out.Timings.Milliseconds) || math.IsInf(out.Timings.Milliseconds, 0) || out.Timings.Milliseconds <= 0 || out.Timings.Milliseconds > 120000 {
		return DecodeSample{}, fmt.Errorf("sustained decode requires complete counts and finite decode timing")
	}
	return DecodeSample{DecodeTokens: out.Timings.Tokens, DecodeElapsedMS: int64(math.Ceil(out.Timings.Milliseconds))}, nil
}

// FleetDecode excludes the warmup and accumulates server-reported decode
// timings only. Neither the configured duration nor HTTP time earns credit.
func (r Runner) FleetDecode(ctx context.Context, suite string, minimum int) (int, int, float64, error) {
	return fleetDecode(ctx, suite, minimum, time.Now, r.measureDecode)
}

func fleetDecode(ctx context.Context, suite string, minimum int, now func() time.Time, measure func(context.Context) (DecodeSample, error)) (int, int, float64, error) {
	if minimum < 1 || minimum > 3600000 {
		return 0, 0, 0, fmt.Errorf("unsupported fleet window")
	}
	// Match Bench thin-v1: keep generating load throughout the hot window.
	// The compact pack-v1 protocol retains its single warmup.
	deadline := now()
	if suite == SuiteThinV1 {
		deadline = deadline.Add(600 * time.Second)
	}
	for {
		if _, err := measure(ctx); err != nil {
			return 0, 0, 0, err
		}
		if suite != SuiteThinV1 || !now().Before(deadline) {
			break
		}
	}
	var elapsed int64
	var tokens, n int
	for elapsed < int64(minimum) || n < 2 {
		sample, err := measure(ctx)
		if err != nil {
			return 0, 0, 0, err
		}
		elapsed += sample.DecodeElapsedMS
		tokens += sample.DecodeTokens
		n++
	}
	return int(elapsed), n, float64(tokens) * 1000 / float64(elapsed), nil
}

// FleetObservation runs an adapter bundled inside the verified runtime.
// No credentials or expected rates, backend or version are sent to it.
func (r Runner) FleetObservation(ctx context.Context, job api.Job) (int, *api.FleetMeasurement, error) {
	invalid := fmt.Errorf("missing measured fleet observation")
	if r.VerifiedContainerEndpoint == "" || r.VerifiedContainerEndpoint != r.Endpoint || r.HTTP == nil {
		return 0, nil, invalid
	}
	u, err := url.Parse(r.Endpoint)
	if err != nil {
		return 0, nil, invalid
	}
	u.Path, u.RawPath, u.RawQuery = "/fleet/observe", "", ""
	data, err := json.Marshal(map[string]any{"run_id": job.JobID, "task": job.Benchmark.Approval.Task, "model": job.CatalogID, "suite": job.SuiteID, "context_tokens": job.CertificationContextTokens, "min_sample_ms": job.Benchmark.Approval.MinMS})
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(data))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := *r.HTTP
	client.Timeout = 0 // bounded by the workload context
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, invalid
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > 65536 {
		return 0, nil, invalid
	}
	return decodeObservation(raw, job.JobID)
}

func decodeObservation(raw []byte, run string) (int, *api.FleetMeasurement, error) {
	var sample struct {
		Schema    string  `json:"schema"`
		RunID     string  `json:"run_id"`
		MS        int     `json:"sample_ms"`
		Sustained bool    `json:"sustained"`
		Stub      *bool   `json:"stub"`
		Passed    bool    `json:"passed"`
		Backend   string  `json:"backend"`
		Version   string  `json:"runner_version"`
		Metric    string  `json:"metric"`
		Rate      float64 `json:"rate"`
		Samples   int     `json:"samples"`
	}
	if json.Unmarshal(raw, &sample) != nil || sample.Schema != "fleet-observation-v1" || sample.RunID != run || sample.MS <= 0 || sample.Stub == nil || *sample.Stub || !sample.Passed || !sample.Sustained || sample.Samples <= 0 || sample.Rate <= 0 || sample.Backend == "" || sample.Version == "" || sample.Metric == "" {
		return 0, nil, fmt.Errorf("invalid fleet observation")
	}
	return sample.MS, &api.FleetMeasurement{Runner: sample.Version, Backend: sample.Backend, Metric: sample.Metric, Rate: sample.Rate, Samples: sample.Samples, Passed: true}, nil
}

// FleetReady checks the adapter listener without running an inference or
// requiring chat support. Only the verified container may receive the probe.
func (r Runner) FleetReady(ctx context.Context) bool {
	if r.Endpoint == "" || r.Endpoint != r.VerifiedContainerEndpoint {
		return false
	}
	u, err := url.Parse(r.Endpoint)
	if err != nil || u.Scheme != "http" || u.Port() == "" {
		return false
	}
	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
