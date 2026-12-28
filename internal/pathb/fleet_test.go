package pathb

import (
	"context"
	"github.com/FyberLabs/hypermesh-host/internal/api"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMeasuredAdapter(t *testing.T) {
	raw := []byte(`{"schema":"fleet-observation-v1","run_id":"job","sample_ms":1000,"sustained":true,"samples":2,"metric":"audio_seconds_per_second","rate":12,"runner_version":"r1","backend":"cuda-jetson","passed":true,"stub":false}`)
	ms, m, err := decodeObservation(raw, "job")
	if err != nil || ms != 1000 || m.Rate != 12 || m.Samples != 2 {
		t.Fatal(err)
	}
	if _, _, err = decodeObservation(raw, "other"); err == nil {
		t.Fatal("accepted another run")
	}
}

func TestSpeechAdapterWithoutChat(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/fleet/observe" {
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(`{"schema":"fleet-observation-v1","run_id":"job","sample_ms":1000,"sustained":true,"samples":2,"metric":"audio_seconds_per_second","rate":12,"runner_version":"r1","backend":"cuda-jetson","passed":true,"stub":false}`))
	}))
	defer s.Close()
	r := Runner{Endpoint: s.URL, VerifiedContainerEndpoint: s.URL, HTTP: s.Client()}
	if !r.FleetReady(context.Background()) {
		t.Fatal("listener unavailable")
	}
	_, m, err := r.FleetObservation(context.Background(), api.Job{JobID: "job", Benchmark: &api.FleetBenchmark{Approval: &api.FleetApproval{Task: "speech"}}})
	if err != nil || m.Metric != "audio_seconds_per_second" {
		t.Fatal(err)
	}
}

func TestFleetDecodeHotWindow(t *testing.T) {
	for _, tc := range []struct {
		suite   string
		warmups int
	}{{SuiteThinV1, 6}, {SuitePackV1, 1}} {
		t.Run(tc.suite, func(t *testing.T) {
			var calls int
			now := func() time.Time { return time.Unix(int64(calls*100), 0) }
			measure := func(context.Context) (DecodeSample, error) {
				calls++
				if calls <= tc.warmups {
					return DecodeSample{DecodeTokens: 64, DecodeElapsedMS: 100000}, nil
				}
				return DecodeSample{DecodeTokens: 64, DecodeElapsedMS: 500}, nil
			}
			ms, n, rate, err := fleetDecode(context.Background(), tc.suite, 1000, now, measure)
			if err != nil || calls != tc.warmups+2 || ms != 1000 || n != 2 || rate != 128 {
				t.Fatal(calls, ms, n, rate, err)
			}
		})
	}
}

func TestFleetInterruptedHotWindow(t *testing.T) {
	calls := 0
	measure := func(context.Context) (DecodeSample, error) {
		calls++
		if calls == 2 {
			return DecodeSample{}, context.Canceled
		}
		return DecodeSample{DecodeTokens: 64, DecodeElapsedMS: 1000}, nil
	}
	ms, n, rate, err := fleetDecode(context.Background(), SuiteThinV1, 1000, time.Now, measure)
	if err != context.Canceled || ms != 0 || n != 0 || rate != 0 {
		t.Fatal(ms, n, rate, err)
	}
}
