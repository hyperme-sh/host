package pathb

import (
	"context"
	"github.com/FyberLabs/hypermesh-host/internal/api"
	"net/http"
	"net/http/httptest"
	"testing"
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
