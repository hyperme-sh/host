package pathb

import "testing"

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
