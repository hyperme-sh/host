package api

import (
	"encoding/json"
	"testing"
)

func TestJobRuntimeImageWireField(t *testing.T) {
	const ref = "registry.test/runtime:test"
	var job Job
	if err := json.Unmarshal([]byte(`{"job_id":"job","kind":"lease_start","image_ref":"`+ref+`","optional_peer_patch":"0.1.1"}`), &job); err != nil {
		t.Fatal(err)
	}
	if job.JobID != "job" || job.ImageRef != ref {
		t.Fatalf("unexpected job: %+v", job)
	}
	data, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["image_ref"] != ref {
		t.Fatalf("unexpected wire job: %s", data)
	}
	for _, field := range []string{"image_digest", "runtime_image"} {
		if _, present := wire[field]; present {
			t.Fatalf("encoded obsolete field %q: %s", field, data)
		}
		var decoded Job
		if err := json.Unmarshal([]byte(`{"`+field+`":"`+ref+`"}`), &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.ImageRef != "" {
			t.Fatalf("decoded obsolete field %q into image_ref", field)
		}
	}
}
