package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestLlamaTestStartsOnlyTheVerifiedContainer(t *testing.T) {
	id := strings.Repeat("a", 64)
	imageID := "sha256:" + strings.Repeat("b", 64)
	source := strings.Repeat("c", 40)
	for _, tc := range []struct {
		name      string
		verifyErr error
		last      []string
	}{
		{"verified", nil, []string{"start", id}},
		{"unsigned", errors.New("signature unavailable"), []string{"rm", "-f", id}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls [][]string
			run := func(_ context.Context, args ...string) ([]byte, error) {
				calls = append(calls, args)
				switch args[0] {
				case "create":
					if args[1] != "--pull=never" || args[2] != "--cidfile" ||
						args[len(args)-3] != llamaTestImage {
						t.Fatalf("create did not use the tag or preserve capture settings: %q", args)
					}
					return []byte(id), nil
				case "container":
					if args[len(args)-1] != id {
						t.Fatalf("inspected a different container: %q", args)
					}
					return []byte(imageID), nil
				case "image":
					if args[len(args)-1] != imageID {
						t.Fatalf("inspected a tag instead of the selected image: %q", args)
					}
					return []byte("linux/arm64|cuda-jetson|" + source), nil
				case "start", "rm":
					return nil, nil
				default:
					t.Fatalf("unexpected Docker command: %q", args)
					return nil, nil
				}
			}
			verify := func(_ context.Context, gotRef, gotID, gotSource string) error {
				if gotRef != llamaTestImage || gotID != imageID || gotSource != source || len(calls) != 3 {
					t.Fatalf("verification used the wrong subject or ran out of order: %q %q %v", gotID, gotSource, calls)
				}
				return tc.verifyErr
			}
			launch := llamaWorkloadRunner(llamaTestImage, BackendCUDAJetson, "arm64", run, verify)
			out, err := launch(context.Background(), "run", "--cidfile", "/test", "-d", llamaTestImage, "-c", "llama-server")
			if !errors.Is(err, tc.verifyErr) || len(calls) != 4 || !reflect.DeepEqual(calls[3], tc.last) ||
				(tc.verifyErr == nil && string(out) != id) {
				t.Fatalf("result %q %v, Docker calls %v", out, err, calls)
			}
		})
	}
}

func TestLlamaManifestBindsChannelSourceAndActualImage(t *testing.T) {
	for _, tc := range []struct {
		name, manifest string
		ok             bool
	}{
		{"matching test latest", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:latest","source_sha":"source","image_id":"selected"}`, true},
		{"other channel", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:prod","source_sha":"source","image_id":"selected"}`, false},
		{"other version", `{"schema":1,"version":"v0.1.1","channel":"ghcr.io/hyperme-sh/llama-runtime:latest","source_sha":"source","image_id":"selected"}`, false},
		{"other source", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:latest","source_sha":"old","image_id":"selected"}`, false},
		{"other image", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:latest","source_sha":"source","image_id":"modified"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := matchLlamaManifest([]byte(tc.manifest), "test", "v0.1.0", "selected", "source"); (err == nil) != tc.ok {
				t.Fatalf("unexpected binding result: %v", err)
			}
		})
	}
	if err := matchLlamaManifest(
		[]byte(`{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:v0.1.0","source_sha":"source","image_id":"selected"}`),
		"prod", "v0.1.0", "selected", "source",
	); err != nil {
		t.Fatalf("prod manifest binding rejected: %v", err)
	}
	for _, tc := range []struct {
		name, manifest, logical string
	}{
		{"legacy test channel", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:test","source_sha":"source","image_id":"selected"}`, "test"},
		{"legacy prod channel", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:prod","source_sha":"source","image_id":"selected"}`, "prod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := matchLlamaManifest([]byte(tc.manifest), tc.logical, "v0.1.0", "selected", "source"); err != nil {
				t.Fatalf("legacy manifest binding rejected: %v", err)
			}
		})
	}
}

func TestAllOfficialLlamaTagsRequireVerification(t *testing.T) {
	for _, ref := range []string{
		llamaTestImage, llamaRepository + ":prod", llamaRepository + ":latest", llamaRepository + ":v0.1.0",
		"registry.example.azurecr.io/llama-runtime:prod",
		llamaRepository + "@sha256:" + strings.Repeat("a", 64),
		llamaTestImage + "@sha256:" + strings.Repeat("b", 64),
		"registry.example.azurecr.io/llama-runtime@sha256:" + strings.Repeat("c", 64),
	} {
		t.Run(ref, func(t *testing.T) {
			raw := func(context.Context, ...string) ([]byte, error) {
				t.Fatal("ran the container without a verifier")
				return nil, nil
			}
			if _, err := llamaWorkloadRunner(ref, BackendCUDAJetson, "arm64", raw, nil)(context.Background(), "run", "-d", ref); err == nil {
				t.Fatal("accepted a missing verifier")
			}
		})
	}
}

type llamaProofTransport func(*http.Request) (*http.Response, error)

func (f llamaProofTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLlamaLatestRequiresVerificationBeforeStart(t *testing.T) {
	ref := llamaRepository + ":latest"
	run := func(context.Context, ...string) ([]byte, error) {
		t.Fatal("latest must not start a workload without verification")
		return nil, nil
	}
	if _, err := llamaWorkloadRunner(ref, BackendCUDAJetson, "arm64", run, nil)(context.Background(), "run", "-d", ref); err == nil {
		t.Fatal("accepted a missing verifier for latest")
	}
}

func TestCurrentLlamaProofUsesOnlyTheDirectChannelPointer(t *testing.T) {
	source := strings.Repeat("b", 40)
	payload := []byte(`{"channel":"prod","source_sha":"` + source + `","asset_id":20,"run_number":10}` + "\n")
	signature := []byte("valid signature")
	newerPublished := false
	client := &http.Client{Transport: llamaProofTransport(func(r *http.Request) (*http.Response, error) {
		var response any
		switch r.URL.Path {
		case "/runtime-channels/prod.json":
			if r.URL.Query().Get("ref") != llamaPointerBranch || r.Header.Get("Accept") != "application/vnd.github.raw+json" {
				t.Fatalf("unexpected pointer lookup: %s %v", r.URL, r.Header)
			}
			response = map[string][]byte{"payload": payload, "signature": signature}
		case "/actions/workflows/llama-runtime-promote.yml/runs":
			if r.URL.Query().Has("branch") {
				t.Fatalf("lookup risks GitHub's filtered search limit: %s", r.URL)
			}
			response = map[string][]llamaPublishRun{"workflow_runs": {
				{ID: 110, Number: 12, Title: "Llama runtime PROD " + strings.Repeat("c", 40), HeadBranch: "feature", Event: "workflow_dispatch"},
				{ID: 109, Number: 11, Title: "Llama runtime PROD " + strings.Repeat("d", 40), HeadBranch: "main", Event: "workflow_dispatch"},
				{ID: 108, Number: 10, Title: "Llama runtime PROD " + source, HeadBranch: "main", Event: "workflow_dispatch"},
			}}
		case "/actions/runs/109/jobs", "/actions/runs/108/jobs":
			if r.URL.Query().Get("filter") != "all" {
				t.Fatalf("lookup omitted past attempts: %s", r.URL)
			}
			conclusion := "skipped"
			if r.URL.Path == "/actions/runs/108/jobs" || newerPublished {
				conclusion = "success"
			}
			response = map[string][]any{"jobs": {map[string][]any{"steps": {map[string]string{
				"name": "Record PROD channel checkpoint", "conclusion": conclusion,
			}}}}}
		default:
			t.Fatalf("unexpected publication lookup: %s %v", r.URL, r.Header)
		}
		if r.Header.Get("Cache-Control") != "no-cache" {
			t.Fatalf("lookup did not request current publication: %s", r.URL)
		}
		body, err := json.Marshal(response)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}
	verify := func(data, gotSignature []byte) error {
		want := "hypermesh-llama-channel-pointer-v1\n" + string(payload)
		if string(data) != want || string(gotSignature) != "valid signature" {
			return errors.New("signature rejected")
		}
		return nil
	}
	read := func() (llamaProof, error) {
		return currentLlamaProof(context.Background(), client, "https://example.invalid/runtime-channels",
			"https://example.invalid/actions", "prod", llamaProdManifestAsset, verify)
	}
	current, err := read()
	if err != nil || current.source != source || current.id != 20 {
		t.Fatalf("incorrect current publication: %+v, %v", current, err)
	}
	newerPublished = true
	if _, err := read(); err == nil || MetalAdmissionFailure(err) != "metal_checkpoint_unavailable" || !strings.Contains(err.Error(), "latest publication checkpoint") {
		t.Fatalf("accepted a previously signed pointer after a newer publication: %v", err)
	}
	signature = []byte("invalid signature")
	if _, err := read(); err == nil || MetalAdmissionFailure(err) != "metal_signature_rejected" || !strings.Contains(err.Error(), "pointer signature rejected") {
		t.Fatalf("accepted invalid pointer signature: %v", err)
	}
	signature = []byte("valid signature")
	payload = []byte(strings.Replace(string(payload), `"prod"`, `"test"`, 1))
	if _, err := read(); err == nil {
		t.Fatal("accepted a pointer signed for another channel")
	}
}

func TestLlamaChannelFloorPersistsAcrossCalls(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("profile locking is supported on Linux and Darwin")
	}
	dir := t.TempDir()
	for _, step := range []struct {
		channel string
		id      int64
		wantOK  bool
	}{
		{"prod", 20, true},
		{"test", 5, true},
		{"prod", 19, false},
		{"prod", 20, true},
		{"prod", 21, true},
		{"prod", 20, false},
	} {
		if err := advanceLlamaChannelFloor(dir, step.channel, step.id); (err == nil) != step.wantOK {
			t.Fatalf("channel %s, asset %d, want success %t: %v", step.channel, step.id, step.wantOK, err)
		}
	}
	floor := filepath.Join(dir, "llama-runtime-prod.floor")
	if stored, err := os.ReadFile(floor); err != nil || string(stored) != "21\n" {
		t.Fatalf("stored floor = %q, %v", stored, err)
	}
	if err := os.WriteFile(floor, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := advanceLlamaChannelFloor(dir, "prod", 22); err == nil {
		t.Fatal("accepted an invalid stored floor")
	}
}

func TestLlamaRuntimeMismatchNeverStarts(t *testing.T) {
	for _, metadata := range []string{"linux/amd64|cuda-jetson", "linux/arm64|hip-rocm", "darwin/arm64|cuda-jetson"} {
		t.Run(metadata, func(t *testing.T) {
			id := strings.Repeat("a", 64)
			removed := false
			run := func(_ context.Context, args ...string) ([]byte, error) {
				switch args[0] {
				case "create":
					return []byte(id), nil
				case "container":
					return []byte("sha256:" + id), nil
				case "image":
					return []byte(metadata + "|" + strings.Repeat("c", 40)), nil
				case "rm":
					removed = args[len(args)-1] == id
				default:
					t.Fatalf("unexpected %v", args)
				}
				return nil, nil
			}
			verify := func(context.Context, string, string, string) error { return nil }
			launch := llamaWorkloadRunner(llamaTestImage, BackendCUDAJetson, "arm64", run, verify)
			if _, err := launch(context.Background(), "run", "-d", llamaTestImage); err == nil || !removed {
				t.Fatalf("expected mismatch and cleanup: %v", err)
			}
		})
	}
}

func TestPinnedLlamaReleaseIdentity(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	tag, ok := llamaChannelTag(llamaRepository + "@" + digest)
	if !ok || tag != digest {
		t.Fatal("lost pinned reference")
	}
	raw := []byte(`{"schema":1,"version":"v1.2.3","channel":"ghcr.io/hyperme-sh/llama-runtime:v1.2.3","source_sha":"source","image_id":"selected"}`)
	if err := matchLlamaManifest(raw, "prod", tag, "selected", "source"); err != nil {
		t.Fatal(err)
	}
	if err := matchLlamaManifest(raw, "prod", tag, "other", "source"); err == nil {
		t.Fatal("accepted a different image configuration")
	}
}

func TestSignedJetsonPlatformIdentity(t *testing.T) {
	config := "sha256:" + strings.Repeat("a", 64)
	platform := "sha256:" + strings.Repeat("b", 64)
	other := "sha256:" + strings.Repeat("c", 64)
	raw := []byte(`{"schema":1,"version":"v1.2.3","channel":"ghcr.io/hyperme-sh/llama-runtime:latest","source_sha":"source","image_id":"` + config + `","platform_digest":"` + platform + `"}`)
	for _, tc := range []struct {
		tag, image string
		want       bool
	}{
		{"latest", config, true}, {"latest", platform, true},
		{"latest", other, false}, {other, platform, false},
		{"v1.2.3-vulkan.1", platform, false},
	} {
		if err := matchLlamaManifest(raw, "test", tc.tag, tc.image, "source"); (err == nil) != tc.want {
			t.Errorf("tag %s image %s: %v", tc.tag, tc.image, err)
		}
	}
}

func TestPortableImagesRequireBothSignedDigests(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	raw := []byte(`{"schema":1,"version":"v1.2.3","channel":"ghcr.io/hyperme-sh/llama-runtime:latest","source_sha":"source","image_id":"jetson","variants":{"hip-rocm":{"digest":"` + digest + `","image_id":"hip"}}}`)
	tag, ok := llamaChannelTag(llamaTestImage + "@" + digest)
	if !ok || tag != digest {
		t.Fatal("tag masked pinned digest")
	}
	if err := matchLlamaManifest(raw, "test", tag, "hip", "source"); err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{"latest", "v1.2.3", "sha256:" + strings.Repeat("b", 64)} {
		if matchLlamaManifest(raw, "test", other, "hip", "source") == nil {
			t.Fatal("wrong digest selected a backend variant")
		}
	}
}

func TestFleetRequiresApprovedSignedImageBeforeStart(t *testing.T) {
	id := strings.Repeat("a", 64)
	image := "sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, ref, approved string
		want                []string
	}{
		{"outside signed channel", "example.org/other@" + image, image, nil},
		{"wrong image", llamaTestImage, "sha256:" + strings.Repeat("c", 64), []string{"create", "container", "image", "rm"}},
		{"approved", llamaTestImage, image, []string{"create", "container", "image", "verify", "start"}},
		{"exploratory", llamaTestImage, "", []string{"create", "container", "image", "verify", "start"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			run := func(_ context.Context, args ...string) ([]byte, error) {
				calls = append(calls, args[0])
				switch args[0] {
				case "create":
					return []byte(id), nil
				case "container":
					return []byte(image), nil
				case "image":
					return []byte("linux/arm64|cuda-jetson|" + strings.Repeat("d", 40)), nil
				}
				return nil, nil
			}
			verify := func(context.Context, string, string, string) error {
				calls = append(calls, "verify")
				return nil
			}
			spec := Spec{FleetBenchmark: true, ApprovedImageID: tc.approved}
			launch := spec.workloadRunner(tc.ref, BackendCUDAJetson, "arm64", run, verify)
			_, err := launch(context.Background(), "run", "-d", tc.ref)
			success := len(tc.want) > 0 && tc.want[len(tc.want)-1] == "start"
			if !reflect.DeepEqual(calls, tc.want) || (err == nil) != success {
				t.Fatalf("calls %v, error %v", calls, err)
			}
		})
	}
}

func TestVersionedPortableChannel(t *testing.T) {
	const tag = "v1.2.3-llama-cpp-vulkan"
	const variant = `{"channel":"ghcr.io/hyperme-sh/llama-runtime:v1.2.3-llama-cpp-vulkan","image_id":"vulkan"}`
	const manifest = `{"schema":1,"version":"v1.2.3","channel":"ghcr.io/hyperme-sh/llama-runtime:latest","source_sha":"source","image_id":"jetson","variants":{"llama-cpp-vulkan":` + variant + `}}`
	if err := matchLlamaManifest([]byte(manifest), "test", tag, "vulkan", "source"); err != nil {
		t.Fatal(err)
	}
	prod := strings.Replace(manifest, ":latest", ":v1.2.3", 1)
	if err := matchLlamaManifest([]byte(prod), "prod", tag, "vulkan", "source"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ raw, tag, id string }{
		{manifest, tag, "jetson"},
		{manifest, "v1.2.3-hip-rocm", "jetson"},
		{manifest, "v1.2.3-hip-rocm", "vulkan"},
		{manifest, "v1.2.3", "vulkan"},
		{strings.Replace(manifest, "v1.2.3", "v1.2.4", 1), tag, "vulkan"},
		{strings.Replace(manifest, variant, variant+`,"other":`+variant, 1), tag, "vulkan"},
	} {
		if matchLlamaManifest([]byte(tc.raw), "test", tc.tag, tc.id, "source") == nil {
			t.Errorf("unexpected match for %+v", tc)
		}
	}
}

func TestMovingVulkanUsesSignedVariant(t *testing.T) {
	const manifest = `{"schema":1,"channel":"ghcr.io/hyperme-sh/llama-runtime:latest","version":"v1.2.3","source_sha":"source","image_id":"base","variants":{"llama-cpp-vulkan":{"architecture":"amd64","moving_channel":"ghcr.io/hyperme-sh/llama-runtime:latest-vulkan","image_id":"vulkan"}}}`
	for _, id := range []string{"one", "two"} {
		raw := strings.Replace(manifest, `"image_id":"vulkan"`, `"image_id":"`+id+`"`, 1)
		if err := matchLlamaManifest([]byte(raw), "test", "latest-vulkan", id, "source"); err != nil {
			t.Fatal(err)
		}
		if matchLlamaManifest([]byte(raw), "test", "latest-vulkan", "base", "source") == nil {
			t.Fatal("base image used as Vulkan")
		}
		if matchLlamaManifest([]byte(strings.Replace(raw, "amd64", "arm64", 1)), "test", "latest-vulkan", id, "source") == nil {
			t.Fatal("accepted wrong platform")
		}
	}
}

func TestMovingVulkanContainerd(t *testing.T) {
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	raw := []byte(`{"schema":1,"channel":"ghcr.io/hyperme-sh/llama-runtime:latest","version":"v1.2.3","source_sha":"source","image_id":"` + id("a") + `","platform_digest":"` + id("b") + `","variants":{"llama-cpp-vulkan":{"architecture":"amd64","moving_channel":"ghcr.io/hyperme-sh/llama-runtime:latest-vulkan","image_id":"` + id("c") + `","digest":"` + id("d") + `"},"hip-rocm":{"digest":"` + id("e") + `"}}}`)
	for _, c := range []string{"a", "b", "c", "d", "e", "f"} {
		err := matchLlamaManifest(raw, "test", "latest-vulkan", id(c), "source")
		if (err == nil) != (c == "c" || c == "d") {
			t.Errorf("identity %s: %v", c, err)
		}
	}
}

func TestLlamaPublicationRetry(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, last int
		retryAfter  string
		cancel      bool
		attempts    int
		ok          bool
	}{
		{"timeout recovers", 504, 200, "", false, 2, true},
		{"bad gateway persists", 502, 502, "", false, 2, false},
		{"service recovers", 503, 200, "", false, 2, true},
		{"backoff requested", 503, 200, "60", false, 1, false},
		{"forbidden", 403, 200, "", false, 1, false},
		{"malformed success", 200, 200, "", false, 1, false},
		{"cancelled", 504, 200, "", true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			client := &http.Client{Transport: llamaProofTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.String() != llamaReleaseAPI || r.Header.Get("Accept") != "application/json" || r.Header.Get("Cache-Control") != "no-cache" {
					t.Fatal("publication request changed")
				}
				status, body := tc.first, "invalid"
				if calls > 1 {
					status, body = tc.last, `{"tag_name":"current"}`
				}
				if tc.cancel {
					cancel()
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Retry-After": []string{tc.retryAfter}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			var release llamaRelease
			err := readLlamaJSON(ctx, client, llamaReleaseAPI, "application/json", &release)
			if calls != tc.attempts || (err == nil) != tc.ok || (tc.ok && release.Tag != "current") || (tc.cancel && !errors.Is(err, context.Canceled)) {
				t.Fatalf("calls=%d release=%+v error=%v", calls, release, err)
			}
		})
	}
}
