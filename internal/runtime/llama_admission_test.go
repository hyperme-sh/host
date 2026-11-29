package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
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
					return []byte(source), nil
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
			launch := llamaWorkloadRunner(llamaTestImage, run, verify)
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
		{"matching", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:test","source_sha":"source","image_id":"selected"}`, true},
		{"other channel", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:prod","source_sha":"source","image_id":"selected"}`, false},
		{"other version", `{"schema":1,"version":"v0.1.1","channel":"ghcr.io/hyperme-sh/llama-runtime:test","source_sha":"source","image_id":"selected"}`, false},
		{"other source", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:test","source_sha":"old","image_id":"selected"}`, false},
		{"other image", `{"schema":1,"version":"v0.1.0","channel":"ghcr.io/hyperme-sh/llama-runtime:test","source_sha":"source","image_id":"modified"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := matchLlamaManifest([]byte(tc.manifest), "test", "v0.1.0", "selected", "source"); (err == nil) != tc.ok {
				t.Fatalf("unexpected binding result: %v", err)
			}
		})
	}
}

func TestAllOfficialLlamaTagsRequireVerification(t *testing.T) {
	for _, ref := range []string{
		llamaTestImage, llamaRepository + ":prod", llamaRepository + ":latest", llamaRepository + ":v0.1.0",
		"registry.example.azurecr.io/llama-runtime:prod",
	} {
		t.Run(ref, func(t *testing.T) {
			raw := func(context.Context, ...string) ([]byte, error) {
				t.Fatal("ran the container without a verifier")
				return nil, nil
			}
			if _, err := llamaWorkloadRunner(ref, raw, nil)(context.Background(), "run", "-d", ref); err == nil {
				t.Fatal("accepted a missing verifier")
			}
		})
	}
}

type llamaProofTransport func(*http.Request) (*http.Response, error)

func (f llamaProofTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCurrentLlamaProofSelectsLatestSignedAssetAcrossReleasePages(t *testing.T) {
	oldSource := strings.Repeat("a", 40)
	currentSource := strings.Repeat("b", 40)
	incompleteSource := strings.Repeat("c", 40)
	data := map[string]any{
		"1": []any{
			map[string]any{"tag_name": "test-" + oldSource, "assets": []map[string]any{
				{"id": 12, "name": llamaProdManifestAsset}, {"id": 13, "name": llamaProdManifestAsset + ".sig"},
			}},
			map[string]any{"tag_name": "test-" + incompleteSource, "assets": []map[string]any{
				{"id": 30, "name": llamaProdManifestAsset},
			}},
		},
		"2": []any{
			map[string]any{"tag_name": "test-" + currentSource, "assets": []map[string]any{
				{"id": 20, "name": llamaProdManifestAsset}, {"id": 21, "name": llamaProdManifestAsset + ".sig"},
			}},
		},
	}
	client := &http.Client{Transport: llamaProofTransport(func(r *http.Request) (*http.Response, error) {
		page := r.URL.Query().Get("page")
		body, err := json.Marshal(data[page])
		if err != nil {
			return nil, err
		}
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body)))}
		if page == "1" {
			resp.Header.Set("Link", `<https://example.invalid/releases?page=2>; rel="next"`)
		}
		return resp, nil
	})}
	current, err := currentLlamaProof(context.Background(), client, "https://example.invalid/releases", llamaProdManifestAsset)
	if err != nil || current.source != currentSource || current.id != 20 {
		t.Fatalf("incorrect current publication: %+v, %v", current, err)
	}
}
