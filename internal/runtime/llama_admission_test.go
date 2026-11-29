package runtime

import (
	"context"
	"errors"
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
			verify := func(_ context.Context, gotID, gotSource string) error {
				if gotID != imageID || gotSource != source || len(calls) != 3 {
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
		{"matching", `{"schema":1,"channel":"ghcr.io/hyperme-sh/llama-runtime:test","source_sha":"source","image_id":"selected"}`, true},
		{"other channel", `{"schema":1,"channel":"ghcr.io/hyperme-sh/llama-runtime:prod","source_sha":"source","image_id":"selected"}`, false},
		{"other source", `{"schema":1,"channel":"ghcr.io/hyperme-sh/llama-runtime:test","source_sha":"old","image_id":"selected"}`, false},
		{"other image", `{"schema":1,"channel":"ghcr.io/hyperme-sh/llama-runtime:test","source_sha":"source","image_id":"modified"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := matchLlamaManifest([]byte(tc.manifest), "selected", "source"); (err == nil) != tc.ok {
				t.Fatalf("unexpected binding result: %v", err)
			}
		})
	}
}
