package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/update"
)

const llamaRepository = "ghcr.io/hyperme-sh/llama-runtime"
const llamaTestImage = llamaRepository + ":test"
const llamaReleaseAPI = "https://api.github.com/repos/hyperme-sh/host/releases"
const llamaTestRelease = "https://github.com/hyperme-sh/host/releases/download/test-"
const llamaManifestAsset = "llama-runtime-image.json"
const llamaProdManifestAsset = "llama-runtime-prod-image.json"

var fullContainerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var fullSourceRevision = regexp.MustCompile(`^[a-f0-9]{40}$`)
var llamaVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

type WorkloadImageVerifier func(ctx context.Context, ref, imageID, source string) error

type llamaProof struct {
	source string
	name   string
	id     int64
}

type llamaRelease struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	} `json:"assets"`
}

// NewLlamaImageVerifier uses the same independently installed trust as Host updates.
func NewLlamaImageVerifier(keyPath string, fingerprints []string) WorkloadImageVerifier {
	client := &http.Client{Timeout: 15 * time.Second}
	var mu sync.Mutex
	highest := make(map[string]int64)
	return func(ctx context.Context, ref, imageID, source string) error {
		tag, ok := llamaChannelTag(ref)
		if !ok || !fullSourceRevision.MatchString(source) || !containerImageID.MatchString(imageID) {
			return errors.New("invalid llama runtime identity")
		}
		key, err := os.ReadFile(keyPath)
		if err != nil || len(fingerprints) == 0 {
			return errors.New("llama runtime signing trust is unavailable")
		}
		if llamaVersion.MatchString(tag) {
			var release llamaRelease
			_, err := readLlamaReleases(ctx, client, llamaReleaseAPI+"/tags/test-"+source, &release)
			if err != nil {
				return err
			}
			if check := release.proof(llamaManifestAsset); check.id != 0 {
				if err := verifyLlamaProof(ctx, client, key, fingerprints, check, "test", tag, imageID); err == nil {
					return nil
				}
			}
			return verifyLlamaProof(ctx, client, key, fingerprints, release.proof(llamaProdManifestAsset), "prod", tag, imageID)
		}
		channel, asset := "test", llamaManifestAsset
		switch tag {
		case "test":
		case "prod", "latest":
			channel, asset = "prod", llamaProdManifestAsset
		default:
			return errors.New("llama runtime tag is not an official channel or version")
		}
		current, err := currentLlamaProof(ctx, client, llamaReleaseAPI, asset)
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		if current.source != source || current.id < highest[channel] {
			return errors.New("llama runtime image does not match the current channel publication")
		}
		if err := verifyLlamaProof(ctx, client, key, fingerprints, current, channel, tag, imageID); err != nil {
			return err
		}
		highest[channel] = current.id
		return nil
	}
}

func (r llamaRelease) proof(name string) llamaProof {
	source, ok := strings.CutPrefix(r.Tag, "test-")
	if !ok || !fullSourceRevision.MatchString(source) {
		return llamaProof{}
	}
	var proofID int64
	signed := false
	for _, asset := range r.Assets {
		switch asset.Name {
		case name:
			proofID = asset.ID
		case name + ".sig":
			signed = asset.ID > 0
		}
	}
	if proofID <= 0 || !signed {
		return llamaProof{}
	}
	return llamaProof{source, name, proofID}
}

// GitHub's release service is independent of container tag writes. Select the
// most recently attached complete pointer and verify its signed asset identity.
func currentLlamaProof(ctx context.Context, client *http.Client, base, name string) (llamaProof, error) {
	var current llamaProof
	for page := 1; page <= 30; page++ {
		var releases []llamaRelease
		next, err := readLlamaReleases(ctx, client, fmt.Sprintf("%s?per_page=100&page=%d", base, page), &releases)
		if err != nil {
			return llamaProof{}, err
		}
		for _, release := range releases {
			if proof := release.proof(name); proof.id > current.id {
				current = proof
			}
		}
		if !next {
			if current.id == 0 {
				return llamaProof{}, errors.New("current signed llama runtime publication is unavailable")
			}
			return current, nil
		}
	}
	return llamaProof{}, errors.New("llama runtime release pagination limit exceeded")
}

func readLlamaReleases(ctx context.Context, client *http.Client, url string, out any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("read llama runtime publication: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("llama runtime release lookup failed (HTTP %d)", resp.StatusCode)
	}
	const maxReleases = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReleases+1))
	if err != nil || len(raw) > maxReleases || json.Unmarshal(raw, out) != nil {
		return false, errors.New("invalid llama runtime release response")
	}
	return strings.Contains(resp.Header.Get("Link"), `rel="next"`), nil
}

func llamaChannelTag(ref string) (string, bool) {
	repository, tag, ok := strings.Cut(ref, ":")
	if !ok || strings.Contains(ref, "@") {
		return "", false
	}
	registry := strings.TrimSuffix(repository, "/llama-runtime")
	return tag, repository == llamaRepository ||
		(registry != repository && strings.HasSuffix(registry, ".azurecr.io"))
}

func verifyLlamaProof(ctx context.Context, client *http.Client, key []byte, fingerprints []string,
	proof llamaProof, channel, tag, imageID string) error {
	if proof.id == 0 {
		return errors.New("signed llama runtime proof unavailable")
	}
	base := llamaTestRelease + proof.source + "/" + proof.name
	manifest, err := fetchLlamaProof(ctx, client, base)
	if err != nil {
		return err
	}
	signature, err := fetchLlamaProof(ctx, client, base+".sig")
	if err != nil {
		return err
	}
	signed := append([]byte(fmt.Sprintf("hypermesh-llama-runtime-v1:%d\n", proof.id)), manifest...)
	if err := update.GPGVerify(signed, signature, key, fingerprints); err != nil {
		return fmt.Errorf("llama runtime signature rejected: %w", err)
	}
	return matchLlamaManifest(manifest, channel, tag, imageID, proof.source)
}

func fetchLlamaProof(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch llama runtime proof: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("llama runtime proof unavailable (HTTP %d)", resp.StatusCode)
	}
	const maxProof = 32 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxProof+1))
	if err != nil || len(data) == 0 || len(data) > maxProof {
		return nil, errors.New("invalid llama runtime proof response")
	}
	return data, nil
}

func matchLlamaManifest(raw []byte, channel, tag, imageID, source string) error {
	var manifest struct {
		Schema  int    `json:"schema"`
		Channel string `json:"channel"`
		Version string `json:"version"`
		Source  string `json:"source_sha"`
		ImageID string `json:"image_id"`
	}
	if json.Unmarshal(raw, &manifest) != nil || manifest.Schema != 1 ||
		manifest.Channel != llamaRepository+":"+channel || manifest.Source != source || manifest.ImageID != imageID ||
		!llamaVersion.MatchString(manifest.Version) || (llamaVersion.MatchString(tag) && manifest.Version != tag) {
		return errors.New("signed llama runtime manifest does not match the created container")
	}
	return nil
}

// llamaWorkloadRunner creates the tagged container without executing it, then
// verifies the exact image Docker selected before starting that container by ID.
func llamaWorkloadRunner(ref string, run DockerRunner, verify WorkloadImageVerifier) DockerRunner {
	if _, ok := llamaChannelTag(ref); !ok {
		return run
	}
	return func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) == 0 || args[0] != "run" {
			return run(ctx, args...)
		}
		if verify == nil {
			return nil, errors.New("llama runtime verifier unavailable")
		}
		detach := slices.Index(args, "-d")
		if detach < 1 {
			return nil, errors.New("invalid detached workload start")
		}
		create := append([]string{"create", "--pull=never"}, args[1:detach]...)
		create = append(create, args[detach+1:]...)
		out, err := run(ctx, create...)
		if err != nil {
			return nil, wrapDocker("create", out, err)
		}
		id := strings.TrimSpace(string(out))
		if !fullContainerID.MatchString(id) {
			return nil, errors.New("invalid created workload container ID")
		}
		started := false
		defer func() {
			if !started {
				cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_, _ = run(cleanup, "rm", "-f", id)
			}
		}()
		imageID, err := certificationImageID(ctx, run, &Handle{ContainerID: id})
		if err != nil {
			return nil, err
		}
		raw, err := run(ctx, "image", "inspect", "--format",
			`{{ index .Config.Labels "org.opencontainers.image.revision" }}`, imageID)
		source := strings.TrimSpace(string(raw))
		if err != nil || !fullSourceRevision.MatchString(source) {
			return nil, errors.New("llama runtime source label unavailable")
		}
		if err := verify(ctx, ref, imageID, source); err != nil {
			return nil, err
		}
		if out, err := run(ctx, "start", id); err != nil {
			return nil, wrapDocker("start", out, err)
		}
		started = true
		return []byte(id), nil
	}
}
