package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/update"
)

const llamaRepository = "ghcr.io/hyperme-sh/llama-runtime"
const VulkanTestImage = llamaRepository + ":latest-vulkan"
const llamaTestImage = llamaRepository + ":latest"
const llamaReleaseAPI = "https://api.github.com/repos/hyperme-sh/host/releases"
const llamaPointerAPI = "https://api.github.com/repos/hyperme-sh/host/contents/runtime-channels"
const llamaActionsAPI = "https://api.github.com/repos/hyperme-sh/host/actions"
const llamaPointerBranch = "llama-runtime-channels"
const llamaTestRelease = "https://github.com/hyperme-sh/host/releases/download/test-"
const llamaManifestAsset = "llama-runtime-image.json"
const llamaProdManifestAsset = "llama-runtime-prod-image.json"
const llamaPointerSignatureDomain = "hypermesh-llama-channel-pointer-v1\n"

var fullContainerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var fullSourceRevision = regexp.MustCompile(`^[a-f0-9]{40}$`)
var llamaVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

var llamaVariantTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+-[a-zA-Z0-9.-]+$`)

type WorkloadImageVerifier func(ctx context.Context, ref, imageID, source string) error

type llamaProof struct {
	metalBench string
	source     string
	name       string
	id         int64
}

type llamaRelease struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	} `json:"assets"`
}

// NewLlamaImageVerifier uses the same independently installed trust as Host updates.
func NewLlamaImageVerifier(keyPath string, fingerprints []string, stateDir string) WorkloadImageVerifier {
	client := &http.Client{Timeout: 15 * time.Second}
	return func(ctx context.Context, ref, imageID, source string) error {
		tag, ok := llamaChannelTag(ref)
		if !ok || !fullSourceRevision.MatchString(source) || !containerImageID.MatchString(imageID) {
			return errors.New("invalid llama runtime identity")
		}
		key, err := os.ReadFile(keyPath)
		if err != nil || len(fingerprints) == 0 {
			return errors.New("llama runtime signing trust is unavailable")
		}
		if llamaVersion.MatchString(tag) || llamaVariantTag.MatchString(tag) || containerImageID.MatchString(tag) {
			var release llamaRelease
			err := readLlamaJSON(ctx, client, llamaReleaseAPI+"/tags/test-"+source, "application/vnd.github+json", &release)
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
		channel, asset := llamaMovingProof(tag)
		if channel == "" {
			return errors.New("llama runtime tag is not an official channel or version")
		}
		current, err := currentLlamaProof(ctx, client, llamaPointerAPI, llamaActionsAPI, channel, asset, func(payload, signature []byte) error {
			return update.VerifySignature(payload, signature, key, fingerprints)
		})
		if err != nil {
			return err
		}
		if current.source != source {
			return errors.New("llama runtime image does not match the current channel publication")
		}
		if err := verifyLlamaProof(ctx, client, key, fingerprints, current, channel, tag, imageID); err != nil {
			return err
		}
		return advanceLlamaChannelFloor(stateDir, channel, current.id)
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
	return llamaProof{source: source, name: name, id: proofID}
}

var (
	errPointerSignature  = errors.New("llama runtime pointer signature rejected")
	errChannelCheckpoint = errors.New("llama runtime checkpoint unavailable")
)

func currentLlamaProof(ctx context.Context, client *http.Client, base, actions, channel, name string,
	verify func(payload, signature []byte) error) (llamaProof, error) {
	var signed struct {
		Payload   []byte `json:"payload"`
		Signature []byte `json:"signature"`
	}
	url := base + "/" + channel + ".json?ref=" + llamaPointerBranch
	if err := readLlamaJSON(ctx, client, url, "application/vnd.github.raw+json", &signed); err != nil {
		return llamaProof{}, err
	}
	if len(signed.Payload) == 0 || len(signed.Signature) == 0 {
		return llamaProof{}, errors.New("llama runtime pointer signature is unavailable")
	}
	if err := verify(append([]byte(llamaPointerSignatureDomain), signed.Payload...), signed.Signature); err != nil {
		return llamaProof{}, fmt.Errorf("%w: %w", errPointerSignature, err)
	}
	var pointer struct {
		MetalBench string `json:"metal_bench_sha256"`
		Channel    string `json:"channel"`
		Source     string `json:"source_sha"`
		AssetID    int64  `json:"asset_id"`
		RunNumber  int64  `json:"run_number"`
	}
	if json.Unmarshal(signed.Payload, &pointer) != nil || pointer.Channel != channel ||
		!fullSourceRevision.MatchString(pointer.Source) || pointer.AssetID <= 0 || pointer.RunNumber <= 0 {
		return llamaProof{}, errors.New("invalid current llama runtime pointer")
	}
	if err := checkLlamaCheckpoint(ctx, client, actions, channel, pointer.Source, pointer.RunNumber); err != nil {
		return llamaProof{}, fmt.Errorf("%w: %w", errChannelCheckpoint, err)
	}
	return llamaProof{source: pointer.Source, name: name, id: pointer.AssetID, metalBench: pointer.MetalBench}, nil
}

// A moving tag can be advanced by a newer publication across agent restarts.
// Use a separate lock per channel to serialize readers and writers, including
// installer preflight and the running agent.
func advanceLlamaChannelFloor(stateDir, channel string, id int64) error {
	if !filepath.IsAbs(stateDir) {
		return errors.New("llama runtime rollback state is unavailable")
	}
	path := filepath.Join(stateDir, "llama-runtime-"+channel+".floor")
	unlock, err := update.LockProfile(path + ".lock")
	if err != nil {
		return fmt.Errorf("lock llama runtime rollback state: %w", err)
	}
	defer unlock()

	switch raw, err := os.ReadFile(path); {
	case err == nil:
		floor, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || floor <= 0 {
			return errors.New("invalid llama runtime rollback state")
		}
		if id < floor {
			return errors.New("llama runtime channel publication would roll back")
		}
		if id == floor {
			return nil
		}
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("read llama runtime rollback state: %w", err)
	}
	return writeLlamaChannelFloor(stateDir, path, id)
}

func writeLlamaChannelFloor(stateDir, path string, id int64) error {
	file, err := os.CreateTemp(stateDir, ".llama-runtime-floor-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := fmt.Fprintln(file, id); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(stateDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Only retry an idempotent metadata GET. Never retry a denied or invalid proof.
func fetchLlamaPublication(client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if resp.Header.Get("Retry-After") != "" {
			return resp, nil
		}
		resp.Body.Close()
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-timer.C:
			return client.Do(req.Clone(req.Context()))
		}
	default:
		return resp, nil
	}
}

func readLlamaJSON(ctx context.Context, client *http.Client, url, accept string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := fetchLlamaPublication(client, req)
	if err != nil {
		return fmt.Errorf("read llama runtime publication: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("llama runtime publication lookup failed (HTTP %d)", resp.StatusCode)
	}
	const maxReleases = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReleases+1))
	if err != nil || len(raw) > maxReleases || json.Unmarshal(raw, out) != nil {
		return errors.New("invalid llama runtime publication response")
	}
	return nil
}

// ManagedLlamaImage reports whether startup uses signed llama image admission.
func ManagedLlamaImage(ref string) bool {
	_, ok := llamaChannelTag(ref)
	return ok
}

func llamaChannelTag(ref string) (string, bool) {
	name, digest, pinned := strings.Cut(ref, "@")
	repository, tag, _ := strings.Cut(name, ":")
	if pinned {
		// Docker resolves the digest. Verify the created container's exact
		// configuration against the signed release for its source revision.
		tag = digest
	}
	registry := strings.TrimSuffix(repository, "/llama-runtime")
	return tag, repository == llamaRepository ||
		(registry != repository && strings.HasSuffix(registry, ".azurecr.io"))
}

func llamaMovingProof(tag string) (channel, asset string) {
	switch tag {
	case "latest", "latest-vulkan", "test":
		return "test", llamaManifestAsset
	case "prod":
		return "prod", llamaProdManifestAsset
	default:
		return "", ""
	}
}

func expectedManifestChannels(logical, tag string) []string {
	switch logical {
	case "test":
		return []string{
			llamaRepository + ":latest",
			llamaRepository + ":test",
		}
	case "prod":
		channels := []string{llamaRepository + ":prod"}
		if llamaVersion.MatchString(tag) {
			channels = append(channels, llamaRepository+":"+tag)
		}
		return channels
	default:
		return nil
	}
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
	if err := update.VerifySignature(signed, signature, key, fingerprints); err != nil {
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
		Schema         int    `json:"schema"`
		Channel        string `json:"channel"`
		Version        string `json:"version"`
		Source         string `json:"source_sha"`
		ImageID        string `json:"image_id"`
		PlatformDigest string `json:"platform_digest"`
		Variants       map[string]struct {
			Channel       string `json:"channel"`
			MovingChannel string `json:"moving_channel"`
			Architecture  string `json:"architecture"`
			Digest        string `json:"digest"`
			ImageID       string `json:"image_id"`
		} `json:"variants"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return errors.New("invalid signed llama runtime manifest")
	}
	if tag == "latest-vulkan" {
		v := manifest.Variants[BackendLlamaCppVulkan]
		if channel != "test" || v.Architecture != "amd64" || v.MovingChannel != VulkanTestImage || v.ImageID == "" {
			return errors.New("missing signed TEST Vulkan channel")
		}
		manifest.ImageID = v.ImageID
		// variants.sh reads config.digest directly from the signed single-platform manifest.
		// The containerd store can report that manifest instead of the config.
		if containerImageID.MatchString(v.ImageID) && containerImageID.MatchString(v.Digest) && imageID == v.Digest {
			manifest.ImageID = v.Digest
		}
	} else if llamaVariantTag.MatchString(tag) {
		// Only a signed variant can name a backend-specific version tag.
		// Never substitute the base image or infer a channel from a suffix.
		matches := 0
		for _, variant := range manifest.Variants {
			if variant.Channel == llamaRepository+":"+tag {
				matches++
				manifest.ImageID = variant.ImageID
			}
		}
		if matches != 1 || !strings.HasPrefix(tag, manifest.Version+"-") {
			return errors.New("signed llama runtime variant does not match the requested version tag")
		}
		tag = manifest.Version
	} else if containerImageID.MatchString(tag) {
		// A digest pin selects an additional backend only when both its
		// registry manifest and its local image configuration agree.
		for _, variant := range manifest.Variants {
			if variant.Digest == tag && variant.ImageID == imageID {
				manifest.ImageID = variant.ImageID
				break
			}
		}
		tag = manifest.Version
	} else if containerImageID.MatchString(manifest.ImageID) && containerImageID.MatchString(manifest.PlatformDigest) && imageID == manifest.PlatformDigest {
		// Docker's containerd store can identify the base image by its
		// platform manifest. Both identities come from the same signed proof.
		manifest.ImageID = manifest.PlatformDigest
	}
	allowedChannels := expectedManifestChannels(channel, tag)
	if manifest.Schema != 1 || len(allowedChannels) == 0 ||
		!slices.Contains(allowedChannels, manifest.Channel) || manifest.Source != source || manifest.ImageID != imageID ||
		!llamaVersion.MatchString(manifest.Version) || (llamaVersion.MatchString(tag) && manifest.Version != tag) {
		return errors.New("signed llama runtime manifest does not match the created container")
	}
	return nil
}

var ErrFleetIdentity = errors.New("fleet benchmark image identity mismatch")

func (s Spec) workloadRunner(ref, backend, arch string, run DockerRunner, verify WorkloadImageVerifier) DockerRunner {
	if !s.FleetBenchmark {
		return llamaWorkloadRunner(ref, backend, arch, run, verify)
	}
	if _, ok := llamaChannelTag(ref); !ok || verify == nil {
		return func(context.Context, ...string) ([]byte, error) { return nil, ErrFleetIdentity }
	}
	return llamaWorkloadRunner(ref, backend, arch, run, func(ctx context.Context, ref, imageID, source string) error {
		if s.ApprovedImageID != "" && s.ApprovedImageID != imageID {
			return ErrFleetIdentity
		}
		return verify(ctx, ref, imageID, source)
	})
}

// llamaWorkloadRunner creates the tagged container without executing it, then
// verifies the exact image Docker selected before starting that container by ID.
func llamaWorkloadRunner(ref, backend, arch string, run DockerRunner, verify WorkloadImageVerifier) DockerRunner {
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
			`{{.Os}}/{{.Architecture}}|{{ index .Config.Labels "sh.hyperme.runtime.backend" }}|{{ index .Config.Labels "org.opencontainers.image.revision" }}`, imageID)
		parts := strings.Split(strings.TrimSpace(string(raw)), "|")
		if err != nil || len(parts) != 3 || parts[0] != "linux/"+arch {
			return nil, errors.New("llama runtime platform mismatch")
		}
		// The original signed ARM64 channel predates labels and only built Jetson CUDA.
		actual := parts[1]
		if actual == "" && arch == "arm64" {
			actual = BackendCUDAJetson
		}
		if actual == "" || actual != NormalizeBackend(backend) {
			return nil, errors.New("llama runtime backend mismatch")
		}
		source := parts[2]
		if !fullSourceRevision.MatchString(source) {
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
