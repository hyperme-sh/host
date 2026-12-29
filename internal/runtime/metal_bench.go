package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/update"
)

// StageTestMetalBench resolves the same signed TEST pointer as the container
// runner. The native collector verifies the signature and Mach-O before use.
func StageTestMetalBench(ctx context.Context, dir, state, expected string) (string, string, error) {
	channel, key, fps := update.InstalledMacUpdateTrust()
	if channel != "test" || len(key) == 0 || len(fps) == 0 {
		return "", "", errors.New("missing TEST Metal trust")
	}
	client := &http.Client{Timeout: 90 * time.Second}
	current, err := currentLlamaProof(ctx, client, llamaPointerAPI, llamaActionsAPI, channel, llamaManifestAsset, func(payload, signature []byte) error { return update.VerifySignature(payload, signature, key, fps) })
	if err != nil {
		return "", "", err
	}
	digest, err := current.metalDigest(expected)
	if err != nil {
		return "", "", err
	}
	if err := advanceLlamaChannelFloor(state, channel, current.id); err != nil {
		return "", "", err
	}
	return stageMetalAsset(ctx, client, llamaTestRelease+current.source+"/llama-bench-darwin-arm64", dir, digest)
}

func (p llamaProof) metalDigest(expected string) (string, error) {
	// Legacy pointers are safe only with an explicit assignment pin.
	if p.metalBench == "" && expected != "" {
		return expected, nil
	}
	if len(p.metalBench) != 64 || (expected != "" && expected != p.metalBench) {
		return "", errors.New("missing or conflicting signed Metal identity")
	}
	return p.metalBench, nil
}

func stageMetalAsset(ctx context.Context, client *http.Client, url, dir, expected string) (string, string, error) {
	sig, err := fetchLlamaProof(ctx, client, url+".test.sig")
	if err != nil {
		return "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", errors.New("Metal executable unavailable")
	}
	path := filepath.Join(dir, "llama-bench")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return "", "", err
	}
	h := sha256.New()
	const limit = 256 << 20
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	observed := fmt.Sprintf("%x", h.Sum(nil))
	if err = f.Close(); err != nil || copyErr != nil || n == 0 || n > limit || (expected != "" && observed != expected) {
		return "", "", errors.New("Metal executable identity mismatch")
	}
	if err = os.WriteFile(path+".test.sig", sig, 0600); err != nil {
		return "", "", err
	}
	return path, observed, os.Chmod(path, 0700)
}
