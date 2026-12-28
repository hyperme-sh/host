package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/runtime"
)

func TestLocalWorkloadPreflightUsesApprovedFileWithoutEnrollment(t *testing.T) {
	state := t.TempDir()
	model, hash := writeTestGGUF(t, state)
	r := WorkloadPreflight{PlanSHA256: strings.Repeat("a", 64), CatalogID: "reviewed-model",
		ImageRef: certTestPin, ModelPath: model, FileHash: hash, ContextTokens: 2048}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		if json.NewDecoder(req.Body).Decode(&body) != nil || body.Model != r.CatalogID {
			t.Error("wrong model alias")
		}
		time.Sleep(3 * time.Millisecond)
		writeJSON(w, 200, map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "ready"}}}, "usage": map[string]int{"completion_tokens": 4}})
	}))
	defer server.Close()
	var calls []string
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return []byte("local-preflight"), nil
	}
	receipt, err := runLocalWorkloadPreflight(context.Background(), r, state, run, server.URL, DefaultEnvFile)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Request != r || !receipt.CleanupComplete || receipt.SampleMS <= 0 {
		t.Fatalf("%+v", receipt)
	}
	joined := strings.Join(calls, "\n")
	for _, part := range []string{r.ImageRef, model, "127.0.0.1:18080:8080", "LLAMA_ARG_CTX_SIZE=2048", "stop local-preflight"} {
		if !strings.Contains(joined, part) {
			t.Fatalf("missing %q in %s", part, joined)
		}
	}
	entries, err := os.ReadDir(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "model.gguf" && entry.Name() != ".hypermesh-cache.lock" {
			t.Fatal("local check changed enrollment/state")
		}
	}
}

func TestLocalWorkloadPreflightRefusesAnyLeaseState(t *testing.T) {
	for _, contents := range []string{"broken", `{"lease_id":"active"}`, "null"} {
		state := t.TempDir()
		model, hash := writeTestGGUF(t, state)
		if err := os.WriteFile(filepath.Join(state, leaseFile), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		r := WorkloadPreflight{PlanSHA256: strings.Repeat("a", 64), CatalogID: "reviewed-model",
			ImageRef: certTestPin, ModelPath: model, FileHash: hash, ContextTokens: 4096}
		run := func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("Docker called with lease state")
			return nil, nil
		}
		if _, err := RunWorkloadPreflight(context.Background(), r, state, run); err == nil {
			t.Fatal("lease state ignored")
		}
	}
}

func TestLocalFullContextFailureStillCleans(t *testing.T) {
	for _, pass := range []bool{true, false} {
		state := t.TempDir()
		model, hash := writeTestGGUF(t, state)
		r := WorkloadPreflight{PlanSHA256: strings.Repeat("a", 64), CatalogID: "reviewed-model",
			ImageRef: certTestPin, ModelPath: model, FileHash: hash, ContextTokens: 512, FullContext: true}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch req.URL.Path {
			case "/props":
				writeJSON(w, 200, map[string]any{"default_generation_settings": map[string]int{"n_ctx": 512}, "total_slots": 1})
			case "/tokenize":
				writeJSON(w, 200, map[string]any{"tokens": []int{123}})
			case "/completion":
				time.Sleep(2 * time.Millisecond)
				writeJSON(w, 200, map[string]any{"model": "/models/model.gguf", "tokens_evaluated": 496, "tokens_predicted": map[bool]int{true: 16, false: 15}[pass],
					"truncated": !pass, "stop": true, "stop_type": "limit", "generation_settings": map[string]int{"n_ctx": 512}})
			default:
				time.Sleep(2 * time.Millisecond)
				writeJSON(w, 200, map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "ready"}}}, "usage": map[string]int{"completion_tokens": 4}})
			}
		}))
		var calls []string
		run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			return []byte("context-container"), nil
		}
		receipt, err := runLocalWorkloadPreflight(context.Background(), r, state, run, server.URL, DefaultEnvFile)
		server.Close()
		if (err == nil) != pass {
			t.Fatalf("pass=%v receipt=%+v err=%v", pass, receipt, err)
		}
		if pass && (receipt.ContextFit == nil || !receipt.ContextFit.ValidFor(512)) {
			t.Fatal("context evidence missing")
		}
		joined := strings.Join(calls, "\n")
		if !strings.Contains(joined, "LLAMA_ARG_N_PARALLEL=1") || !strings.Contains(joined, "stop context-container") || !strings.Contains(joined, "rm hypermesh-") {
			t.Fatalf("missing single-slot setup/cleanup: %s", joined)
		}
	}
}

func TestLocalWorkloadUsesInstalledSigningTrust(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.env")
	fingerprint := strings.Repeat("a", 40)
	t.Setenv("HYPERMESH_UPDATE_FINGERPRINTS", strings.Repeat("b", 40))
	raw := "HYPERMESH_UPDATE_PUBKEY=\"/etc/hypermesh/local-update.asc\"\n" +
		"HYPERMESH_UPDATE_FINGERPRINTS=\"" + fingerprint + "\"\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	key, allowed, err := installedRuntimeTrust(path)
	if err != nil || key != "/etc/hypermesh/local-update.asc" || len(allowed) != 1 ||
		allowed[0] != strings.ToUpper(fingerprint) {
		t.Fatalf("unexpected signing trust: %q %v %v", key, allowed, err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, _, err := installedRuntimeTrust(path); err == nil {
		t.Fatal("accepted signing trust from a writable environment file")
	}
}

func TestMeasurementImageBinding(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		expected   string
		signed, ok bool
	}{
		{"", true, true}, {digest, true, true}, {strings.Repeat("b", 64), true, false}, {digest, false, false},
	} {
		var measured string
		verify := measurementVerifier(tc.expected, &measured, func(context.Context, string, string, string) error {
			if !tc.signed {
				return os.ErrPermission
			}
			return nil
		})
		err := verify(context.Background(), "ref", "sha256:"+digest, "revision")
		if (err == nil) != tc.ok || (tc.ok && measured != digest) || (!tc.ok && measured != "") {
			t.Fatal(tc, err, measured)
		}
	}
}

func TestMeasurementRejectsUnmanagedPinBeforeDocker(t *testing.T) {
	_, err := RunMeasurementPreflight(context.Background(), WorkloadPreflight{ImageRef: certTestPin}, t.TempDir(), nil, "")
	if err != runtime.ErrFleetIdentity {
		t.Fatal(err)
	}
}
