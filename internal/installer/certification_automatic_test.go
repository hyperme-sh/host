//go:build linux || darwin

package installer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutomaticNativeInputs(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, test := range []struct {
		name, registration, model, binary string
		valid                             bool
	}{
		{name: "missing"},
		{name: "invalid digest", registration: "approved", model: "/var/lib/model.gguf", binary: "/usr/bin/llama-bench"},
		{name: "relative model", registration: digest, model: "model.gguf", binary: "/usr/bin/llama-bench"},
		{name: "relative runtime", registration: digest, model: "/var/lib/model.gguf", binary: "llama-bench"},
		{name: "provisioned", registration: digest, model: "/var/lib/model.gguf", binary: "/usr/bin/llama-bench", valid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HYPERMESH_NATIVE_REGISTRATION_PLAN_SHA", test.registration)
			t.Setenv("HYPERMESH_NATIVE_MODEL_FILE", test.model)
			t.Setenv("HYPERMESH_NATIVE_RUNTIME_FILE", test.binary)
			registration, model, binary, err := automaticNativeInputs()
			if (err == nil) != test.valid {
				t.Fatalf("unexpected validation result: %v", err)
			}
			if test.valid && (registration != test.registration || model != test.model || binary != test.binary) {
				t.Fatal("provisioned inputs changed")
			}
		})
	}
}

func TestMissingNativeInputFileUsesEnvironment(t *testing.T) {
	digest := strings.Repeat("a", 64)
	t.Setenv("HYPERMESH_NATIVE_REGISTRATION_PLAN_SHA", digest)
	t.Setenv("HYPERMESH_NATIVE_MODEL_FILE", "/var/lib/model.gguf")
	t.Setenv("HYPERMESH_NATIVE_RUNTIME_FILE", "/usr/bin/llama-bench")
	inputs, err := readNativeProvisionedInputs(t.TempDir())
	if err != nil || inputs.Registration != digest || inputs.Model != "/var/lib/model.gguf" {
		t.Fatalf("expected provisioned environment fallback: %v", err)
	}
}

func TestManagedHaloPendingPlanAfterAgentUpdate(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	shape := "sha256:" + digest
	old := "sha256:" + strings.Repeat("b", 64)
	current := "sha256:" + strings.Repeat("c", 64)
	for _, reference := range []bool{false, true} {
		selectPath := func(environment string) string {
			t.Helper()
			path, err := automaticNativePlanPath(dir, shape, digest, environment, reference)
			if err != nil {
				t.Fatal(err)
			}
			return path
		}
		pending := selectPath(old)
		data, err := json.Marshal(nativePlan{Schema: 1, RegistrationSHA: digest, AutomaticShape: shape, Environment: old, FirstReference: reference})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pending, data, 0600); err != nil {
			t.Fatal(err)
		}
		if selectPath(old) != pending || selectPath("") != pending {
			t.Fatal("lost retry identity")
		}
		if selectPath(current) == pending {
			t.Fatal("stale pending request blocks current inventory")
		}
		if selectPath(old) != pending {
			t.Fatal("prior journal lost")
		}
	}
}
