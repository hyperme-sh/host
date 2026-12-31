package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/api"
)

type enrollmentRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip enrollmentRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return roundTrip(req)
}

func TestManagedEnrollmentRetryUsesSameVerifier(t *testing.T) {
	cfg := Config{
		StateDir:        t.TempDir(),
		ControlPlaneURL: "https://production.example",
		TenantID:        "4592ac2e-5786-4100-a324-c06ceaff6211",
		ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263",
		HostName:        "example-host", EnrollToken: "test-provisioning-token",
	}
	client := api.NewClient(cfg.ControlPlaneURL, cfg.TenantID)
	var calls []api.ManagedEnrollRequest
	a := &Agent{cfg: cfg, client: client}
	client.HTTP.Transport = enrollmentRoundTripper(func(req *http.Request) (*http.Response, error) {
		if sell := a.effectiveSell(); sell.SellState != api.SellSelling || sell.Until != "" {
			t.Fatalf("managed enrollment contacted Plane without unadvertised posture: %+v", sell)
		}
		if req.URL.Path != api.PathEnroll+"/"+cfg.ManagedDeviceID {
			t.Fatalf("unexpected scoped path: %s", req.URL.Path)
		}
		var submitted api.ManagedEnrollRequest
		if err := json.NewDecoder(req.Body).Decode(&submitted); err != nil {
			t.Fatal(err)
		}
		calls = append(calls, submitted)
		if len(calls) == 1 {
			return nil, fmt.Errorf("response lost")
		}
		return &http.Response{StatusCode: 204, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	dir := t.TempDir()
	if _, err := a.enrollManaged(context.Background(), dir, "example-public-key"); err == nil {
		t.Fatal("lost response was reported as success")
	}
	restored := &Agent{cfg: cfg, client: client}
	result, err := restored.enrollManaged(context.Background(), dir, "example-public-key")
	if err != nil || result.DeviceID != cfg.ManagedDeviceID || !strings.HasPrefix(result.DeviceSecret, "hm_dev_") {
		t.Fatalf("retry did not restore the managed credential: %v", err)
	}
	if len(calls) != 2 || calls[0] != calls[1] || len(calls[0].DeviceSecretSHA256) != 64 {
		t.Fatal("the retry changed its enrollment verifier")
	}
}

func TestManagedEnrollmentRefusesOtherStoredScopes(t *testing.T) {
	cfg := Config{ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263", ControlPlaneURL: "https://production.example"}
	state := State{DeviceID: cfg.ManagedDeviceID, DeviceSecret: "fixture"}
	if err := cfg.validateStateScope(state); err == nil {
		t.Fatal("accepted an unscoped state file for managed enrollment")
	}
	state.ManagedScope = cfg.scope()
	if err := cfg.validateStateScope(state); err != nil {
		t.Fatal(err)
	}
	cfg.ControlPlaneURL = "https://test.example"
	if err := cfg.validateStateScope(state); err == nil {
		t.Fatal("accepted a production credential for a different plane")
	}
}

func TestManagedDefaultModelPathUsesEffectiveStateDirectory(t *testing.T) {
	t.Setenv("HYPERMESH_MANAGED_DEVICE_ID", "cbb164d9-6b66-4d2f-b302-b62fd354e263")
	t.Setenv("HYPERMESH_GGUF_PATH", "")
	cfg := FromEnv()
	cfg.StateDir = t.TempDir()
	if got, want := cfg.GGUFHostPath(), filepath.Join(cfg.StateDir, "models", "model.gguf"); got != want {
		t.Fatalf("managed model path = %q, want %q", got, want)
	}
}

func TestSyntheticLabRequiresExactReceipt(t *testing.T) {
	cfg := Config{StateDir: t.TempDir(), ControlPlaneURL: "https://api.test.hyperme.sh",
		TenantID: "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d", UpdateChannel: "test",
		ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263", HostName: "agx64-1",
		WGIface: "hmtest", TestFixtureTerms: "hypermesh-terms-inline-2026-11-05-r1"}
	if !cfg.syntheticLab() || cfg.TermsPreaccepted() {
		t.Fatal("synthetic profile must not accept human terms")
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.UpdateChannel = "prod" }, func(c *Config) { c.ManagedDeviceID = "" },
		func(c *Config) { c.ControlPlaneURL = "https://other.invalid" }, func(c *Config) { c.TestFixtureTerms = "other" },
		func(c *Config) { c.TenantID = "other" },
	} {
		other := cfg
		change(&other)
		if other.syntheticLab() {
			t.Fatal("accepted wrong scope")
		}
	}
	client := api.NewClient(cfg.ControlPlaneURL, cfg.TenantID)
	a := &Agent{cfg: cfg, client: client}
	for _, tc := range []struct {
		code    int
		version string
		ok      bool
	}{{204, "", false}, {200, "other", false}, {200, cfg.TestFixtureTerms, true}} {
		client.HTTP.Transport = enrollmentRoundTripper(func(r *http.Request) (*http.Response, error) {
			var body api.ManagedEnrollRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.SyntheticTermsVersion != cfg.TestFixtureTerms {
				t.Fatal("missing fixture")
			}
			payload := fmt.Sprintf(`{"synthetic_terms_version":%q}`, tc.version)
			return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(payload))}, nil
		})
		if err := a.submitManaged(context.Background(), "public", "hm_dev_123456789abcdef"); (err == nil) != tc.ok {
			t.Fatal("wrong receipt result")
		}
	}
}

func TestSyntheticLabRestartsOnlySameSlot(t *testing.T) {
	cfg := Config{StateDir: t.TempDir(), ControlPlaneURL: "https://api.test.hyperme.sh", TenantID: "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d", UpdateChannel: "test",
		ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263", HostName: "agx64-1", WGIface: "hmtest", TestFixtureTerms: "hypermesh-terms-inline-2026-11-05-r1"}
	a := &Agent{cfg: cfg}
	if err := a.saveState(State{SyntheticTermsVersion: cfg.TestFixtureTerms, ManagedScope: cfg.scope(), DeviceID: cfg.ManagedDeviceID, DeviceSecret: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if !cfg.SyntheticLabReceiptCurrent() || EnrollmentTermsCurrent(cfg.StateDir) {
		t.Fatal("wrong receipt classification")
	}
	cfg.HostName = "different"
	if cfg.SyntheticLabReceiptCurrent() {
		t.Fatal("cross-host receipt")
	}
}

func TestAgentRefusesStaleSyntheticStateBeforeReuse(t *testing.T) {
	cfg := Config{StateDir: t.TempDir(), ControlPlaneURL: "https://api.test.hyperme.sh", TenantID: "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d", UpdateChannel: "test",
		ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263", HostName: "agx64-1", WGIface: "hmtest", TestFixtureTerms: "hypermesh-terms-inline-2026-11-05-r1"}
	a := &Agent{cfg: cfg}
	st := State{SyntheticTermsVersion: cfg.TestFixtureTerms, ManagedScope: cfg.scope(), DeviceID: cfg.ManagedDeviceID, DeviceSecret: "fixture"}
	if err := a.saveState(st); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){func(c *Config) { c.TestFixtureTerms = "" }, func(c *Config) { c.TestFixtureTerms = "different" }, func(c *Config) { c.UpdateChannel = "prod" }} {
		a.cfg = cfg
		change(&a.cfg)
		if err := a.ensureEnrolled(context.Background()); err == nil || !strings.Contains(err.Error(), "stored TEST fixture") {
			t.Fatal("accepted synthetic state outside TEST fixture scope")
		}
	}
}
