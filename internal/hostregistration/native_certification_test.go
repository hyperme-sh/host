package hostregistration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNativeCertificationResponseBinding(t *testing.T) {
	for _, kind := range []string{"pass", "nonce", "tenant", "device", "runtime", "hardware", "protocol", "selling", "physical", "expiry", "changed-reference"} {
		t.Run(kind, func(t *testing.T) {
			r := fixture(t)
			r.ClassID = "darwin-arm64-lab"
			id, _ := NewRunID()
			m := NativeManifest{InventoryEpoch: time.Now().UTC().Format(time.RFC3339Nano), SuiteID: "pack-v1", CatalogID: "mac-model", ClassID: r.ClassID, Purpose: "native-certification-v1", Protocol: NativeMetalProtocol, FileHash: "sha256:" + strings.Repeat("a", 64), RuntimeSHA256: strings.Repeat("b", 64), CollectorCommit: strings.Repeat("d", 40), Device: "MTL0", EnvironmentHash: "sha256:" + strings.Repeat("e", 64), Hardware: strings.Repeat("f", 64), OS: "darwin", Arch: "arm64", Samples: 3, GeneratedTokens: 32, ContextTokens: 4096, DecodeTokS: 40, SizeBytes: 3}
			prior := NativeRun{Manifest: m, RunID: id, ManifestSHA256: strings.Repeat("c", 64)}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				if q.Header.Get("Authorization") != "Bearer hm_dev_"+strings.Repeat("s", 32) {
					t.Error("wrong credential")
				}
				if q.URL.Path != "/api/v1/hypermesh/agent/onboarding/native-certification/result" {
					t.Error(q.URL.Path)
				}
				var body map[string]any
				json.NewDecoder(q.Body).Decode(&body)
				result := NativeRun{ProtocolVersion: 1, Nonce: body["nonce"].(string), RunID: id, TenantID: testTenant, DeviceID: r.RequestID, RequestID: r.RequestID, Manifest: m, ManifestSHA256: prior.ManifestSHA256, State: "passed", ExpiresAt: time.Now().Add(time.Hour), SellingAllowed: flagValue(false)}
				switch kind {
				case "nonce":
					result.Nonce = "old"
				case "tenant":
					result.TenantID = id
				case "device":
					result.DeviceID = id
				case "runtime":
					result.Manifest.RuntimeSHA256 = strings.Repeat("a", 64)
				case "hardware":
					result.Manifest.Hardware = strings.Repeat("a", 64)
				case "protocol":
					result.Manifest.Protocol = "cuda-http"
				case "selling":
					result.SellingAllowed = flagValue(true)
				case "physical":
					result.Manifest.PhysicalAcceptance = true
				case "expiry":
					result.ExpiresAt = time.Time{}
				case "changed-reference":
					result.Manifest.DecodeTokS = 99
				}
				json.NewEncoder(w).Encode(result)
			}))
			defer server.Close()
			c, _ := New(server.URL, testTenant)
			c.http = server.Client()
			_, err := c.ReportNativeCertification(context.Background(), r, r.RequestID, "hm_dev_"+strings.Repeat("s", 32), prior, NativeEvidence{})
			if (err == nil) != (kind == "pass") {
				t.Fatal(kind, err)
			}
		})
	}
}

func TestNativeFirstReferencePlanBinding(t *testing.T) {
	for _, purpose := range []string{NativeReferencePurpose, nativeCertificatePurpose} {
		t.Run(purpose, func(t *testing.T) {
			r := fixture(t)
			r.ClassID = "darwin-arm64-lab"
			id, _ := NewRunID()
			manifest := NativeManifest{
				InventoryEpoch: time.Now().UTC().Format(time.RFC3339Nano), SuiteID: "pack-v1",
				CatalogID: "metal-model", ClassID: r.ClassID, Purpose: purpose, Protocol: NativeMetalProtocol,
				FileHash: "sha256:" + strings.Repeat("a", 64), RuntimeSHA256: strings.Repeat("b", 64),
				CollectorCommit: strings.Repeat("d", 40), EnvironmentHash: "sha256:" + strings.Repeat("e", 64),
				Hardware: strings.Repeat("f", 64), Device: "MTL0", OS: "darwin", Arch: "arm64",
				Samples: 3, GeneratedTokens: 32, ContextTokens: 4096, SizeBytes: 3,
			}
			if purpose == nativeCertificatePurpose {
				manifest.DecodeTokS = 40
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				var body struct {
					FirstReference bool   `json:"first_reference"`
					Automatic      bool   `json:"automatic"`
					Nonce          string `json:"nonce"`
				}
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil || !body.FirstReference || !body.Automatic || !strings.HasSuffix(req.URL.Path, "/plan") {
					t.Error("first-reference planning request omitted its purpose")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				json.NewEncoder(w).Encode(NativeRun{
					ProtocolVersion: 1, Nonce: body.Nonce, RunID: id, TenantID: testTenant,
					DeviceID: r.RequestID, RequestID: r.RequestID, Manifest: manifest,
					ManifestSHA256: strings.Repeat("c", 64), State: "planned",
					ExpiresAt: time.Now().Add(time.Hour), SellingAllowed: flagValue(false),
				})
			}))
			defer server.Close()
			client, _ := New(server.URL, testTenant)
			client.http = server.Client()
			_, err := client.PlanAutomaticNativeReference(context.Background(), r, r.RequestID,
				"hm_dev_"+strings.Repeat("s", 32), id, manifest.EnvironmentHash, manifest.Hardware)
			if (err == nil) != (purpose == NativeReferencePurpose) {
				t.Fatalf("purpose %s: %v", purpose, err)
			}
		})
	}
}

func TestNativeVulkanManifestBindsHardwareClassAndDevice(t *testing.T) {
	for _, alias := range []string{"halo395-1", "halo495-1", "Halo395-1", "HALO495-1"} {
		t.Run(alias, func(t *testing.T) {
			m := NativeManifest{
				InventoryEpoch: time.Now().UTC().Format(time.RFC3339Nano), SuiteID: "pack-v1",
				CatalogID: "halo-model", ClassID: "amd-halo-vulkan-lab", HardwareClassID: haloNativeClass(alias),
				Purpose: nativeCertificatePurpose, Protocol: NativeVulkanProtocol,
				FileHash: "sha256:" + strings.Repeat("a", 64), RuntimeSHA256: strings.Repeat("b", 64),
				CollectorCommit: strings.Repeat("d", 40), EnvironmentHash: "sha256:" + strings.Repeat("e", 64),
				Hardware: strings.Repeat("f", 64), Device: "Vulkan0", OS: "linux", Arch: "amd64",
				Samples: 3, GeneratedTokens: 32, ContextTokens: 4096, DecodeTokS: 40, SizeBytes: 3,
			}
			if err := m.Validate(); err != nil {
				t.Fatal(err)
			}
			reference := m
			reference.Purpose, reference.DecodeTokS = NativeReferencePurpose, 0
			if err := reference.Validate(); err != nil {
				t.Fatalf("TEST Vulkan reference rejected: %v", err)
			}
			reference.ClassID = reference.HardwareClassID
			if reference.Validate() == nil {
				t.Fatal("accepted first-reference collection for a production hardware class")
			}
			reference.ShapeSignature = "sha256:" + strings.Repeat("9", 64)
			reference.CatalogID = "native-llama-3.1-8b-q4-" + reference.ClassID
			if err := reference.Validate(); err != nil {
				t.Fatal(err)
			}
			reference.CatalogID = "other"
			if reference.Validate() == nil {
				t.Fatal("accepted unrelated reference catalog")
			}
			wrong := m
			wrong.Device = "MTL0"
			if wrong.Validate() == nil {
				t.Fatal("accepted Metal device in a Vulkan assignment")
			}
			wrong = m
			wrong.ClassID = "amd-ryzen-ai-max-495"
			wrong.HardwareClassID = "amd-ryzen-ai-max-395"
			if wrong.Validate() == nil {
				t.Fatal("accepted mismatched Halo classes")
			}
		})
	}
}

func TestAutomaticBenchmarkRequiresExplicitMissingReference(t *testing.T) {
	for _, detail := range []string{"Native benchmark reference required", "Existing native benchmark reference is unverified", "Wait for the active lease"} {
		t.Run(detail, func(t *testing.T) {
			r := fixture(t)
			r.ClassID = "darwin-arm64-lab"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.WriteHeader(http.StatusConflict)
				json.NewEncoder(w).Encode(map[string]string{"detail": detail})
			}))
			defer server.Close()
			client, _ := New(server.URL, testTenant)
			client.http = server.Client()
			id, _ := NewRunID()
			_, err := client.PlanAutomaticNativeCertification(context.Background(), r, r.RequestID,
				"hm_dev_"+strings.Repeat("s", 32), id, "sha256:"+strings.Repeat("e", 64), strings.Repeat("f", 64))
			if errors.Is(err, ErrNativeBenchmarkRequired) != (detail == "Native benchmark reference required") {
				t.Fatalf("unexpected benchmark fallback for %q: %v", detail, err)
			}
		})
	}
}

func TestManagedHaloMachineBinding(t *testing.T) {
	const device = "cbb164d9-6b66-4d2f-b302-b62fd354e263"
	for alias, class := range map[string]string{"halo395-1": "amd-ryzen-ai-max-395", "halo495-1": "amd-ryzen-ai-max-495"} {
		r, err := ManagedHaloRequest(alias, device)
		if err != nil || r.RequestID != device || r.ClassID != class || r.Validate() == nil {
			t.Fatal("machine context must not act as installer approval")
		}
		c := &Client{base: "https://api.test.hyperme.sh", tenant: testTenant}
		if c.managedHaloRun(r, device, true, nil) {
			t.Fatal("missing machine identity")
		}
		c.SetMachineIdentity("fixture")
		if !c.managedHaloRun(r, device, true, nil) || c.managedHaloRun(r, device, false, nil) {
			t.Fatal("unexpected automatic or manual identity")
		}
		prior := &NativeRun{DeviceID: device, RequestID: device, TenantID: testTenant, Manifest: NativeManifest{ClassID: class, Purpose: NativeReferencePurpose}}
		if !c.managedHaloRun(r, device, false, prior) {
			t.Fatal("reference report lost its binding")
		}
		prior.DeviceID = "other"
		if c.managedHaloRun(r, device, false, prior) {
			t.Fatal("accepted another device")
		}
		if _, err := c.PlanNativeReference(context.Background(), r, device, "hm_dev_"+strings.Repeat("s", 32), device, "", ""); err == nil || err.Error() != "invalid native certification identity" {
			t.Fatal("manual physical qualification")
		}
		c.SetMachineIdentity("")
		if _, err := c.PlanAutomaticNativeCertification(context.Background(), r, device, "hm_dev_"+strings.Repeat("s", 32), device, "", ""); err == nil {
			t.Fatal("accepted unsigned client")
		}
	}
	if _, err := ManagedHaloRequest("other", device); err == nil {
		t.Fatal("accepted unknown class")
	}
}
