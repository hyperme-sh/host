package hostregistration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

const NativeMetalProtocol = "metal-llama-bench-depth-v1"
const NativeVulkanProtocol = "vulkan-llama-bench-depth-v1"
const NativeReferencePurpose = "lab-qualification-v1"
const nativeCertificatePurpose = "native-certification-v1"

type NativeManifest struct {
	ShapeSignature     string   `json:"hardware_shape_signature,omitempty"`
	InventoryEpoch     string   `json:"inventory_epoch"`
	SuiteID            string   `json:"suite_id"`
	CatalogID          string   `json:"catalog_id"`
	ClassID            string   `json:"class_id"`
	HardwareClassID    string   `json:"hardware_class_id"`
	Purpose            string   `json:"purpose"`
	Protocol           string   `json:"measurement_protocol"`
	FileHash           string   `json:"file_hash"`
	SourceRef          string   `json:"source_ref"`
	SizeBytes          int64    `json:"size_bytes"`
	RuntimeSHA256      string   `json:"runtime_sha256"`
	CollectorCommit    string   `json:"collector_commit"`
	Device             string   `json:"device"`
	EnvironmentHash    string   `json:"environment_hash"`
	Hardware           string   `json:"hardware_fingerprint"`
	OS                 string   `json:"os"`
	Arch               string   `json:"arch"`
	Samples            int      `json:"samples"`
	GeneratedTokens    int      `json:"generated_tokens"`
	ContextTokens      int      `json:"context_tokens"`
	DecodeTokS         float64  `json:"decode_tok_s"`
	ThermalC           *float64 `json:"thermal_c"`
	PhysicalAcceptance bool     `json:"physical_acceptance"`
}

func haloNativeClass(name string) string {
	switch strings.ToLower(name) {
	case "halo395-1":
		return "amd-ryzen-ai-max-395"
	case "halo495-1":
		return "amd-ryzen-ai-max-495"
	default:
		return ""
	}
}

func (m NativeManifest) Validate() error {
	if m.ShapeSignature != "" && (!strings.HasPrefix(m.ShapeSignature, "sha256:") ||
		!hashRE.MatchString(strings.TrimPrefix(m.ShapeSignature, "sha256:"))) {
		return fmt.Errorf("invalid native hardware shape signature")
	}

	if stamp, e := time.Parse(time.RFC3339Nano, m.InventoryEpoch); e != nil || stamp.IsZero() {
		return fmt.Errorf("native inventory epoch is missing")
	}
	validPurpose := m.Purpose == nativeCertificatePurpose && m.DecodeTokS > 0 ||
		m.Purpose == NativeReferencePurpose && m.DecodeTokS == 0
	metal := m.ClassID == "darwin-arm64-lab" && m.HardwareClassID == "" &&
		m.Protocol == NativeMetalProtocol && m.OS == "darwin" && m.Arch == "arm64" && m.Device == "MTL0"
	vulkan := oneOf(m.HardwareClassID, "amd-ryzen-ai-max-395", "amd-ryzen-ai-max-495") &&
		(m.ClassID == m.HardwareClassID || m.ClassID == "amd-halo-vulkan-lab") &&
		m.Protocol == NativeVulkanProtocol && m.OS == "linux" && m.Arch == "amd64" && m.Device == "Vulkan0" &&
		(m.Purpose == nativeCertificatePurpose || m.ClassID == "amd-halo-vulkan-lab" ||
			(m.ShapeSignature != "" && m.CatalogID == "native-llama-3.1-8b-q4-"+m.ClassID))
	if (!metal && !vulkan) || !validPurpose || m.Samples != 3 || m.GeneratedTokens != 32 || m.PhysicalAcceptance || m.ThermalC != nil || !oneOf(m.SuiteID, "pack-v1", "thin-v1") || m.CatalogID == "" || !regexp.MustCompile(`^sha256:[a-f0-9]{64}$`).MatchString(m.FileHash) || !hashRE.MatchString(m.RuntimeSHA256) || !hashRE.MatchString(m.Hardware) || !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(m.CollectorCommit) || !regexp.MustCompile(`^sha256:[a-f0-9]{64}$`).MatchString(m.EnvironmentHash) || m.ContextTokens < 512 || m.ContextTokens > 131072 || m.SizeBytes <= 0 || m.SizeBytes > 512<<30 || math.IsNaN(m.DecodeTokS) || math.IsInf(m.DecodeTokS, 0) {
		return fmt.Errorf("unsupported or incomplete native certificate manifest")
	}
	return nil
}

type NativeRun struct {
	ProtocolVersion int            `json:"protocol_version"`
	Nonce           string         `json:"nonce"`
	RunID           string         `json:"run_id"`
	TenantID        string         `json:"tenant_id"`
	DeviceID        string         `json:"device_id"`
	RequestID       string         `json:"request_id"`
	Manifest        NativeManifest `json:"manifest"`
	ManifestSHA256  string         `json:"manifest_sha256"`
	State           string         `json:"state"`
	ExpiresAt       time.Time      `json:"expires_at"`
	SellingAllowed  *bool          `json:"selling_allowed"`
}
type NativeSample struct {
	CapturedAt      time.Time `json:"captured_at"`
	ElapsedMS       int64     `json:"elapsed_ms"`
	AverageNS       float64   `json:"average_ns"`
	PromptTokens    int       `json:"prompt_tokens"`
	DepthTokens     int       `json:"depth_tokens"`
	GeneratedTokens int       `json:"generated_tokens"`
	GPULayers       int       `json:"gpu_layers"`
	Device          string    `json:"device"`
	Backend         string    `json:"backend"`
}
type NativeEvidence struct {
	EnvironmentHash    string         `json:"environment_hash"`
	Hardware           string         `json:"hardware_fingerprint"`
	FileHash           string         `json:"file_hash"`
	RuntimeSHA256      string         `json:"runtime_sha256"`
	CollectorCommit    string         `json:"collector_commit"`
	OS                 string         `json:"os"`
	Arch               string         `json:"arch"`
	StartedAt          time.Time      `json:"started_at"`
	CompletedAt        time.Time      `json:"completed_at"`
	Samples            []NativeSample `json:"samples"`
	CleanupComplete    bool           `json:"cleanup_complete"`
	PhysicalAcceptance bool           `json:"physical_acceptance"`
}

// ManagedHaloRequest binds a scoped enrollment to its own machine signing context.
func ManagedHaloRequest(alias, device string) (Request, error) {
	class := haloNativeClass(alias)
	if class == "" || !UUID.MatchString(device) {
		return Request{}, fmt.Errorf("managed Halo identity required")
	}
	return Request{HostName: alias, ClassID: class, RequestID: device}, nil
}

func (c *Client) managedHaloRun(r Request, device string, automatic bool, previous *NativeRun) bool {
	class := haloNativeClass(r.HostName)
	return class != "" && r.ClassID == class && r.RequestID == device && c.machinePath != "" &&
		(automatic || (previous != nil && previous.DeviceID == device && previous.RequestID == device &&
			previous.TenantID == c.tenant && previous.Manifest.ClassID == class))
}

func (c *Client) nativeCertification(ctx context.Context, r Request, device, secret, id, environment, hardware string, previous *NativeRun, evidence *NativeEvidence, firstReference, automatic bool) (NativeRun, error) {
	var out NativeRun
	haloClass := haloNativeClass(r.HostName)
	metal := r.ClassID == "darwin-arm64-lab"
	vulkan := haloClass != "" && (r.ClassID == haloClass || r.ClassID == "amd-halo-vulkan-lab")
	managed := c.managedHaloRun(r, device, automatic, previous)
	if (!managed && r.Validate() != nil) || (!metal && !vulkan) || (firstReference && !metal && r.ClassID != "amd-halo-vulkan-lab" && (!managed || c.base != "https://api.test.hyperme.sh")) || !UUID.MatchString(device) || !UUID.MatchString(id) || !onboardingSecretRE.MatchString(secret) {
		return out, fmt.Errorf("invalid native certification identity")
	}
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return out, err
	}
	nonce := hex.EncodeToString(nonceBytes)
	body := map[string]any{"protocol_version": 1, "request_id": r.RequestID, "device_id": device, "run_id": id, "nonce": nonce}
	op := "plan"
	if previous == nil {
		body["environment_hash"] = environment
		body["hardware_fingerprint"] = hardware
		if automatic {
			body["automatic"] = true
		}
		if firstReference {
			body["first_reference"] = true
		}
	} else {
		op = "result"
		body["manifest_sha256"] = previous.ManifestSHA256
		body["evidence"] = evidence
	}
	if err := c.request(ctx, "POST", "/api/v1/hypermesh/agent/onboarding/native-certification/"+op, secret, body, &out); err != nil {
		return out, err
	}
	purpose := nativeCertificatePurpose
	if firstReference {
		purpose = NativeReferencePurpose
	}
	if out.Manifest.Purpose != purpose || out.Manifest.ClassID != r.ClassID || (vulkan && out.Manifest.HardwareClassID != haloClass) || out.ProtocolVersion != 1 || out.Nonce != nonce || out.RunID != id || out.TenantID != c.tenant || out.DeviceID != device || out.RequestID != r.RequestID || out.Manifest.Validate() != nil || !hashRE.MatchString(out.ManifestSHA256) || out.SellingAllowed == nil || *out.SellingAllowed || !oneOf(out.State, "planned", "passed", "failed") || out.ExpiresAt.IsZero() {
		return NativeRun{}, fmt.Errorf("native certification response differs from this installation")
	}
	if previous == nil && (out.Manifest.EnvironmentHash != environment || out.Manifest.Hardware != hardware || out.State != "planned" || !out.ExpiresAt.After(time.Now()) || out.ExpiresAt.After(time.Now().Add(2*time.Hour))) {
		return NativeRun{}, fmt.Errorf("native certification plan differs from measured inventory")
	}
	if previous != nil && (out.ManifestSHA256 != previous.ManifestSHA256 || out.Manifest != previous.Manifest) {
		return NativeRun{}, fmt.Errorf("native certification workload changed")
	}
	return out, nil
}
func (c *Client) PlanNativeCertification(ctx context.Context, r Request, device, secret, id, environment, hardware string) (NativeRun, error) {
	return c.nativeCertification(ctx, r, device, secret, id, environment, hardware, nil, nil, false, false)
}
func (c *Client) PlanAutomaticNativeCertification(ctx context.Context, r Request, device, secret, id, environment, hardware string) (NativeRun, error) {
	return c.nativeCertification(ctx, r, device, secret, id, environment, hardware, nil, nil, false, true)
}
func (c *Client) PlanAutomaticNativeReference(ctx context.Context, r Request, device, secret, id, environment, hardware string) (NativeRun, error) {
	return c.nativeCertification(ctx, r, device, secret, id, environment, hardware, nil, nil, true, true)
}
func (c *Client) PlanNativeReference(ctx context.Context, r Request, device, secret, id, environment, hardware string) (NativeRun, error) {
	return c.nativeCertification(ctx, r, device, secret, id, environment, hardware, nil, nil, true, false)
}
func (c *Client) ReportNativeCertification(ctx context.Context, r Request, device, secret string, run NativeRun, e NativeEvidence) (NativeRun, error) {
	return c.nativeCertification(ctx, r, device, secret, run.RunID, "", "", &run, &e, run.Manifest.Purpose == NativeReferencePurpose, false)
}
