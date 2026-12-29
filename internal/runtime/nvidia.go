// Package runtime starts and stops leased workloads with the NVIDIA
// Container Runtime.
//
// The GPU path is `docker --runtime=nvidia`. Do not use x86 `--gpus`.
//
// lease_start needs an approved repo:tag or repo@sha256. A bare sha256:hex is
// not runnable. An empty digest is not a running instance: Start fails
// so the agent POSTs passed=false and the control plane does not go active.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"github.com/FyberLabs/hypermesh-host/internal/trustedmeter"
	"log"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
)

var (
	// ErrUsesGPUsFlag is returned if a caller tries the x86 GPU path.
	ErrUsesGPUsFlag = errors.New("hypermesh: GPU path is NVIDIA Container Runtime (--runtime=nvidia), not x86 --gpus")
	// ErrWrongRuntime means the job asked for something other than nvidia.
	ErrWrongRuntime = errors.New("hypermesh: lease runtime must be nvidia")
	// ErrNoImage means lease_start has no image_ref. Not a running instance.
	ErrNoImage = errors.New("hypermesh: no image_ref; no soak image")
	// ErrBareDigest means we were given sha256:hex without a repository, or a
	// malformed repository reference.
	ErrBareDigest = errors.New("hypermesh: image_ref is not repo@digest")
	// ErrUnapprovedImage means the tag is outside HYPERMESH_RUNTIME_IMAGE_REPOSITORIES.
	ErrUnapprovedImage = errors.New("hypermesh: image_ref is outside approved repositories")
	// ErrNoLeaseID means we cannot name the container without a lease_id.
	ErrNoLeaseID = errors.New("hypermesh: lease_start requires lease_id")
)

// DefaultListenPort is the host port published to the container's 8080
// (OpenAI-shaped POST /v1/chat/completions). The Fyber router proxies to
// http://<client_address>:8080.
const DefaultListenPort = "8080"

// DefaultGGUFPath is the example host weights path used when a caller
// omits one. Lease start still requires HYPERMESH_GGUF_PATH to be a real file.
const DefaultGGUFPath = "/var/lib/hypermesh/models/model.gguf"

// ContainerGGUFPath is where llama-server looks inside the container.
const ContainerGGUFPath = "/models/model.gguf"

// Spec is a leased workload from a lease_start job.
// ImageRef is repo:tag or repo@sha256 (the fixed job field). No extra CP fields.
type Spec struct {
	// Fleet benchmarks require a signed runtime. Reviewed jobs additionally
	// bind the created image configuration to Plane's approved identity.
	FleetBenchmark  bool
	ApprovedImageID string
	TrustedMeter    *trustedmeter.Binding
	// SingleSlot reserves the approved context for one preflight sequence.
	SingleSlot bool
	LeaseID    string
	CatalogID  string
	ImageRef   string
	Runtime    string
	// HostPort is published as -p <BindAddress>:<HostPort>:8080.
	HostPort string
	// BindAddress is the WireGuard client address (host or CIDR). Required
	// so completions are not published on the LAN.
	BindAddress string
	// GGUFPath is the host file bind-mounted at ContainerGGUFPath (:ro).
	// Agent fail-closes if this is empty or not a regular file.
	GGUFPath string
	// Backend is the lease_start enum (optional). NVIDIA ignores it for argv.
	Backend string
	// LlamaJinja, LlamaCtxSize, and LlamaTimeout are the lease container's
	// LLAMA_ARG_JINJA / LLAMA_ARG_CTX_SIZE / LLAMA_ARG_TIMEOUT. Empty uses
	// DefaultLlamaJinja, DefaultLlamaCtxSize, and DefaultLlamaTimeout.
	// CatalogID is the served model alias (--alias). Empty fails Start.
	LlamaJinja   string
	LlamaCtxSize string
	LlamaTimeout string
}

// Handle is a started container or host process.
type Handle struct {
	TrustedMeterBindingSHA256 string `json:"trusted_meter_binding_sha256,omitempty"`
	TrustedMeterBundleSHA256  string `json:"trusted_meter_bundle_sha256,omitempty"`
	TrustedMeterDial          string `json:"trusted_meter_dial,omitempty"`
	Name                      string
	LeaseID                   string
	CatalogID                 string
	// ImageRef uses the existing key in lease.json.
	ImageRef    string `json:"ImageDigest"`
	ContainerID string
	// FileHash is sha256 of the mounted GGUF. lease_start POSTs this as
	// image_hash. Distinct from ImageRef (OCI repo@digest).
	FileHash string `json:"file_hash,omitempty"`
	// ContainerIP is the workload-bridge address the forwarder dials.
	ContainerIP string `json:"container_ip,omitempty"`
	// PublishAddr is the WireGuard host:port the forwarder listens on.
	PublishAddr string `json:"publish_addr,omitempty"`
	// State is empty for a container that answered /health and serves the
	// lease. Old lease.json files have no state and mean the same. HandleStarting
	// marks a container recorded before it was ready, and HandleCleanupFailed one
	// whose stop or rm failed after readiness failed. Neither may pass
	// readiness again without a fresh start.
	State string `json:"state,omitempty"`
	// Backend is the path that started this handle (omitempty for old lease.json).
	Backend string `json:"backend,omitempty"`
	// Private provenance survives restart; same-lease retries must match and
	// reauthorize this exact runtime binding before acknowledging it.
	PrivateRevisionID          string `json:"private_revision_id,omitempty"`
	PrivateRuntime             string `json:"private_runtime,omitempty"`
	PrivateConfigurationSHA256 string `json:"private_configuration_sha256,omitempty"`
	PrivateSizeBytes           int64  `json:"private_size_bytes,omitempty"`
}

// Handle states other than serving.
const (
	HandleStarting      = "starting"
	HandleCleanupFailed = "cleanup_failed"
)

// Serving reports that the container passed readiness for its lease.
func (h *Handle) Serving() bool {
	return h != nil && h.State == ""
}

// NVIDIA talks to docker with --runtime=nvidia.
type NVIDIA struct {
	cpu                 bool
	Capture             ContainerCapture
	VerifyWorkloadImage WorkloadImageVerifier
	Docker              string
	Run                 func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// NewNVIDIA uses the docker on PATH.
func NewNVIDIA() *NVIDIA {
	return &NVIDIA{Docker: "docker"}
}

// ImageRef validates configured channels and explicit immutable references.
// Bare hashes are model artifacts, never executable runtime references.
func ImageRef(value string) (string, error) {
	s := strings.TrimSpace(value)
	if s == "" {
		return "", ErrNoImage
	}
	if !strings.Contains(s, "/") && strings.HasPrefix(s, "sha256:") {
		return "", ErrBareDigest
	}
	if !strings.Contains(s, "@") {
		ref, err := ChannelRef(s)
		if err != nil {
			return "", ErrUnapprovedImage
		}
		return ref, nil
	}
	repo, dig, ok := strings.Cut(s, "@")
	if !ok || strings.TrimSpace(repo) == "" || !strings.HasPrefix(dig, "sha256:") {
		return "", ErrBareDigest
	}
	return s, nil
}

// ContainerName is unique per lease so a second lease_start is not blocked.
func ContainerName(leaseID string) string {
	var b strings.Builder
	b.WriteString("hypermesh-")
	for _, r := range leaseID {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

// PullArgs is `docker pull repo@digest`.
func PullArgs(ref string) []string {
	return []string{"pull", ref}
}

func TunnelBindHost(raw string) string {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return ""
	}
	if host, _, ok := strings.Cut(addr, "/"); ok {
		addr = host
	}
	return addr
}

func publishSpec(hostPort, bindAddress string) string {
	p := strings.TrimSpace(hostPort)
	if p == "" {
		p = DefaultListenPort
	}
	if bind := TunnelBindHost(bindAddress); bind != "" {
		return bind + ":" + p + ":8080"
	}
	return "127.0.0.1:" + p + ":8080"
}

func ggufBind(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		h = DefaultGGUFPath
	}
	return h + ":" + ContainerGGUFPath + ":ro"
}

// StartArgs is the docker run argv for a resolved repo@digest.
// -p names the tunnel address so the LAN is not a publish target. Docker
// does not open that port when the only network is internal; the agent
// forwards TCP itself. The process inside may listen on 0.0.0.0:8080.
// Bind-mounts the host GGUF at /models/model.gguf:ro (not baked into the image).
// JailArgs put the container on the internal workload network (not host,
// not the default bridge with LAN egress).
// The image entrypoint is replaced so llama-server --alias is the lease
// catalog id and LLAMA_ARG_JINJA / CTX_SIZE / TIMEOUT are set. See llama.go.
func StartArgs(spec Spec, ref string) []string {
	return containerStartArgs(spec, ref, acceleratorCommand("CUDA0"), "--runtime=nvidia")
}

func containerStartArgs(spec Spec, ref, command string, runtimeArgs ...string) []string {
	args := append([]string{"run", "-d"}, runtimeArgs...)
	args = append(args, portableAccess(ref, spec.GGUFPath, spec.Backend, runtimeArgs...)...)
	args = append(args,
		"-p", publishSpec(spec.HostPort, spec.BindAddress),
		"-v", ggufBind(spec.GGUFPath),
	)
	args = append(args, JailArgs()...)
	if name := ContainerName(spec.LeaseID); name != "hypermesh-" {
		args = append(args, "--name", name)
	}
	args = append(args, llamaServerDockerOpts(spec)...)
	args = append(args, ref, "-c", command)
	return args
}

// Start pulls repo@digest then runs it with the NVIDIA runtime.
// A failed pull is not fatal when that exact pin is already local
// (private GHCR unauthorized, image present). No digest is generated.
// A failed run removes a leftover Status=Created container so a
// same-lease retry is not blocked on --name.
func (n *NVIDIA) Start(ctx context.Context, spec Spec) (*Handle, error) {
	return n.start(ctx, spec, "")
}

func (n *NVIDIA) start(ctx context.Context, spec Spec, vulkanRender string) (*Handle, error) {
	if vulkanRender == "" && !n.cpu && spec.Runtime != "" && spec.Runtime != "nvidia" {
		return nil, ErrWrongRuntime
	}
	if strings.TrimSpace(spec.LeaseID) == "" {
		return nil, ErrNoLeaseID
	}
	ref, err := ImageRef(spec.ImageRef)
	if err != nil {
		return nil, err
	}
	if _, err := requireServeAlias(spec.CatalogID); err != nil {
		return nil, err
	}
	if vulkanRender != "" {
		if err := validateVulkanImage(ref); err != nil {
			return nil, err
		}
		if err := RequireGGUFFile(spec.GGUFPath); err != nil {
			return nil, err
		}
		spec.Backend = BackendLlamaCppVulkan
	} else if n.cpu {
		spec.Backend = BackendLlamaCppCPU
	}
	name := ContainerName(spec.LeaseID)
	pullTimeout := 2 * time.Minute
	// Cold Jetson pulls unpack CUDA layers on embedded storage. The
	// enclosing benchmark deadline still bounds the entire operation.
	if spec.FleetBenchmark && !n.cpu && vulkanRender == "" {
		pullTimeout = 15 * time.Minute
	}
	if out, err := n.runWithTimeout(ctx, pullTimeout, PullArgs(ref)...); err != nil {
		if !strings.Contains(ref, "@") || !n.imagePresent(ctx, ref) {
			return nil, wrapDocker("pull", out, err)
		}
	}
	var args []string
	switch {
	case vulkanRender != "":
		args = vulkanStartArgs(spec, ref, vulkanRender)
	case n.cpu:
		args = CPUStartArgs(spec, ref)
	default:
		args = StartArgs(spec, ref)
	}
	for _, a := range args {
		if a == "--gpus" || strings.HasPrefix(a, "--gpus=") {
			return nil, ErrUsesGPUsFlag
		}
	}
	if err := jailForbidden(args); err != nil {
		return nil, err
	}
	if err := ensureWorkloadNetwork(ctx, n.run); err != nil {
		return nil, err
	}
	run := spec.workloadRunner(ref, spec.Backend, runtime.GOARCH, n.run, n.VerifyWorkloadImage)
	var out []byte
	if n.Capture != nil {
		out, err = n.Capture.Start(ctx, run, args)
	} else {
		out, err = run(ctx, args...)
	}
	if err != nil {
		n.removeCreated(ctx, name)
		return nil, wrapDocker("start", out, err)
	}
	return &Handle{
		Name:        name,
		LeaseID:     spec.LeaseID,
		CatalogID:   spec.CatalogID,
		ImageRef:    ref,
		ContainerID: strings.TrimSpace(string(out)),
		Backend:     NormalizeBackend(spec.Backend),
	}, nil
}

// imagePresent is docker image inspect of the exact repo@digest pin.
func (n *NVIDIA) imagePresent(ctx context.Context, ref string) bool {
	_, err := n.run(ctx, "image", "inspect", "--format", "{{.Id}}", ref)
	return err == nil
}

// removeCreated deletes a named container left in Status=Created after
// a failed docker run (nvidia-cdi-hook panic). Leave running/exited.
func (n *NVIDIA) removeCreated(ctx context.Context, name string) {
	if name == "" || name == "hypermesh-" {
		return
	}
	out, err := n.run(ctx, "inspect", "--format", "{{.State.Status}}", name)
	if err != nil {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(string(out)), "created") {
		return
	}
	_, _ = n.run(ctx, "rm", name)
}

func wrapDocker(op string, out []byte, err error) error {
	detail := strings.Join(strings.Fields(string(out)), " ")
	if detail == "" {
		return fmt.Errorf("hypermesh runtime: docker %s: %w", op, err)
	}
	return fmt.Errorf("hypermesh runtime: docker %s: %w: %s", op, err, detail)
}

// Stop sends docker stop then docker rm so hypermesh-<lease_id> is
// free for the next lease_start. An already-gone container is a soft
// success (do not fail lease_stop when the leftover is already gone).
func (n *NVIDIA) Stop(ctx context.Context, h *Handle) error {
	err := stopAndRemove(ctx, n.run, h)
	if n.Capture != nil && h != nil {
		if e := n.Capture.Finish(ctx, h.ContainerID, err == nil); e != nil {
			// Reporting cleanup cannot retain an already stopped lease handle.
			// Keep failure details private and teardown's result authoritative.
			log.Print("hypermesh: native crash cleanup unavailable")
		}
	}
	return err
}

// stopAndRemove is docker stop then docker rm of the named container.
// Prefer Handle.Name (hypermesh-<lease_id>) for rm so --name is free.
// A missing container is a soft success. A failed stop does not rm.
func stopAndRemove(ctx context.Context, run func(ctx context.Context, args ...string) ([]byte, error), h *Handle) error {
	if h == nil {
		return errors.New("hypermesh runtime: nil handle")
	}
	target := strings.TrimSpace(h.ContainerID)
	if target == "" {
		target = strings.TrimSpace(h.Name)
	}
	if target == "" {
		return errors.New("hypermesh runtime: empty handle")
	}
	if out, err := run(ctx, "stop", target); err != nil && !dockerAbsent(out, err) {
		return wrapDocker("stop", out, err)
	}
	rmTarget := strings.TrimSpace(h.Name)
	if rmTarget == "" || rmTarget == "hypermesh-" {
		rmTarget = target
	}
	if out, err := run(ctx, "rm", rmTarget); err != nil && !dockerAbsent(out, err) {
		return wrapDocker("rm", out, err)
	}
	return nil
}

func dockerAbsent(out []byte, err error) bool {
	if err == nil {
		return false
	}
	blob := strings.ToLower(string(out) + " " + err.Error())
	return strings.Contains(blob, "no such container")
}

func (n *NVIDIA) run(ctx context.Context, args ...string) ([]byte, error) {
	return n.runWithTimeout(ctx, 2*time.Minute, args...)
}

func (n *NVIDIA) runWithTimeout(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	name := n.Docker
	if name == "" {
		name = "docker"
	}
	if n.Run != nil {
		return n.Run(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// DockerRun exposes the docker CLI runner for host-side jail observation.
func (n *NVIDIA) DockerRun(ctx context.Context, args ...string) ([]byte, error) {
	return n.run(ctx, args...)
}
