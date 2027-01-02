# Reviewed fleet jobs

Normal compact certification polls carry benchmark.model_revision and approval.
The agent verifies the mounted file before and after the run and reads the
started container image ID. The host-fleet-decode-v1 collector discards one
warmup and uses server decode counts and elapsed milliseconds. Other admitted
container runners serve POST /fleet/observe on the isolated workload endpoint,
accepting run_id (job ID), task, model, suite, context_tokens and min_sample_ms. They return
Bench fleet-observation-v1. No credentials go to this endpoint. Native and
compiled workloads without an admitted collector remain unsupported.

The proposed Oracles #80 contract uses POST /api/v1/oracles/fleet/verify on
the enrollment HTTPS origin with the short-lived machine credential. Oracles
must authenticate the device and resolve class and approval independently via
Plane #120. The body carries purpose plane-fleet-benchmark-v1, tenant_id,
device_id, job_id, environment_hash, catalog_id, suite_id, runtime, image_ref,
sample_ms, sustained, algorithm and unsigned measurement. Oracles signs Plane's
canonical document with the resolved class. Return job_id, revision_id,
algorithm (Ed25519 by default or ES384) and lowercase hex signature.
Plane verifies the signature against its pinned key before publication.
Host never has the signing key. Scorecard acceptance precedes success.
Refusal or missing infrastructure yields a failed job. One transient upload retry reuses the signed sample. Result retries reuse
the same verdict. Exploratory and ordinary certification keep their own paths.

Plane fleet jobs use cpu and rocm as backend names. Host maps these to
llama-cpp-cpu and hip-rocm for local resource and container selection.
Vulkan uses the managed runc path. Reports retain the assigned backend and
runtime. Compiled bundles cannot run through these GGUF paths. An unsupported
assignment returns a failed result without changing the owner's selling state.

The managed llama-server invocation names CUDA0, ROCm0 or Vulkan0 and requests
GPU layers explicitly. A missing device must fail startup without retrying
on CPU. The CPU command requests zero GPU layers. Command selection alone
does not establish physical qualification.

Fleet containers must come from a signed Host runtime channel. Before Docker
starts the created container, Host checks its platform, backend and signature.
When Plane supplies an explicit runtime hash, the actual Docker image configuration ID
must also match its runtime_sha256. A mismatch removes the unstarted container.
The measurement path checks identity again before reporting results.

### TEST registration after a Plane rebuild

The [host enrollment contract](https://github.com/hyperme-sh/docs/blob/main/public-bundle/hosts.md)
requires owner approval. Inventory alone cannot establish whether a machine
is offline or its enrollment was erased. Check the per-host registration
and heartbeat observations for J4012-1, AGX64-1, MACMINI-1, HALO395-1 and
HALO495-1. See [Infra #3011](https://github.com/FyberLabs/infra/issues/3011).

For a managed Linux or macOS TEST profile, have the authorized owner restore
the pending device in its existing organization and provision a fresh scoped
HYPERMESH_ENROLL_TOKEN for that same UUID and alias through the managed
service configuration. On service start Host stages a new WireGuard pair and
credential, retries transient failures up to three times and resumes its
ordinary heartbeat and job loops. The owner selling choice survives. A local
lease defers replacement until a subsequent start. Resolve pending identity
rotation before replacement. Unknown, revoked, conflicting or mismatched
registrations need owner review. A different UUID needs a new profile.

Browser profiles require register-agent with fresh owner approval. Verify
tenant membership and terms first. Reconfirm lab authority with the network
admin separately. Registration never grants lab authority. Keep production
profiles and the shared physical capacity reservation independent.

### TEST rebuild handoff (Host #389)

The empty Plane inventory cannot establish the running signed build, owner or
local identity of any box. Record each independently from normal service reports.

| Alias | Expected path | Build / surviving UUID / heartbeat / poll |
|---|---|---|
| agx64-1 | primary TEST host-owner, shared managed | unverified |
| j4012-1 | primary TEST host-owner, shared managed | unverified |
| macmini-1 | primary TEST host-owner, shared managed | unverified |
| halo395-1 | confirm owner and browser registration | unverified |
| halo495-1 | confirm owner and browser registration | unverified |

Reuse working profiles. For a surviving managed UUID use scoped recovery.
For a missing UUID the owner must reconcile the old lease and selling choice,
stop the old TEST agent, verify the [binding](https://github.com/FyberLabs/infra/issues/5480)
and obtain a new grant for the same tenant and alias. Leave production and
shared capacity accounting intact. Browser profiles require owner registration.

Configure the new managed UUID, fresh protected enrollment token, dedicated
WireGuard interface and **absent sibling** HYPERMESH_STATE_DIR under a trusted
private parent. With normal terms acceptance, the owner runs
`hypermesh-agent enroll --replace-test-profile /absolute/path/to/previous`.
This reserves an empty profile once. A conflicting lease, maintenance hold, pause, missing
posture or occupied destination stops the handoff. Keep both directories.
After interrupted enrollment verify the reservation and retry ordinary
`hypermesh-agent enroll` with the same new configuration and grant so staged
keys survive a lost reply. Never redirect an existing service at unrelated state.
Start only the replacement TEST profile after enrollment. It starts unadvertised.
Have the owner review selling and the network admin review lab designation.
Record signed build, registration, fresh heartbeat and poll per alias before
closing #389. A release tag alone proves none of them.

## Standalone NVIDIA measurements

For Linux container measurements, `measure-certification` uses the signed Host
runtime channel and checks the created container's platform, backend and
signature before startup. The optional `--runtime-sha256` value is the lowercase
hex Docker image configuration hash. The registry manifest digest belongs in
`--runtime-image`. The first successful sample supplies the verified
`runtime_sha256` for the report and binds all subsequent samples to that image.
Installer preflight and ordinary leases retain their existing behavior.

## Explicit CPU measurements

The standalone measurement command uses automatic detection for accelerators.
When detection returns CPU, the command records `cpu_requires_explicit_backend`
without starting a workload. Use `--backend cpu` for a CPU measurement. This
selection leaves the host's selling state unchanged.

### Disposable TEST lab enrollment

With the exact TEST control plane, marketplace tenant, managed device,
dedicated interface and TEST update channel, the lab profile may specify
`HYPERMESH_TEST_FIXTURE_TERMS` matching the bundled version. The
[Plane controller contract](https://github.com/hyperme-sh/plane/blob/main/docs/features/host-setup.md)
requires the grant for that pending slot and a matching database fixture.
If the connection drops or times out while waiting for the receipt, the
agent retries once within the same enrollment call while its context is live.
Plane can acknowledge an identical committed request. The retry keeps the
same device, grant, WireGuard key and credential verifier. An explicit refusal
or a mismatched receipt ends the attempt. This cannot recover a process exit
before local state is saved.
Only a successful versioned response persists `synthetic_terms_version`.
It leaves the ordinary acceptance timestamp, version and hash empty.
The supervisor recognizes this marker only on the same managed scope
with the matching version. Other installations use ordinary enrollment.

## Versioned portable runtime images

Host can resolve a backend tag such as `v1.2.3-vulkan.42` when one
variant in the signed runtime manifest names that exact GHCR image in its
`channel` field. The base version must agree with the release. Host compares
the created container's image ID with the named variant and checks the actual
backend and architecture before starting it. Plain version tags still select
the base image. Existing digest-only variants remain usable by digest.

The TEST signer publishes the inspected amd64 Vulkan manifest under
`vX.Y.Z-vulkan.<workflow-run-number>` before signing its channel. Each publication run has a
distinct tag even when the base version stays the same. The release proof
binds the tag to the measured image configuration.

## Adapter backend names

For container observations, Host checks the measured backend against the
assigned runner before reporting to Plane. Bench reports `hip-rocm` for Plane
`rocm` and `llama-cpp-cpu` for Plane `cpu`. The corresponding Plane name is
also valid. A different runner returns `fleet_backend_mismatch` and supplies
no sample to the verifier.

## Direct chat warmup

For reviewed direct chat jobs using `thin-v1`, Host repeatedly runs decode
requests for the 600-second hot window used by Bench. Only subsequent samples
count toward the assigned duration and throughput. A failed warmup returns no
measurement. Compact `pack-v1` retains one warmup request. Adapter jobs
continue to use their own sustained collectors.

## Failed reviewed jobs

The compact job result preserves `fleet_backend_mismatch` when a measured
adapter differs from the assignment. Host also distinguishes model identity,
availability, startup, environment and timeout failures. Unknown errors use
`fleet_workload_failed` so local paths and runtime output stay on the host.
These results leave selling state unchanged.

## Metal compact certification

On Apple Silicon the agent handles reviewed pack-v1 chat assignments with
`host-fleet-metal-decode-v1`. On TEST, the agent stages llama-bench and the
companion signature from the signed runtime channel in a private job directory
and removes them after collection. The fleet executable path stays under the
system root home, independent of standalone runtime settings.
The native collector checks the executable, model, device, context and lease
state. After one warmup the agent accumulates measured decode time, relays the
collector commit and uses null for the absent container image. No CPU fallback
or interactive certification is involved.

The TEST release manifest advertises the Darwin collector in `metal_fleet_runner`
so TEST proposals can distinguish older agents.

## Native sustained measurements

Sustained reports include the detected hardware family as `system_id` when
known. ROCK 5 ITX and ITX+ share the device-tree model `Radxa ROCK 5 ITX`.
Host maps this name and the explicit ITX+ and ITX Plus spellings to the
`radxa-rock-5-itx-plus` benchmark candidates. The model cannot establish the
board revision. The Host release family remains `radxa-rock-5`.
Bench can use this distinction for systems sharing a backend. This field
does not establish a Plane class or physical qualification. Short reports
remain unchanged.

The optional `measure-certification --sustained` mode uses the same pinned
native executable and model as a short run, including signed Metal on Apple
silicon. It repeats native loads until verified decode time reaches 600 seconds.
Model loading and idle time do not count. The report records `warmup_runs`
and `warmup_decode_ms`, then collects the requested number of separate samples.
This is a local measurement format. It does not register or approve a catalog row.

Sustained mode subtracts measured decode time from process time to estimate
loading and prefill overhead. It budgets up to two minutes of decode per load
using the slowest repetition and reserves 10% of the remaining timeout for
variation. Full input hashes are checked at
initial pinning, after the warmup and after sampling. Between batches Host
checks file identity, size and modification time. The final process runs an additional
excluded batch of priming repetitions and all measured repetitions on the same load.
For these samples the capture time is the batch start and elapsed time is
the individual decode duration. The raw JSON is shared by the batch.
The report includes batch durations and thermal readings where available.
On Linux, each batch can also report `amdgpu_hwmon_max_c`, the maximum
across all readable amdgpu hwmon temperature inputs on the host. It is
independent of thermal zones and does not identify a particular GPU or
junction. Absent readings are omitted. These local readings do not affect
the signed certification path.

Numbered warmup stdout files preserve invalid output for diagnosis.

### Interrupted synthetic TEST enrollment

The signed owner sweep can run `hypermesh-agent enroll --resume-test-profile`
in the original dedicated slot with no new token. Host keeps the exact request
(sealed using the private staged credential) in mode 0600 pending-enrollment.json
until device.json is durable. Exclude the entire slot from diagnostics and
backups. Host checks the original staged keys and neutral posture and requires
Plane to confirm the current synthetic Terms for that exact binding again.
Exit 75 means confirmation is uncertain. Other failures block publication.
A legacy slot without its request cannot be reconstructed from inventory.
Only Plane heartbeat evidence establishes liveness.

If the recovery CLI exits 1 with a configuration error, correct all named
settings in the dedicated TEST profile. The diagnostic lists setting names
only. Supply the fixture Terms, TEST channel and Plane URL, tenant, managed
device UUID, host alias, dedicated WireGuard interface and separate state
directory explicitly. Recovery rejects fresh enrollment credentials, forced
reenrollment and supervisor mode. Exit 75 remains reserved for uncertain
confirmation.


## Jetson benchmark channel

For NVIDIA benchmarks on `ghcr.io/hyperme-sh/llama-runtime:latest`, Plane can omit
`approval.runtime_sha256`. Host verifies the channel and measures the running image.
Oracles signs the observed `measurement.runtime_sha256` and Plane retains it with
the scorecard. Two builds can qualify under the same revision. An explicit approval
hash still requires an exact match. The same rule applies to Metal and Vulkan fleet approvals.

The TEST startup fixture can replace an active pinned Jetson revision once when
all other terms match. Cancelled plans and revisions remain cancelled.

## Native fleet channels

The TEST publisher advances `ghcr.io/hyperme-sh/llama-runtime:latest-vulkan`
from the current main build alongside the base channel. The signed amd64
Vulkan variant supplies the moving name and measured image ID. Versioned
variant references keep working.

The TEST publisher includes the attested llama-bench SHA-256 in its signed
channel pointer. Host checks the publication rollback floor and requires the
download to match that identity. Older pointers require an explicit job pin.

For Metal, Host hashes the job-local download and passes that observation
to the native collector for all samples. The collector verifies the TEST
signature, binary role and arm64 Mach-O. The measured executable hash and
collector commit remain in the signed evidence. The Mac requires installed
TEST signing trust in its recovery configuration.

For TEST latest-vulkan, the signed amd64 variant identifies both its image
configuration and the single-platform manifest inspected by the publisher.
Docker may report either identity. Explicit job pins still require equality.

Host retries the same verification once after a timeout, HTTP 429 or HTTP 503.
It waits 250 ms by default and honors Retry-After up to two seconds. Longer
delays or waits beyond the assignment deadline end the attempt.

## Sustained matrix inputs

The native wrapper accepts `--sustained BACKEND CONTEXT` followed by the
collector, prepared llama-bench executable, executable SHA-256, GGUF, model
SHA-256, state directory and artifact directory. Use absolute paths. The
backend is the Host collector name and the context is the matrix row size.
The executable stays beside its libraries and Metal channel signature. Host
checks both pins, verifies Metal trust and selects the default device for
the requested backend. The seven-argument archive form remains a short run.

## TEST job polling during Plane replacement

On the [TEST Edge job route](https://github.com/hyperme-sh/controlplane-edge/blob/main/docs/features/test-job-polling.md),
the Host gives a bodyless job GET 45 seconds and sends `X-Hypermesh-Poll-Wait: 30`.
This leaves time to receive work after Edge reconnects. Only the default
15-second client on the exact HTTPS TEST origin opts in. Shorter caller
deadlines and custom client timeouts keep their original behavior.
Heartbeats, result submissions and the shared client are unchanged.

[Hypermesh design](https://github.com/hyperme-sh/docs/blob/main/design/v0-plus-design-paper.md)

### Metal failure reporting

A failed native collection can still write a report. Host reads its failure
code to distinguish lease checks, input drift, identity checks, memory,
workload and report failures. Unknown codes become `metal_collector_failed`.
Host never submits a measurement from a nonzero collector exit or forwards
the local report path or diagnostic text.

Before measurement, Metal reports the failed step as a fixed category.
Trust, pointer retrieval or parsing, signature verification, publication
checkpoint, runtime pin, rollback state and asset staging are distinct.
All failures still stop execution. No URL, path or error text is submitted.
