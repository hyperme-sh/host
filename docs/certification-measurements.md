# Certification measurements on Linux and native Mac

Measurement collection is independent of certificate issuance. Missing class
references, unverified references and incomplete enrollment must not prevent a
local model measurement. `measure-certification` records a fresh report without
contacting the control plane or changing enrollment, eligibility or selling.

A certificate still requires evaluation of current evidence against the applicable
program. `measurement_state=passed` means the requested samples completed;
`certification_state=not_evaluated` is deliberately separate. Neither status
claims sustained performance, hardware protection or physical acceptance.

## Native Apple silicon

Use a local Metal-enabled llama.cpp `llama-bench`, its complete runtime libraries,
and an explicit GGUF. Resolve and verify upstream artifact provenance before
running; this command verifies the supplied executable/model SHA256 values, not
the trustworthiness of an arbitrary supplied pin or all dynamic libraries.

```sh
hypermesh-host measure-certification \
  --model-file /absolute/path/model.gguf --model-sha256 MODEL_HEX \
  --runtime-file /absolute/path/llama-bench --runtime-sha256 EXECUTABLE_HEX \
  --backend metal --context-tokens 4096 --generated-tokens 32 \
  --samples 3 --artifact-dir /private/path/evidence
```

For native matrix comparisons, add `--sustained` and use the exact context
from the intended Bench row. The example uses 4,096 tokens. A 16,384-token
measurement cannot stand in for a 4,096-token row.

On Darwin, `certify-agent` accepts these same native measurement arguments;
`plan-certification` explains them. No Linux, CUDA, Docker or enrollment plan is
required. The executable runs natively with Metal GPU offload, never a CUDA
container. The parser verifies the requested model, context depth, decode count,
GPU layer count, selected device and measured timing. Native accelerator runs
explicitly select backend device 0 by default (`MTL0`, `CUDA0`, `ROCm0` or
`Vulkan0`); `--device` can select another device of that backend. The same device
must appear in the result. A list of registered backends is insufficient proof
of which accelerator ran. CPU requests select `none`, disable GPU/KV offload and
use observed system RAM rather than a detected GPU's memory budget. Upstream `MTL` and `Metal` backend
names are accepted. CPU-only output cannot pass a Metal request.

In short mode, each sample starts a fresh process and loads the model independently. The test
prefills the context minus the generated tokens before measuring decode. It is
not an HTTP-serving, tunnel, thermal-soak or memory-protection test. In particular,
a native measurement report does not grant a Mac permission to sell.

## Linux NVIDIA

Use the existing pinned isolated runtime without requiring a class baseline:

```sh
sudo hypermesh-host measure-certification \
  --model-file /var/lib/hypermesh/models/cache/MODEL.gguf \
  --model-sha256 MODEL_HEX \
  --runtime-image ghcr.io/hyperme-sh/llama-runtime@sha256:DIGEST \
  --backend cuda --context-tokens 16384 --samples 3 \
  --artifact-dir /private/path/evidence
```

This path reuses the existing NVIDIA workload runner, including model hashing,
container isolation, timed completion, full-context exercise and cleanup. Its
raw receipt retains the suite's actual decode and context-fit evidence;
`generated_tokens=0` in the outer report means no native llama-bench decode-count
request was made. It never substitutes a locally selected class reference.
Linux CPU, CUDA, HIP and Vulkan llama-bench builds can alternatively use the
explicit executable form with the matching `--backend`.

## Reports and workload preservation

Each invocation creates a private directory with a random run ID, `report.json`
and raw successful-subprocess sample output. Reports include the collector source
commit (or `unknown` for an unannotated build). Relative model/runtime paths are
resolved before both pinning and execution; a bare executable name never triggers
a different PATH lookup. A failed measurement retains its
failure code and prior completed samples. Missing input/model/runtime pins,
unsupported backends, insufficient observed memory and active leases are recorded
as failures, rather than disappearing behind program-readiness errors. Invalid
command syntax or unavailable evidence storage cannot produce a report.

The runner checks the configured state directory for `lease.json` before every
sample and never stops host services or interrupts leases. Use an idle, paused
host and preserve the normal scheduler/maintenance exclusion while measuring;
the local lease-file check is not a distributed reservation. Executables run in
a separate process group with bounded output and a per-sample deadline; inherited
host credentials and loader overrides are not passed. Hardware and observed
software-inventory identity must remain unchanged for passing measurements.
The environment hash describes this measuring binary's inventory, not an
assertion that the installed agent has the same build identity.

The plane's first-baseline qualification path also permits candidate collection
when an existing reference is unverified. It retains that reference and all
candidate evidence; it does not silently replace a class reference, certify the
host or activate selling. Normal automated comparison remains available when a
trusted matching reference exists.

## Repeatable lab setup for Apple silicon and AMD Strix Halo

Use `scripts/run-native-benchmark.sh` with the signed platform collector and
a reviewed upstream llama.cpp release archive. On Apple silicon it stages the
complete native archive including dylibs and selects Metal device `MTL0`.
On Linux x86_64 it selects Vulkan device `Vulkan0` from the supplied Vulkan
archive. On systems with more than one GPU, use the direct collector command
and explicitly select the intended device. Neither path installs packages or
starts services.

Use a private working directory and verify that the host is idle and excluded
from scheduling throughout the run. Keep the collector, model and artifacts
directory under your control. For comparable results, use the same GGUF and
llama.cpp revision on all hosts:

```sh
./scripts/run-native-benchmark.sh \
  /private/bench/hypermesh-deploy /private/bench/llama-release.tar.gz ARCHIVE_SHA256 \
  /private/bench/model.gguf MODEL_SHA256 /var/lib/hypermesh /private/bench/artifacts
```

Pass the actual agent state directory, including for a separate production
profile. The script verifies the archive before extracting it and the
collector verifies the GGUF before launching three independent samples at
16,384 context tokens (32 generated). Retain each report with its runtime pin.

The Vulkan collector recognizes a single Strix Halo render device and uses
the lesser of free GPU GTT and available system RAM, with a runtime reserve.
The fixed firmware VRAM carveout alone is too small for this workload.
On Ubuntu 26.10 the b12180 Vulkan archive also needs the distro's
`libssl3t64` compatibility package for the OpenSSL 3 ABI.

### Native Vulkan certification on a Halo TEST installation

Use the plan digest from the isolated Halo TEST installer. Both the TEST agent
and any other local Hypermesh agent must be inactive and have no saved lease.
The Plane needs a reviewed Vulkan reference and collector pins, and the exact
TEST enrollment needs a shared physical capacity binding.

```sh
sudo hypermesh-host plan-certification --halo-test \
  --registration-plan-sha REGISTRATION_SHA256 \
  --plan /var/lib/hypermesh-halo-test/certification.json
sudo hypermesh-host certify-agent --halo-test \
  --plan /var/lib/hypermesh-halo-test/certification.json \
  --approve-plan CERTIFICATION_PLAN_SHA256 --run \
  --model-file /absolute/path/to/model.gguf \
  --runtime-file /absolute/path/to/llama-bench \
  --artifact-dir /var/lib/hypermesh-halo-test/certification-artifacts
```

For a profile installed in separate stages, pass `--agent-plan /absolute/path/to/agent.json`
to both commands using the original approved agent plan.

The runtime must be a root-owned executable under root-owned, non-writable
ancestors. If the upload response is lost, retry the approved plan using its
saved evidence. The command leaves local services inactive and selling paused.

For a registered, inactive Halo TEST profile with shared capacity configured,
use `plan-certification --halo-test --first-reference --registration-plan-sha
DIGEST --plan /root/halo-reference/plan.json` when the native class suite has no
published reference. Run `certify-agent --halo-test` with the saved plan and
its returned digest, the pinned local model and Vulkan runtime, a private
artifact directory, and `--run`. Keep the plan and evidence files for
submission recovery. The completed run goes to benchmark review. After
publication, plan an ordinary certification run on each Halo without
`--first-reference`.
