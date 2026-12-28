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
