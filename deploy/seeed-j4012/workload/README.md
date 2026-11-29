# llama-runtime (build on the Super J4012)

OCI wrapper that holds a GGUF and serves OpenAI-shaped `POST /v1/chat/completions` on `0.0.0.0:8080`. Same target name as the AGX: **`ghcr.io/hyperme-sh/llama-runtime`**. CI publishes `:test` from `main`; use that tag unless you are validating a Dockerfile change on-box first.

## Build this on the J4012

Build on **this Super J4012**, against the **one** Seeed pin you flashed (JP6.2 / 36.4.3 **or** JP7.2.0 / 39.2.0). `--runtime=nvidia`.

Pull `ghcr.io/hyperme-sh/llama-runtime:test` when CI has published it, or build on-box while validating a recipe change.

**Do not** build this on x86 and pretend it is a Jetson image.

**Do not** copy an AGX-built image onto this box. The AGX JetPack image is JP 7.2.1 / 39.2.1 on AGX Orin. That is a different pin and a different module.

If you chose Seeed JP7.2.0 / 39.2.0 and a JP6 recipe will not run: **stop**. Do not silently run a JP7 image next to a JP6 one. Do not keep the NVIDIA AGX 7.2.1 / 39.2.1 image as a second build for this box.

The AGX recipe in `deploy/agx/workload/` is the JP7 starting point (Ubuntu 24.04, CUDA 13 SBSA NGC base, SM 8.7, `llama-server` on :8080). Rebuild it **here**. On Seeed JP6.2 / 36.4.3, treat that Dockerfile as a recipe to adapt on-box — do not assume CUDA 13 / 24.04 still applies.

```bash
# On the Super J4012, after first-boot overlay.
# Place the GGUF next to the Dockerfile as model.gguf (not committed).
ls -l model.gguf

sudo docker build --runtime=nvidia -t ghcr.io/hyperme-sh/llama-runtime .

# Push your on-box build only when validating a recipe change; routine TEST hosts use :test from CI.
sudo docker image inspect --format '{{.Id}}' ghcr.io/hyperme-sh/llama-runtime
```

`lease_start` accepts an approved `repo:tag` or `repo@sha256:…`. **Empty `image_digest` fails lease_start only** (`passed=false`, no running instance). Bare `sha256:hex` fails. The host never generates a registry reference.

Catalog id stays `llama-3.1-8b-q4`. Suite stays `thin-v1`.

## Field ownership

| Field | Who sets it | Synthesized? |
|---|---|---|
| job `image_digest` | control plane (`repo:tag` or `repo@sha256`) | no |
| result `image_hash` | this box (telem/host, or started handle GGUF hash) | no — host-certification pass needs it non-empty |
| heartbeat `loaded_model_hash` | this box (running lease runtime ref) | no — omitempty if no handle |

## What it serves

- Listen: `0.0.0.0:8080`
- `POST /v1/chat/completions`
- GPU path: `--runtime=nvidia` (not x86 `--gpus`)

Do not quote tokens/sec. TOPS is not tok/s.
