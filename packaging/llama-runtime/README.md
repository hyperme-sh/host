# llama-runtime publish and promotion

Images are built for `linux/arm64` and published to `ghcr.io/hyperme-sh/llama-runtime` and the matching ACR repository `llama-runtime` (flat name under `ACR_LOGIN_SERVER`).

## Main publication (`publish-test.sh`)

Every merge to `main` builds the immutable image for Linux ARM64 and publishes `sha-<revision>`, advancing `latest` only when the commit is still the branch tip. Git `vX.Y.Z` tags publish that semver registry tag on tag-push workflows only; this repo does not auto-create version tags from `main`.

The same run can record attestation, signed image proof, and the runtime channel pointer required by installed agents.

## Production (`promote.sh`)

The **Promote Llama runtime** workflow dispatched on the matching version tag retags a qualified TEST build to the selected `vX.Y.Z` using immutable digests and version tags only. Promotion resolves the source image from the TEST record, `sha-<revision>`, `latest`, or historical `:test` / `:prod` registry tags (read-only). It verifies attestation, applies the minor-line rule when a production version already exists, and mirrors the version tag to ACR when configured.

See [hyperme-sh/docs](https://github.com/hyperme-sh/docs) for org-wide deployment policy.
The Jetson image installs llama-bench and llama-server from one source revision.
Host inspects the created container's image ID, Linux architecture, backend label
and source revision before starting. Older signed ARM64 images without a label
belong to the original Jetson CUDA channel only. Model weights stay outside the image.


## Additional Linux backends

The main publisher builds ARM64 CPU and AMD64 Vulkan and ROCm images in
parallel. Each contains llama-server and llama-bench. The GHCR repository
stays the same. For TEST Vulkan, use the exact signed
`variants["llama-cpp-vulkan"].channel` when available. Its tag has the form
`vX.Y.Z-vulkan.<workflow-run-number>`. For digest selection, use the digest under `variants[backend].digest` in
`llama-runtime-image.json` using `ghcr.io/hyperme-sh/llama-runtime@sha256:…`.
The installed agent checks the signed image ID and platform before start.
Production rechecks each digest against its main build before signing.
The ACR channel mirror continues to carry Jetson only.
