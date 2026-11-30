# llama-runtime publish and promotion

Images are built for `linux/arm64` and published to `ghcr.io/hyperme-sh/llama-runtime` and the matching ACR repository `llama-runtime` (flat name under `ACR_LOGIN_SERVER`, same pattern as other images in that registry).

## TEST (`publish-test.sh`)

Main pushes build in GHCR by digest and sign the fresh image before creating an immutable `test-<sha>` image tag and GitHub prerelease. The TEST prerelease records the version, source commit, image digest, llama.cpp revision, and CUDA base provenance. The workflow verifies the llama.cpp checkout before compiling. A retry can reuse an image only when its digest already has a verified attestation from the Host publishing workflow for the same source.

The main publisher signs the actual image configuration digest with the Host update key, uploads the signed manifest to the TEST prerelease, and advances the GHCR `:test` tag. Only production promotion writes the version alias `:vX.Y.Z`. Main may advance during a build as long as the runtime inputs are unchanged. Builds superseded by changes to the runtime inputs retain their immutable artifacts without moving TEST. Version-tag pushes can qualify immutable builds without advancing `:test`.

The downstream ACR job mirrors builds from `main` when the existing registry variables and repository-scoped identity are configured. Version-tag runs retain their immutable artifacts in GHCR. It verifies the GHCR and ACR digests and mirrors the moving tag only after GHCR publishes it. The mirror and production identity are owned by Infra. [Infra #3975](https://github.com/FyberLabs/infra/issues/3975)

## Production (`promote.sh`)

The **Promote Llama runtime** workflow is dispatched on `main` with `promote_version` and retags an image that already passed TEST. Promotion checks the record against the immutable GHCR tag and verifies a signed attestation for the exact source and digest from the Host publishing workflow. It moves `:prod`, `:latest`, and the version tag in GHCR and verifies the result before recording the production checkpoint. The downstream mirror copies that exact digest to ACR when the scoped production writer is configured. A mirror retry verifies the current GHCR production tags before copying. If the Git version tag names a different commit, select a different version. Set `promote_source_sha` to the selected TEST build. Its exact source must have passed main CI. A version without a Git tag must also match current main runtime inputs and the moving GHCR TEST tag. When `current_prod_version` is left blank, promotion resolves the current production version from existing `hypermesh-promotion` release notes before applying the minor-line rule.

Weekly and manual promotion stay within the current production minor line (for example `v0.1.x` after `v0.1.0` is already in production). When nothing has been promoted to production yet, the first promotion establishes that minor line: there is no earlier production version to compare against.

See [staged prod promotion](https://github.com/hyperme-sh/hypermesh-docs/blob/main/deployment/staged-prod-promotion.md) for the org-wide rules and `hypermesh-promotion` release notes.
## Verification on Host

For an approved Llama runtime tag, Host pulls the tag and creates a stopped container. It checks the image configuration digest and source label on that container against the build manifest and detached signature attached to the public TEST prerelease. Verification uses the Host update public key and fingerprints already installed on the host. Host starts the same container ID after verification. The moving `:test` tag requires a TEST manifest. The `:prod` and `:latest` tags require a separate manifest signed by the promotion job. Host verifies the signed pointer on the repository’s `llama-runtime-channels` branch against the latest completed publication checkpoint in GitHub Actions. A new installation uses that checkpoint before recording its first local rollback floor. The publisher writes the checkpoint after it verifies the registry update and advances the pointer. A version tag must match the signed version. The tag remains the configured runtime reference.
