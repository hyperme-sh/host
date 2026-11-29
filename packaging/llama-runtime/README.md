# llama-runtime publish and promotion

Images are built for `linux/arm64` and published to `ghcr.io/hyperme-sh/llama-runtime` and the matching ACR repository `llama-runtime` (flat name under `ACR_LOGIN_SERVER`, same pattern as other images in that registry).

## TEST (`publish-test.sh`)

Triggered from `main` or a `v*` tag via `.github/workflows/llama-runtime.yml`. Pushes the version tag from `VERSION` (or the git tag) plus `:test` to both registries. Before build, `upstream_verify.py` clones the `LLAMA_CPP_REF` tag and checks it matches `LLAMA_CPP_COMMIT`. The build receives the verified commit and aborts before compilation if its checkout differs. The publisher records the tag-based CUDA `FROM` image digest as provenance in the TEST release (digest changes do not fail the build). Each build also gets an immutable `test-<sha>` image tag on GHCR and ACR so a later push that reuses the same version number cannot replace the digest you already recorded. The build pushes without tags first. The publisher verifies both immutable images and records the version, source commit, and digest in the `test-<sha>` GitHub prerelease before updating `:test` and the version image tags. A build can advance the channel while main still has the same runtime inputs. Older builds keep their immutable image tags and release record. The publishing workflow signs a GitHub build attestation for the verified image digest.

## Production (`promote.sh`)

Manual `workflow_dispatch` on `main` with `promote_version` only retags an image that already passed TEST. It does not rebuild. Promotion checks the record against both immutable registry tags and verifies a signed attestation for the exact source and digest from the Host publishing workflow. It then moves `:prod`, `:latest`, and the version tag on GHCR and ACR to that digest. If the Git version tag names a different commit, select a different version. If more than one TEST record shares the same version tag, set `promote_source_sha` in the workflow dispatch form. When `current_prod_version` is left blank, promotion resolves the current production version from existing `hypermesh-promotion` release notes before applying the minor-line rule.

Weekly and manual promotion stay within the current production minor line (for example `v0.1.x` after `v0.1.0` is already in production). When nothing has been promoted to production yet, the first promotion establishes that minor line: there is no earlier production version to compare against.

See [staged prod promotion](https://github.com/hyperme-sh/hypermesh-docs/blob/main/deployment/staged-prod-promotion.md) for the org-wide rules and `hypermesh-promotion` release notes.
## Verification on Host

Host pulls the moving `ghcr.io/hyperme-sh/llama-runtime:test` tag and creates a stopped container. It checks the image configuration digest and source label on that container against the build manifest and detached signature attached to the public TEST prerelease. Verification uses the Host update public key and fingerprints already installed on the host. Host starts the same container ID after verification. The tag remains the configured runtime reference.
