# llama-runtime publish and promotion

Images are built for `linux/arm64` and published to `ghcr.io/hyperme-sh/llama-runtime` and the matching ACR repository `llama-runtime` (flat name under `ACR_LOGIN_SERVER`).

## Main publication (`publish-test.sh`)

Every merge to `main` builds the immutable image for Linux ARM64 and publishes `sha-<revision>`, advancing `latest` only when the commit is still the branch tip. Git `vX.Y.Z` tags publish that semver registry tag on tag-push workflows only; this repo does not auto-create version tags from `main`.

The same run can record attestation, signed image proof, and the runtime channel pointer required by installed agents.

## Production (`promote.sh`)

The **Promote Llama runtime** workflow dispatched on the matching version tag retags a qualified TEST build to the selected `vX.Y.Z` using immutable digests and version tags only. Promotion resolves the source image from the TEST record, `sha-<revision>`, `latest`, or historical `:test` / `:prod` registry tags (read-only). It verifies attestation, applies the minor-line rule when a production version already exists, and mirrors the version tag to ACR when configured.

See [hyperme-sh/docs](https://github.com/hyperme-sh/docs) for org-wide deployment policy.