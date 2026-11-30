#!/usr/bin/env bash
# Retain the signed GHCR TEST image and record without moving the channel.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"

SOURCE_SHA=${GITHUB_SHA:?}
digest=${IMAGE_DIGEST:?}
if [[ ! "$SOURCE_SHA" =~ ^[a-f0-9]{40}$ || ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid source or built image digest" >&2
  exit 1
fi
version_tag=$(version_for_ref "$root" "${GITHUB_REF:?}")
GHCR_IMAGE=$(ghcr_image)
record=$(test_record_tag)
verify_test_attestation "$digest" "$GITHUB_REF" "$SOURCE_SHA"
if docker buildx imagetools inspect "$GHCR_IMAGE:$record" >/dev/null 2>&1; then
  verify_same_digest "$digest" "$GHCR_IMAGE:$record"
else
  docker buildx imagetools create --prefer-index=false -t "$GHCR_IMAGE:$record" "$GHCR_IMAGE@$digest"
  verify_same_digest "$digest" "$GHCR_IMAGE:$record"
fi

runtime_notes() {
  printf '%s\n' "version: $version_tag
source_sha: $SOURCE_SHA
digest: $digest
llama_cpp_ref: ${LLAMA_CPP_REF:?}
llama_cpp_commit: ${LLAMA_CPP_COMMIT:?}
cuda_base_image: ${CUDA_BASE_IMAGE:?}
cuda_base_digest: ${CUDA_BASE_DIGEST:?}"
}

if ! body=$(gh release view "$record" --json body --jq .body 2>/dev/null); then
  notes=$(runtime_notes)
  if gh release create "$record" --target "$SOURCE_SHA" --prerelease \
      --title "llama-runtime TEST $SOURCE_SHA" --notes "$notes"; then
    exit 0
  fi
  # The Host package publisher may have created the shared source release.
  body=$(gh release view "$record" --json body --jq .body)
fi

if host_only_test_record "$body"; then
  notes=$(runtime_notes)
  printf '%s\n\n%s\n' "$body" "$notes" | gh release edit "$record" --notes-file -
elif [[ $(sed -n 's/^digest: \(.*\)$/\1/p' <<<"$body") != "$digest" ]]; then
  echo "llama-runtime: TEST record digest does not match signed image" >&2
  exit 1
fi
