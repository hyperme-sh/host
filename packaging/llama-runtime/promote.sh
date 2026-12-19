#!/usr/bin/env bash
# Retag a qualified llama-runtime image in GHCR without rebuilding.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"
# shellcheck source=packaging/llama-runtime/registry-tags.sh
source "$root/packaging/llama-runtime/registry-tags.sh"

to_tag=$(semver_tag "${PROMOTE_VERSION:?set PROMOTE_VERSION}")
GHCR_IMAGE=$(ghcr_image)
REGISTRY_LOOKUP_ERR="${DOCKER_CONFIG:-$HOME/.docker}/promote-lookup.err"

want_sha=${PROMOTE_SOURCE_SHA:?set PROMOTE_SOURCE_SHA to the exact selected TEST source}
record=$(python3 "$root/packaging/llama-runtime/find_test_record.py" "$to_tag" "$want_sha") || {
  echo "llama-runtime: no TEST record for $to_tag and $want_sha" >&2
  exit 1
}

body=$(gh release view "$record" --json body --jq .body)
SOURCE_SHA=${record#test-}
recorded_source=$(printf '%s' "$body" | sed -n 's/^source_sha: \([0-9a-f]\{40\}\)$/\1/p')
digest=$(printf '%s' "$body" | sed -n 's/^digest: \(sha256:[0-9a-f]\{64\}\)$/\1/p')
if [[ ! "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ || "$recorded_source" != "$SOURCE_SHA" || -z "$digest" ]]; then
  echo "llama-runtime: invalid source or digest in TEST record $record" >&2
  exit 1
fi
if ! git -C "$root" merge-base --is-ancestor "$SOURCE_SHA" HEAD; then
  echo "llama-runtime: TEST source $SOURCE_SHA is outside main history" >&2
  exit 1
fi

tag_ref="refs/tags/$to_tag"
tag_refs=$(git -C "$root" ls-remote --tags origin "$tag_ref" "${tag_ref}^{}")
tag_commit=$(awk -v ref="$tag_ref" '
  $2 == ref { tag = $1 }
  $2 == ref "^{}" { peeled = $1 }
  END { print peeled ? peeled : tag }
' <<<"$tag_refs")
if [[ -n "$tag_commit" && "$tag_commit" != "$SOURCE_SHA" ]]; then
  echo "llama-runtime: $to_tag already points to $tag_commit. Use a different version for $SOURCE_SHA." >&2
  exit 1
fi

verify_same_digest "$digest" "$GHCR_IMAGE:$record"
repo=${GITHUB_REPOSITORY:-hyperme-sh/host}
verify_provenance() {
  gh attestation verify "oci://$GHCR_IMAGE@$digest" \
    --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/llama-runtime.yml" \
    --source-ref "$1" \
    --source-digest "$SOURCE_SHA" \
    --deny-self-hosted-runners
}
if ! verify_provenance refs/heads/main; then
  if [[ "$tag_commit" != "$SOURCE_SHA" ]]; then
    echo "llama-runtime: TEST image requires provenance from main or its version tag" >&2
    exit 1
  fi
  verify_provenance "$tag_ref"
fi

from_tag=${CURRENT_PROD_VERSION:-}
if [[ -z "$from_tag" ]]; then
  from_tag=$(python3 "$root/packaging/llama-runtime/promotion.py" current-prod)
fi
note_from=${from_tag:-none}
if [[ -n "$from_tag" ]]; then
  from_tag=$(semver_tag "$from_tag")
  python3 "$root/packaging/llama-runtime/promotion.py" minor-line "$from_tag" "$to_tag"
fi

passed_source=$(gh run list --repo "$repo" --workflow ci.yml --branch main --event push \
  --commit "$SOURCE_SHA" --status success --limit 1 --json headSha --jq '.[0].headSha // ""')
if [[ "$passed_source" != "$SOURCE_SHA" ]]; then
  echo "llama-runtime: the selected TEST source has no successful main CI run" >&2
  exit 1
fi
if [[ -z "$tag_commit" ]]; then
  if ! runtime_inputs_current "$root" "$SOURCE_SHA"; then
    echo "llama-runtime: an untagged version must match the current main runtime inputs" >&2
    exit 1
  fi
  candidates=(
    "$GHCR_IMAGE:$(immutable_revision_tag "$SOURCE_SHA")"
    "$GHCR_IMAGE:latest"
    "$GHCR_IMAGE:test"
    "$GHCR_IMAGE:prod"
  )
  if ! resolve_registry_ref_for_digest "$digest" "${candidates[@]}" >/dev/null; then
    exit 1
  fi
fi

pointer=$(mktemp)
trap 'rm -f -- "$pointer"' EXIT
bash "$root/packaging/llama-runtime/sign-image.sh" prod "$to_tag" "$SOURCE_SHA" "$digest" "$pointer"
check_runtime_pointer prod "$pointer" >/dev/null
ensure_version_image "$GHCR_IMAGE:$to_tag" "$GHCR_IMAGE@$digest" "$digest"
verify_same_digest "$digest" "$GHCR_IMAGE:$to_tag"
publish_runtime_pointer prod "$pointer"

trigger=${PROMOTION_TRIGGER:-${GITHUB_ACTOR:-manual}}
run_url=${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-hyperme-sh/host}/actions/runs/${GITHUB_RUN_ID:-0}
time_utc=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
note=$(python3 "$root/packaging/llama-runtime/promotion.py" format-note \
  prod "$note_from" "$to_tag" "$SOURCE_SHA" "$record" "$trigger" "$run_url" "$time_utc" "$digest")

if gh release view "$to_tag" >/dev/null 2>&1; then
  release_body=$(gh release view "$to_tag" --json body --jq .body)
  printf '%s\n%s' "$release_body" "$note" | gh release edit "$to_tag" --notes-file -
else
  gh release create "$to_tag" --target "$SOURCE_SHA" --title "$to_tag" --notes "$note"
fi

printf 'version=%s\ndigest=%s\n' "$to_tag" "$digest" >> "${GITHUB_OUTPUT:?}"
echo "promoted $to_tag to GHCR production at $digest"