#!/usr/bin/env bash
# Build and publish the immutable Linux ARM64 runtime in GHCR.
# CI logs in to GHCR before calling this script.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"

VERSION_TAG=${VERSION_TAG:?}
GHCR_IMAGE=$(ghcr_image)
SOURCE_SHA=${GITHUB_SHA:?}
version_ref="$GHCR_IMAGE:$VERSION_TAG"
[[ "$VERSION_TAG" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]

dockerfile="$root/deploy/agx/workload/Dockerfile"
context="$root/deploy/agx/workload"
platform=linux/arm64

llama_cpp_ref=$(tr -d '[:space:]' < "$root/packaging/llama-runtime/LLAMA_CPP_REF")
_upstream_out=$(
  python3 "$root/packaging/llama-runtime/upstream_verify.py" publish-preamble "$root" "$platform"
) || {
  echo "llama-runtime: upstream verification failed" >&2
  exit 1
}
_preamble_line=$(
  python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
from upstream_verify import parse_preamble_env
fields = parse_preamble_env(sys.stdin.read())
print(fields["llama_cpp_commit"], fields["cuda_base_image"], fields["cuda_base_digest"])' \
    "$root/packaging/llama-runtime" <<<"$_upstream_out"
) || {
  echo "llama-runtime: upstream preamble invalid" >&2
  exit 1
}
# shellcheck disable=SC2086
read -r llama_cpp_commit cuda_base_image cuda_base_digest <<<"$_preamble_line"
echo "llama-runtime: llama.cpp ${llama_cpp_ref} at ${llama_cpp_commit} (verified)"
echo "llama-runtime: cuda base ${cuda_base_image} (provenance digest ${cuda_base_digest})"

metadata_dir=$(mktemp -d)
trap 'rm -rf -- "$metadata_dir"' EXIT
metadata_file="$metadata_dir/build.json"

verify_source() {
  local digest=$1
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
  docker buildx imagetools inspect "$GHCR_IMAGE@$digest" --format '{{json .Image}}' |
    jq -e --arg revision "$SOURCE_SHA" '.config.Labels["org.opencontainers.image.revision"] == $revision' >/dev/null
}

report() {
  printf 'digest=%s\n' "$1" >> "$GITHUB_OUTPUT"
  printf 'llama_cpp_ref=%s\nllama_cpp_commit=%s\ncuda_base_image=%s\ncuda_base_digest=%s\n' \
    "$llama_cpp_ref" "$llama_cpp_commit" "$cuda_base_image" "$cuda_base_digest" >> "$GITHUB_OUTPUT"
}

if [[ -n "${RECOVERED_DIGEST:-}" ]]; then
  verify_source "$RECOVERED_DIGEST"
  report "$RECOVERED_DIGEST"
  exit 0
fi

docker buildx build --platform "$platform" \
  -f "$dockerfile" \
  --build-arg "LLAMA_CPP_COMMIT=${llama_cpp_commit}" \
  --build-arg "LLAMA_CPP_REF=${llama_cpp_ref}" \
  --label "org.opencontainers.image.revision=$SOURCE_SHA" \
  --provenance=false --metadata-file "$metadata_file" \
  --output "type=image,name=$GHCR_IMAGE,push=true,push-by-digest=true" \
  "$context"

digest=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["containerimage.digest"])' < "$metadata_file")
if [[ ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid digest in build metadata" >&2
  exit 1
fi

if published=$(docker buildx imagetools inspect "$version_ref" --format '{{.Manifest.Digest}}' 2>"$metadata_dir/lookup.err"); then
  if [[ "$published" != "$digest" ]]; then
    echo "$version_ref already identifies different bytes" >&2
    exit 1
  fi
else
  case "$(<"$metadata_dir/lookup.err")" in
  "ERROR: $version_ref: not found"|"$version_ref: not found"|"no such manifest: $version_ref"|"manifest unknown") ;;
  *) cat "$metadata_dir/lookup.err" >&2; exit 1 ;;
  esac
  docker buildx imagetools create --prefer-index=false --tag "$version_ref" "$GHCR_IMAGE@$digest"
fi
verify_same_digest "$digest" "$version_ref"
verify_source "$digest"
report "$digest"
