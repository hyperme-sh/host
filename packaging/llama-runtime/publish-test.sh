#!/usr/bin/env bash
# Stage linux/arm64 llama-runtime in GHCR by digest for the publisher.
# CI logs in to GHCR before calling this script.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"

ref=${GITHUB_REF:-$(git -C "$root" symbolic-ref -q HEAD || echo "refs/heads/main")}
version_tag=$(version_for_ref "$root" "$ref")
if [[ "$ref" != refs/heads/main ]] && [[ -f "$root/packaging/llama-runtime/VERSION" ]]; then
  want=$(semver_tag "$(tr -d '[:space:]' < "$root/packaging/llama-runtime/VERSION")")
  if [[ "$want" != "$version_tag" ]]; then
    echo "llama-runtime: tag $version_tag disagrees with VERSION ($want)" >&2
    exit 1
  fi
fi
GHCR_IMAGE=$(ghcr_image)
VERSION_TAG=$version_tag

SOURCE_SHA=${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD)}
record=$(test_record_tag)

release_exists=false
release_body=""
if command -v gh >/dev/null && gh release view "$record" >/dev/null 2>&1; then
  release_body=$(gh release view "$record" --json body --jq .body)
  if ! host_only_test_record "$release_body"; then
    release_exists=true
  fi
fi

immutable_digest=""
if docker buildx imagetools inspect "$GHCR_IMAGE:$record" >/dev/null 2>&1; then
  immutable_digest=$(image_digest "$GHCR_IMAGE:$record")
fi

report_digest() {
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    printf 'digest=%s\nfresh=%s\n' "$1" "$2" >> "$GITHUB_OUTPUT"
  fi
}

immutable_arg=${immutable_digest:-'-'}
rerun_class=$(
  printf '%s' "$release_body" |
    python3 "$root/packaging/llama-runtime/find_test_record.py" classify-publish-rerun \
      "$release_exists" "$immutable_arg"
) || {
  echo "llama-runtime: could not classify TEST publish rerun" >&2
  exit 1
}

case "$rerun_class" in
  conflict)
    echo "llama-runtime: existing TEST record and immutable tag disagree" >&2
    exit 1
    ;;
  complete)
    verify_same_digest "$immutable_digest" "$GHCR_IMAGE:$record"
    verify_test_attestation "$immutable_digest" "$ref" "$SOURCE_SHA"
    report_digest "$immutable_digest" false
    exit 0
    ;;
esac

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

docker buildx build --platform "$platform" \
  -f "$dockerfile" \
  --build-arg "LLAMA_CPP_COMMIT=${llama_cpp_commit}" \
  --build-arg "LLAMA_CPP_REF=${llama_cpp_ref}" \
  --label "org.opencontainers.image.revision=$SOURCE_SHA" \
  --metadata-file "$metadata_file" \
  --output "type=image,name=$GHCR_IMAGE,push=true,push-by-digest=true" \
  "$context"

digest=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["containerimage.digest"])' < "$metadata_file")
if [[ ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid digest in build metadata" >&2
  exit 1
fi

if [[ "$release_exists" == true ]]; then
  recorded_digest=$(printf '%s' "$release_body" | sed -n 's/^digest: \(.*\)$/\1/p')
  if [[ "$recorded_digest" != "$digest" ]]; then
    echo "llama-runtime: TEST record digest does not match rebuilt image" >&2
    exit 1
  fi
fi

if [[ -n "$immutable_digest" ]]; then
  RELEASE_EXISTS="$release_exists" IMMUTABLE_DIGEST="$immutable_digest" BUILD_DIGEST="$digest" \
    python3 "$root/packaging/llama-runtime/find_test_record.py" immutable-skip-check <<<"$release_body" >/dev/null
fi

report_digest "$digest" true
printf 'llama_cpp_ref=%s\nllama_cpp_commit=%s\ncuda_base_image=%s\ncuda_base_digest=%s\n' \
  "$llama_cpp_ref" "$llama_cpp_commit" "$cuda_base_image" "$cuda_base_digest" >> "${GITHUB_OUTPUT:?}"
