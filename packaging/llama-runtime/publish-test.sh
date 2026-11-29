#!/usr/bin/env bash
# Build linux/arm64 llama-runtime and publish TEST channels (version tag + :test) to GHCR and ACR.
# CI logs in to both registries before calling this script.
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
image_refs "$version_tag"

SOURCE_SHA=${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD)}
record=$(test_record_tag)

release_exists=false
release_body=""
if command -v gh >/dev/null && gh release view "$record" >/dev/null 2>&1; then
  release_exists=true
  release_body=$(gh release view "$record" --json body --jq .body)
fi

immutable_digest=""
if docker buildx imagetools inspect "$GHCR_IMAGE:$record" >/dev/null 2>&1; then
  immutable_digest=$(image_digest "$GHCR_IMAGE:$record")
fi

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
    digest=$immutable_digest
    verify_same_digest "$digest" \
      "$GHCR_IMAGE:$VERSION_TAG" "$GHCR_IMAGE:test" "$GHCR_IMAGE:$record" \
      "$ACR_IMAGE:$VERSION_TAG" "$ACR_IMAGE:test" "$ACR_IMAGE:$record"
    echo "published $VERSION_TAG to TEST (ghcr + acr); digest=$digest (unchanged)"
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
_preamble_fields=$(
  printf '%s' "$_upstream_out" |
    python3 "$root/packaging/llama-runtime/upstream_verify.py" print-preamble-fields
) || {
  echo "llama-runtime: upstream preamble invalid" >&2
  exit 1
}
mapfile -t _preamble_lines <<<"$_preamble_fields"
llama_cpp_commit=${_preamble_lines[0]:-}
cuda_base_image=${_preamble_lines[1]:-}
cuda_base_digest=${_preamble_lines[2]:-}
if [[ -z "$llama_cpp_commit" || -z "$cuda_base_image" || -z "$cuda_base_digest" ]]; then
  echo "llama-runtime: upstream preamble incomplete" >&2
  exit 1
fi
echo "llama-runtime: llama.cpp ${llama_cpp_ref} at ${llama_cpp_commit} (verified)"
echo "llama-runtime: cuda base ${cuda_base_image} (provenance digest ${cuda_base_digest})"

docker buildx build --platform "$platform" \
  -f "$dockerfile" \
  --build-arg "LLAMA_CPP_REF=${llama_cpp_ref}" \
  -t "$GHCR_IMAGE:$VERSION_TAG" \
  --push \
  "$context"

docker buildx imagetools create -t "$GHCR_IMAGE:test" "$GHCR_IMAGE:$VERSION_TAG"
docker buildx imagetools create -t "$ACR_IMAGE:$VERSION_TAG" "$GHCR_IMAGE:$VERSION_TAG"
docker buildx imagetools create -t "$ACR_IMAGE:test" "$GHCR_IMAGE:$VERSION_TAG"

build_digest=$(image_digest "$GHCR_IMAGE:$VERSION_TAG")
skip_immutable=false
if [[ -n "$immutable_digest" ]]; then
  immutable_check=$(
    RELEASE_EXISTS="$release_exists" IMMUTABLE_DIGEST="$immutable_digest" BUILD_DIGEST="$build_digest" \
      python3 "$root/packaging/llama-runtime/find_test_record.py" immutable-skip-check <<<"$release_body"
  ) || {
    echo "llama-runtime: immutable test-<sha> guard failed" >&2
    exit 1
  }
  if [[ "$immutable_check" == skip ]]; then
    skip_immutable=true
  fi
fi

if [[ "$skip_immutable" == true ]]; then
  digest=$immutable_digest
else
  docker buildx imagetools create -t "$GHCR_IMAGE:$record" "$GHCR_IMAGE:$VERSION_TAG"
  docker buildx imagetools create -t "$ACR_IMAGE:$record" "$GHCR_IMAGE:$VERSION_TAG"
  digest=$(image_digest "$GHCR_IMAGE:$record")
fi

verify_same_digest "$digest" \
  "$GHCR_IMAGE:$VERSION_TAG" "$GHCR_IMAGE:test" "$GHCR_IMAGE:$record" \
  "$ACR_IMAGE:$VERSION_TAG" "$ACR_IMAGE:test" "$ACR_IMAGE:$record"

if command -v gh >/dev/null; then
  if [[ "$release_exists" == true ]]; then
    recorded_digest=$(printf '%s' "$release_body" | sed -n 's/^digest: \(.*\)$/\1/p')
    if [[ -n "$recorded_digest" && "$recorded_digest" != "$digest" ]]; then
      echo "llama-runtime: TEST record digest does not match published image" >&2
      exit 1
    fi
  else
    gh release create "$record" --target "$SOURCE_SHA" --prerelease \
      --title "llama-runtime TEST $SOURCE_SHA" \
      --notes "version: $VERSION_TAG
source_sha: $SOURCE_SHA
digest: $digest
llama_cpp_ref: $llama_cpp_ref
llama_cpp_commit: $llama_cpp_commit
cuda_base_image: $cuda_base_image
cuda_base_digest: $cuda_base_digest"
  fi
fi

echo "published $VERSION_TAG to TEST (ghcr + acr); digest=$digest"