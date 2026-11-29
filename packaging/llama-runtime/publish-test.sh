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

verify_immutable_images() {
  verify_same_digest "$1" "$GHCR_IMAGE:$record" "$ACR_IMAGE:$record"
}

report_digest() {
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    printf 'digest=%s\n' "$1" >> "$GITHUB_OUTPUT"
  fi
}

verify_channels() {
  verify_same_digest "$1" "$GHCR_IMAGE:$VERSION_TAG" "$GHCR_IMAGE:test" \
    "$ACR_IMAGE:$VERSION_TAG" "$ACR_IMAGE:test"
}

publish_channels() {
  local digest=$1 image
  for image in "$GHCR_IMAGE" "$ACR_IMAGE"; do
    docker buildx imagetools create --prefer-index=false \
      -t "$image:$VERSION_TAG" -t "$image:test" "$image@$digest"
  done
  verify_channels "$digest"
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
    verify_immutable_images "$immutable_digest"
    report_digest "$immutable_digest"
    if verify_channels "$immutable_digest"; then
      echo "published $VERSION_TAG to TEST (ghcr + acr); digest=$immutable_digest (unchanged)"
      exit 0
    fi
    main_ref=$(git -C "$root" ls-remote --exit-code origin refs/heads/main)
    if [[ "${main_ref%%$'\t'*}" != "$SOURCE_SHA" ]]; then
      echo "llama-runtime: retained historical TEST record $record"
      exit 0
    fi
    publish_channels "$immutable_digest"
    echo "published $VERSION_TAG to TEST (ghcr + acr); digest=$immutable_digest"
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

acr_immutable_digest=""
if docker buildx imagetools inspect "$ACR_IMAGE:$record" >/dev/null 2>&1; then
  acr_immutable_digest=$(image_digest "$ACR_IMAGE:$record")
fi
for existing_digest in "$immutable_digest" "$acr_immutable_digest"; do
  if [[ -n "$existing_digest" ]]; then
    RELEASE_EXISTS="$release_exists" IMMUTABLE_DIGEST="$existing_digest" BUILD_DIGEST="$digest" \
      python3 "$root/packaging/llama-runtime/find_test_record.py" immutable-skip-check <<<"$release_body" >/dev/null
  fi
done

if [[ -z "$immutable_digest" ]]; then
  docker buildx imagetools create --prefer-index=false -t "$GHCR_IMAGE:$record" "$GHCR_IMAGE@$digest"
fi
if [[ -z "$acr_immutable_digest" ]]; then
  docker buildx imagetools create --prefer-index=false -t "$ACR_IMAGE:$record" "$GHCR_IMAGE@$digest"
fi
verify_immutable_images "$digest"

if [[ "$release_exists" == false ]]; then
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

publish_channels "$digest"
report_digest "$digest"

echo "published $VERSION_TAG to TEST (ghcr + acr); digest=$digest"