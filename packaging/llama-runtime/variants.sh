#!/usr/bin/env bash
# Inspect each immutable OCI manifest before importing signing material.
set -euo pipefail
channel=${1:?}
source_sha=${2:?}
version=${3:?}
[[ "$source_sha" =~ ^[0-9a-f]{40}$ ]]
repo=ghcr.io/hyperme-sh/llama-runtime
if [[ "$channel" == prod ]]; then
  previous=$(gh release download "test-$source_sha" --pattern llama-runtime-image.json --output -)
  jq -e --arg source "$source_sha" '.source_sha == $source' <<<"$previous" >/dev/null
  if ! jq -e 'has("variants")' <<<"$previous" >/dev/null; then
    echo '{}'
    exit 0
  fi
  CPU_DIGEST=$(jq -er '.variants["llama-cpp-cpu"].digest' <<<"$previous")
  VULKAN_DIGEST=$(jq -er '.variants["llama-cpp-vulkan"].digest' <<<"$previous")
  ROCM_DIGEST=$(jq -er '.variants["hip-rocm"].digest' <<<"$previous")
elif [[ "$channel" != test ]]; then
  exit 1
fi

inspect_backend() {
  local backend=$1 arch=$2 digest=$3
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
  if [[ "$channel" == prod ]]; then
    gh attestation verify "oci://$repo@$digest" --repo hyperme-sh/host \
      --source-ref refs/heads/main --source-digest "$source_sha" --deny-self-hosted-runners \
      --signer-workflow hyperme-sh/host/.github/workflows/llama-runtime.yml >&2
  fi
  docker buildx imagetools inspect --format '{{json .Image}}' "$repo@$digest" |
    jq -e --arg arch "$arch" --arg backend "$backend" --arg source "$source_sha" '
      .os == "linux" and .architecture == $arch and
      .config.Labels["sh.hyperme.runtime.backend"] == $backend and
      .config.Labels["org.opencontainers.image.revision"] == $source' >/dev/null
  local tag=""
  if [[ "$backend" == llama-cpp-vulkan && "$channel" == test ]]; then
    # Multiple main builds can share VERSION. Give each its own variant tag.
    tag="$repo:$version-vulkan.${GITHUB_RUN_NUMBER:?}"
    docker buildx imagetools create --prefer-index=false --tag "$tag" "$repo@$digest" >&2
  fi
  docker buildx imagetools inspect --raw "$repo@$digest" |
    jq -e --arg arch "$arch" --arg backend "$backend" --arg digest "$digest" --arg tag "$tag" '
      .config.digest | select(test("^sha256:[0-9a-f]{64}$")) |
      {($backend): {architecture:$arch,digest:$digest,image_id:.}} |
      if $tag == "" then . else .[$backend].channel = $tag | .[$backend].moving_channel = "ghcr.io/hyperme-sh/llama-runtime:latest-vulkan" end'
}
{
  inspect_backend llama-cpp-cpu arm64 "${CPU_DIGEST:?}"
  inspect_backend llama-cpp-vulkan amd64 "${VULKAN_DIGEST:?}"
  inspect_backend hip-rocm amd64 "${ROCM_DIGEST:?}"
} | jq -es 'select(length == 3) | add'
