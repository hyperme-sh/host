#!/usr/bin/env bash
# Publish the signed image identity before advancing the moving TEST channel.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"
# shellcheck source=packaging/release/layout.sh
source "$root/packaging/release/layout.sh"

SOURCE_SHA=${GITHUB_SHA:?}
digest=${IMAGE_DIGEST:?}
if [[ "${GITHUB_REF:?}" != refs/heads/main || ! "$SOURCE_SHA" =~ ^[a-f0-9]{40}$ || ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid main source or built image digest" >&2
  exit 1
fi

# Keep this list aligned with the push path filters for the publisher.
runtime_paths=(
  deploy/agx/workload
  deploy/seeed-j4012/workload
  packaging/llama-runtime
  packaging/release/layout.sh
  .github/workflows/llama-runtime.yml
)

skip_if_superseded() {
  local main status
  git -C "$root" fetch --no-tags origin refs/heads/main
  main=$(git -C "$root" rev-parse FETCH_HEAD)
  git -C "$root" merge-base --is-ancestor "$SOURCE_SHA" "$main"
  if git -C "$root" diff --quiet "$SOURCE_SHA" "$main" -- "${runtime_paths[@]}"; then
    return
  else
    status=$?
  fi
  if [[ "$status" == 1 ]]; then
    echo "llama-runtime: retained the historical build without moving TEST"
    exit 0
  fi
  exit "$status"
}

skip_if_superseded
version_tag=$(version_for_ref "$root" "$GITHUB_REF")
image_refs "$version_tag"
record=$(test_record_tag)
verify_same_digest "$digest" "$GHCR_IMAGE:$record" "$ACR_IMAGE:$record"

manifest=$(docker buildx imagetools inspect --raw "$GHCR_IMAGE@$digest")
if jq -e 'has("manifests")' <<<"$manifest" >/dev/null; then
  platform_digest=$(jq -er '
    [.manifests[] | select(.platform.os == "linux" and .platform.architecture == "arm64")] |
    if length == 1 then .[0].digest else error("expected one linux/arm64 image") end
  ' <<<"$manifest")
  if [[ ! "$platform_digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
    echo "llama-runtime: invalid linux/arm64 manifest digest" >&2
    exit 1
  fi
  manifest=$(docker buildx imagetools inspect --raw "$GHCR_IMAGE@$platform_digest")
fi
image_id=$(jq -er '.config.digest' <<<"$manifest")
if [[ ! "$image_id" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid image configuration digest" >&2
  exit 1
fi

proof_dir=$(mktemp -d)
trap 'wipe_gnupg_home "${GNUPGHOME:-}"; rm -rf -- "$proof_dir"' EXIT
unset GNUPGHOME GITHUB_ENV
load_signing_material "${HYPERMESH_RELEASE_KV_NAME:?}" "${HYPERMESH_RELEASE_GPG_KEY_SECRET:?}" \
  "${HYPERMESH_RELEASE_GPG_PASSPHRASE_SECRET:?}"

asset=llama-runtime-image.json
jq -n --arg source "$SOURCE_SHA" --arg image "$image_id" \
  '{schema:1,channel:"ghcr.io/hyperme-sh/llama-runtime:test",source_sha:$source,image_id:$image}' > "$proof_dir/$asset"

assets=$(gh release view "$record" --json assets --jq '.assets[].name')
for name in "$asset" "$asset.sig"; do
  if grep -Fxq "$name" <<<"$assets"; then
    mkdir -p "$proof_dir/existing"
    gh release download "$record" --pattern "$name" --dir "$proof_dir/existing"
  fi
done
if [[ -f "$proof_dir/existing/$asset" ]]; then
  cmp "$proof_dir/$asset" "$proof_dir/existing/$asset"
else
  gh release upload "$record" "$proof_dir/$asset"
fi
if [[ -f "$proof_dir/existing/$asset.sig" ]]; then
  gpg --batch --verify "$proof_dir/existing/$asset.sig" "$proof_dir/$asset"
else
  gpg --batch --pinentry-mode loopback --passphrase-file "$GNUPGHOME/pass" \
    --local-user "$signing_fpr" --output "$proof_dir/$asset.sig" --detach-sign "$proof_dir/$asset"
  gh release upload "$record" "$proof_dir/$asset.sig"
fi
wipe_gnupg_home "$GNUPGHOME"
unset GNUPGHOME

skip_if_superseded
for image in "$GHCR_IMAGE" "$ACR_IMAGE"; do
  docker buildx imagetools create --prefer-index=false \
    -t "$image:$VERSION_TAG" -t "$image:test" "$image@$digest"
done
verify_same_digest "$digest" "$GHCR_IMAGE:$VERSION_TAG" "$GHCR_IMAGE:test" \
  "$ACR_IMAGE:$VERSION_TAG" "$ACR_IMAGE:test"
echo "published $VERSION_TAG to TEST (ghcr + acr); digest=$digest"
