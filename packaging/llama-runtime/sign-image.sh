#!/usr/bin/env bash
# Sign a previously verified GHCR image using installed Host release trust.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"
# shellcheck source=packaging/release/layout.sh
source "$root/packaging/release/layout.sh"

channel=${1:?}
version_tag=${2:?}
SOURCE_SHA=${3:?}
digest=${4:?}
pointer=${5:?}
if [[ ( "$channel" == test && "${GITHUB_REF:?}" != refs/heads/main ) ||
      ( "$channel" == prod && "$GITHUB_REF" != "refs/tags/$version_tag" ) ||
      ! "$SOURCE_SHA" =~ ^[a-f0-9]{40}$ || ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ||
      ! "$version_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "llama-runtime: invalid signed image identity" >&2
  exit 1
fi
case "$channel" in
  test) asset=llama-runtime-image.json; registry_channel=latest ;;
  prod) asset=llama-runtime-prod-image.json; registry_channel="$version_tag" ;;
  *) echo "llama-runtime: invalid signing channel" >&2; exit 1 ;;
esac
GHCR_IMAGE=$(ghcr_image)
record=$(test_record_tag)

platform_digest=$digest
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

variants=$(bash "$root/packaging/llama-runtime/variants.sh" "$channel" "$SOURCE_SHA" "$version_tag")
proof_dir=$(mktemp -d)
trap 'wipe_gnupg_home "${GNUPGHOME:-}"; rm -rf -- "$proof_dir"' EXIT
unset GNUPGHOME GITHUB_ENV
load_signing_material "${HYPERMESH_RELEASE_KV_NAME:?}" "${HYPERMESH_RELEASE_GPG_KEY_SECRET:?}" \
  "${HYPERMESH_RELEASE_GPG_PASSPHRASE_SECRET:?}"
check_channel_signer "$channel" "$signing_fpr"

jq -n --argjson variants "$variants" --arg channel "ghcr.io/hyperme-sh/llama-runtime:$registry_channel" --arg version "$version_tag" \
  --arg source "$SOURCE_SHA" --arg image "$image_id" --arg platform "$platform_digest" \
  '{schema:1,channel:$channel,version:$version,source_sha:$source,image_id:$image,platform_digest:$platform,variants:$variants}' > "$proof_dir/$asset"

METAL_BENCH_RECORD="$proof_dir/bench" bash "$root/packaging/llama-runtime/sign-metal.sh" "$channel" "$SOURCE_SHA" "$signing_fpr"
assets=$(gh release view "$record" --json assets --jq '.assets[].name')
for name in "$asset" "$asset.sig"; do
  if grep -Fxq "$name" <<<"$assets"; then
    mkdir -p "$proof_dir/existing"
    gh release download "$record" --pattern "$name" --dir "$proof_dir/existing"
  fi
done
if [[ -f "$proof_dir/existing/$asset" ]]; then
  if python3 "$root/packaging/llama-runtime/validate-proof-reuse.py" \
      "$channel" "$version_tag" "$SOURCE_SHA" "$image_id" "$variants" "$platform_digest" < "$proof_dir/existing/$asset"; then
    cp "$proof_dir/existing/$asset" "$proof_dir/$asset"
  elif ! cmp -s "$proof_dir/$asset" "$proof_dir/existing/$asset"; then
    echo "llama-runtime: retained proof is incompatible with current publication" >&2
    exit 1
  fi
else
  gh release upload "$record" "$proof_dir/$asset"
fi
# GitHub allocates a new asset ID on upload. Sign it with the manifest to
# prevent re-uploading an old proof as a new channel publication.
asset_id=$(gh api "repos/${GITHUB_REPOSITORY:-hyperme-sh/host}/releases/tags/$record" \
  --jq ".assets[] | select(.name == \"$asset\") | .id")
if [[ ! "$asset_id" =~ ^[1-9][0-9]*$ ]]; then
  echo "llama-runtime: GitHub release asset ID is unavailable" >&2
  exit 1
fi
printf 'hypermesh-llama-runtime-v1:%s\n' "$asset_id" > "$proof_dir/signed-input"
cat "$proof_dir/$asset" >> "$proof_dir/signed-input"

if [[ -f "$proof_dir/existing/$asset.sig" ]]; then
  gpg --batch --verify "$proof_dir/existing/$asset.sig" "$proof_dir/signed-input"
else
  gpg --batch --pinentry-mode loopback --passphrase-file "$GNUPGHOME/pass" \
    --local-user "$signing_fpr" --output "$proof_dir/$asset.sig" --detach-sign "$proof_dir/signed-input"
  gh release upload "$record" "$proof_dir/$asset.sig"
fi
bench=""
if [[ "$channel" == test ]]; then
  bench=$(<"$proof_dir/bench")
  [[ "$bench" =~ ^[0-9a-f]{64}$ ]]
fi
jq -n --arg bench "$bench" --arg channel "$channel" --arg source "$SOURCE_SHA" --argjson id "$asset_id" \
  --argjson run "${GITHUB_RUN_NUMBER:?}" \
  '{channel:$channel,source_sha:$source,asset_id:$id,run_number:$run} + (if $channel == "test" then {metal_bench_sha256:$bench} else {} end)' > "$proof_dir/pointer-payload"
printf 'hypermesh-llama-channel-pointer-v1\n' > "$proof_dir/signed-pointer"
cat "$proof_dir/pointer-payload" >> "$proof_dir/signed-pointer"
gpg --batch --pinentry-mode loopback --passphrase-file "$GNUPGHOME/pass" \
  --local-user "$signing_fpr" --output "$proof_dir/pointer.sig" --detach-sign "$proof_dir/signed-pointer"
jq -n --arg payload "$(base64 -w0 "$proof_dir/pointer-payload")" \
  --arg signature "$(base64 -w0 "$proof_dir/pointer.sig")" \
  '{payload:$payload,signature:$signature}' > "$pointer"
wipe_gnupg_home "$GNUPGHOME"
unset GNUPGHOME
