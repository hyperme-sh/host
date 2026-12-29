#!/usr/bin/env bash
# Sign the exact attested files. A rerun keeps the original release bytes.
set -euo pipefail
channel=${1:?}
source_sha=${2:?}
fpr=${3:?}
[[ "$source_sha" =~ ^[0-9a-f]{40}$ && "$channel" =~ ^(test|prod)$ ]]
record="test-$source_sha"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
assets=$(gh release view "$record" --json assets --jq '.assets[].name')
if [[ "$channel" == prod ]] && ! grep -Eq '^llama-(server|bench)-darwin-arm64' <<<"$assets"; then
  # Historical Jetson-only release.
  exit 0
fi
for tool in llama-bench llama-server; do
  name="$tool-darwin-arm64"
  binary="$work/$name"
  if grep -Fxq "$name" <<<"$assets"; then
    gh release download "$record" --pattern "$name" --dir "$work"
  else
    [[ "$channel" == test ]]
    cp "${RUNNER_TEMP:?}/metal/$name" "$binary"
  fi
  gh attestation verify "$binary" --repo hyperme-sh/host --source-ref refs/heads/main \
    --source-digest "$source_sha" --deny-self-hosted-runners \
    --signer-workflow hyperme-sh/host/.github/workflows/llama-runtime.yml
  digest=$(sha256sum "$binary" | cut -d' ' -f1)
  printf 'hypermesh-metal-v1\n%s\n%s\n%s\n' "$channel" "$tool" "$digest" > "$work/message"
  # Record the exact attested bytes, including when a rerun reuses release assets.
  if [[ "$tool" == llama-bench && "$channel" == test && -n "${METAL_BENCH_RECORD:-}" ]]; then
    printf '%s\n' "$digest" > "$METAL_BENCH_RECORD"
  fi
  sig="$name.$channel.sig"
  if grep -Fxq "$sig" <<<"$assets"; then
    gh release download "$record" --pattern "$sig" --dir "$work"
    gpg --batch --verify "$work/$sig" "$work/message"
  else
    gpg --batch --pinentry-mode loopback --passphrase-file "$GNUPGHOME/pass" \
      --local-user "$fpr" --output "$work/$sig" --detach-sign "$work/message"
    if ! grep -Fxq "$name" <<<"$assets"; then
      gh release upload "$record" "$binary"
    fi
    gh release upload "$record" "$work/$sig"
  fi
done
