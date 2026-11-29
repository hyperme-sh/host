#!/usr/bin/env bash
# Retag an existing TEST-passed llama-runtime version to :prod and :latest (GHCR + ACR). No rebuild.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"

to_tag=$(semver_tag "${PROMOTE_VERSION:?set PROMOTE_VERSION}")
image_refs "$to_tag"

record=$(
  gh release list --limit 100 --json tagName,body |
    python3 -c 'import json,sys
version=sys.argv[1]
for row in json.load(sys.stdin):
    tag=row["tagName"]
    body=row.get("body") or ""
    if tag.startswith("test-") and f"version: {version}" in body:
        print(tag)
        break' "$to_tag"
)
if [[ -z "$record" ]]; then
  echo "llama-runtime: no test-<sha> record for $to_tag" >&2
  exit 1
fi

body=$(gh release view "$record" --json body --jq .body)
SOURCE_SHA=${PROMOTE_SOURCE_SHA:-}
if [[ -z "$SOURCE_SHA" ]]; then
  SOURCE_SHA=$(printf '%s' "$body" | sed -n 's/^source_sha: \([0-9a-f]\{40\}\)$/\1/p')
fi
if [[ -z "$SOURCE_SHA" ]]; then
  echo "llama-runtime: could not resolve source_sha for promotion" >&2
  exit 1
fi

digest=$(image_digest "$GHCR_IMAGE:$to_tag")
if ! printf '%s' "$body" | grep -q "$digest"; then
  echo "llama-runtime: TEST record $record does not list digest $digest" >&2
  exit 1
fi

from_tag=${CURRENT_PROD_VERSION:-}
note_from=${from_tag:-none}
if [[ -n "$from_tag" ]]; then
  from_tag=$(semver_tag "$from_tag")
  python3 "$root/packaging/llama-runtime/promotion.py" minor-line "$from_tag" "$to_tag"
fi

for registry_image in "$GHCR_IMAGE" "$ACR_IMAGE"; do
  docker buildx imagetools create \
    -t "$registry_image:prod" \
    -t "$registry_image:latest" \
    "$GHCR_IMAGE:$to_tag"
  docker buildx imagetools create -t "$registry_image:$to_tag" "$GHCR_IMAGE:$to_tag"
done

verify_same_digest "$digest" \
  "$GHCR_IMAGE:$to_tag" "$GHCR_IMAGE:prod" "$GHCR_IMAGE:latest" \
  "$ACR_IMAGE:$to_tag" "$ACR_IMAGE:prod" "$ACR_IMAGE:latest"

trigger=${PROMOTION_TRIGGER:-${GITHUB_ACTOR:-manual}}
run_url=${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-hyperme-sh/host}/actions/runs/${GITHUB_RUN_ID:-0}
time_utc=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
note=$(python3 "$root/packaging/llama-runtime/promotion.py" format-note \
  prod "$note_from" "$to_tag" "$SOURCE_SHA" "$record" "$trigger" "$run_url" "$time_utc" "$digest")

if gh release view "$to_tag" >/dev/null 2>&1; then
  release_body=$(gh release view "$to_tag" --json body --jq .body)
  printf '%s\n%s' "$release_body" "$note" | gh release edit "$to_tag" --notes-file -
else
  gh release create "$to_tag" --title "$to_tag" --notes "$note"
fi

echo "promoted $to_tag to prod/latest on ghcr + acr"