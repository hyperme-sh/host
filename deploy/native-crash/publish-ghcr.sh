#!/usr/bin/env bash
# Publish validated crash SDK images to GHCR (immutable sha-* and optional latest per arch).
set -euo pipefail

HOST_REV=${HOST_REV:?}
ARCH=${ARCH:?}
[[ "$HOST_REV" =~ ^[0-9a-f]{40}$ ]]
[[ "$ARCH" == amd64 || "$ARCH" == arm64 ]]

qualified=${QUALIFIED_IMAGE:?}
contract_image=${CONTRACT_IMAGE:?}
registry="ghcr.io/hyperme-sh/host"
moving="$registry/crash-sdk:latest-$ARCH"
immutable="$registry/crash-sdk:sha-$HOST_REV-$ARCH"
contract_moving="${contract_image%:*}:latest-$ARCH"
contract_immutable="${contract_image%:*}:sha-$HOST_REV-$ARCH"

qualified_id=$(docker image inspect "$qualified" --format '{{.Id}}')
contract_id=$(docker image inspect "$contract_image" --format '{{.Id}}')
revision=$(docker image inspect "$qualified" --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}')
if [[ "$revision" != "$HOST_REV" ]]; then
  echo "crash-sdk: revision label mismatch" >&2
  exit 1
fi

: "${DOCKER_CONFIG:?isolated job login directory required}"
lookup_err="$DOCKER_CONFIG/lookup.err"
trap 'docker logout ghcr.io >/dev/null 2>&1 || true' EXIT
printf '%s' "$GHCR_TOKEN" | docker login ghcr.io -u "$GHCR_USER" --password-stdin

manifest_digest() {
  docker buildx imagetools inspect "$1" --format '{{printf "%s" .Manifest.Digest}}'
}

manifest_missing() {
  local ref=$1 error
  [[ -f "$lookup_err" ]] || return 1
  error=$(<"$lookup_err")
  case "$error" in
    "ERROR: $ref: not found"|"$ref: not found"|"no such manifest: $ref"|"manifest unknown")
      return 0
      ;;
  esac
  [[ "$error" == *"MANIFEST_UNKNOWN"* || "$error" == *"manifest unknown"* ||
     "$error" == *"404"* ]] && return 0
  return 1
}

sdk_immutable_reuse=false
if manifest_digest "$immutable" 2>"$lookup_err" >/dev/null; then
  docker pull "$immutable" >/dev/null
  if [[ "$(docker image inspect "$immutable" --format '{{.Id}}')" != "$qualified_id" ]]; then
    echo "Refusing to overwrite $immutable with a different image" >&2
    exit 1
  fi
  sdk_immutable_reuse=true
elif ! manifest_missing "$immutable"; then
  cat "$lookup_err" >&2
  exit 1
fi

contract_immutable_reuse=false
if manifest_digest "$contract_immutable" 2>"$lookup_err" >/dev/null; then
  docker pull "$contract_immutable" >/dev/null
  if [[ "$(docker image inspect "$contract_immutable" --format '{{.Id}}')" != "$contract_id" ]]; then
    echo "Refusing to overwrite $contract_immutable with a different image" >&2
    exit 1
  fi
  contract_immutable_reuse=true
elif ! manifest_missing "$contract_immutable"; then
  cat "$lookup_err" >&2
  exit 1
fi

current_main=$(git ls-remote --exit-code origin refs/heads/main | awk '{print $1}')
on_tip=false
if [[ -n "$current_main" && "$current_main" == "$HOST_REV" ]]; then
  on_tip=true
fi

digest=""
if [[ "$on_tip" == true ]]; then
  docker tag "$qualified_id" "$moving"
  docker tag "$contract_id" "$contract_moving"
  pushed=$(docker push "$moving")
  docker push "$contract_moving" >/dev/null
  digest=$(awk '/digest: sha256:/ {print $3}' <<< "$pushed")
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
  [[ "$(manifest_digest "$moving")" == "$digest" ]]
else
  digest=$(docker image inspect "$qualified" --format '{{.Id}}')
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
fi

publish_sdk_immutable() {
  if [[ "$sdk_immutable_reuse" == true ]]; then
    return 0
  fi
  if [[ "$on_tip" == true ]]; then
    docker buildx imagetools create --prefer-index=false --tag "$immutable" "$moving"
  else
    docker tag "$qualified_id" "$immutable"
    docker push "$immutable" >/dev/null
    digest=$(manifest_digest "$immutable")
  fi
  [[ "$(manifest_digest "$immutable")" == "$digest" ]]
}

publish_contract_immutable() {
  if [[ "$contract_immutable_reuse" == true ]]; then
    return 0
  fi
  if [[ "$on_tip" == true ]]; then
    docker buildx imagetools create --prefer-index=false --tag "$contract_immutable" "$contract_moving"
  else
    docker tag "$contract_id" "$contract_immutable"
    docker push "$contract_immutable" >/dev/null
  fi
  docker pull "$contract_immutable" >/dev/null
  [[ "$(docker image inspect "$contract_immutable" --format '{{.Id}}')" == "$contract_id" ]]
}

publish_sdk_immutable
publish_contract_immutable

if [[ "$sdk_immutable_reuse" == true && "$on_tip" == true ]]; then
  [[ "$(manifest_digest "$immutable")" == "$digest" ]]
fi

if [[ "$on_tip" == true ]]; then
  docker pull "$moving"
  [[ "$(docker image inspect "$moving" --format '{{.Id}}')" == "$qualified_id" ]]
fi
echo "published crash-sdk $ARCH for $HOST_REV"