# shellcheck shell=bash
# Shared llama-runtime registry layout. Sourced by publish-test.sh and promote.sh.

semver_tag() {
  local raw=$1
  case "$raw" in
    v[0-9]*.[0-9]*.[0-9]*)
      printf '%s\n' "$raw"
      ;;
    [0-9]*.[0-9]*.[0-9]*)
      printf 'v%s\n' "$raw"
      ;;
    *)
      echo "llama-runtime: invalid version tag ${raw}" >&2
      return 1
      ;;
  esac
}

version_for_ref() {
  local root=$1 ref=$2
  local version_file="$root/packaging/llama-runtime/VERSION"
  case "$ref" in
    refs/tags/v*)
      basename "$ref"
      ;;
    refs/heads/main)
      if [ ! -f "$version_file" ]; then
        echo "llama-runtime: missing $version_file" >&2
        return 1
      fi
      semver_tag "$(tr -d '[:space:]' < "$version_file")"
      ;;
    *)
      echo "llama-runtime: unsupported ref ${ref}" >&2
      return 1
      ;;
  esac
}

image_refs() {
  local version_tag=$1
  local ghcr_repo=${GHCR_REPOSITORY:-ghcr.io/hyperme-sh/llama-runtime}
  local acr_server=${ACR_LOGIN_SERVER:?set ACR_LOGIN_SERVER}
  local acr_repo=${ACR_IMAGE_REPO:-llama-runtime}
  export GHCR_IMAGE=$ghcr_repo
  export ACR_IMAGE="$acr_server/$acr_repo"
  export VERSION_TAG=$version_tag
}

test_record_tag() {
  printf 'test-%s\n' "${SOURCE_SHA:?}"
}

image_digest() {
  local ref=$1
  docker buildx imagetools inspect "$ref" --format '{{json .}}' |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["manifest"]["digest"])'
}

verify_same_digest() {
  local expected=$1
  shift
  local ref digest
  for ref in "$@"; do
    digest=$(image_digest "$ref") || return 1
    if [ "$digest" != "$expected" ]; then
      echo "llama-runtime: $ref is $digest, expected $expected" >&2
      return 1
    fi
  done
}