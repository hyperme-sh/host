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
      if [[ -n "${VERSION_TAG:-}" ]]; then
        semver_tag "$VERSION_TAG"
        return
      fi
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

ghcr_image() {
  printf '%s\n' "${GHCR_REPOSITORY:-ghcr.io/hyperme-sh/llama-runtime}"
}

image_refs() {
  local version_tag=$1
  local acr_server=${ACR_LOGIN_SERVER:?set ACR_LOGIN_SERVER}
  local acr_repo=${ACR_IMAGE_REPO:-llama-runtime}
  GHCR_IMAGE=$(ghcr_image)
  export GHCR_IMAGE
  export ACR_IMAGE="$acr_server/$acr_repo"
  export VERSION_TAG=$version_tag
}

test_record_tag() {
  printf 'test-%s\n' "${SOURCE_SHA:?}"
}

host_only_test_record() {
  [[ "$1" == "Qualified TEST publication of ${SOURCE_SHA:?}." ]]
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

# Historical TEST builds can have an authorized version with no registry tag yet.
ensure_version_image() {
  local target=$1 source=$2 digest=$3 observed
  if observed=$(docker buildx imagetools inspect "$target" --format '{{.Manifest.Digest}}' 2>&1); then
    if [[ "$observed" != "$digest" ]]; then
      echo "llama-runtime: $target already identifies different bytes" >&2
      return 1
    fi
  else
    case "$observed" in
      "ERROR: $target: not found"|"$target: not found"|"no such manifest: $target"|"manifest unknown")
        docker buildx imagetools create --prefer-index=false -t "$target" "$source" || return 1
        ;;
      *)
        printf '%s\n' "$observed" >&2
        return 1
        ;;
    esac
  fi
  verify_same_digest "$digest" "$target"
}

# Inputs used by the installed-host compatibility channel.
runtime_paths=(
  deploy/agx/workload
  deploy/seeed-j4012/workload
  packaging/llama-runtime
  packaging/release/layout.sh
  .github/workflows/llama-runtime.yml
)

runtime_inputs_current() {
  local root=$1 source_sha=$2 main
  git -C "$root" fetch --no-tags origin refs/heads/main || return 2
  main=$(git -C "$root" rev-parse FETCH_HEAD) || return 2
  git -C "$root" merge-base --is-ancestor "$source_sha" "$main" || return 2
  git -C "$root" diff --quiet "$source_sha" "$main" -- "${runtime_paths[@]}"
}

skip_if_superseded() {
  local status
  if runtime_inputs_current "$@"; then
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

assert_version_tag_matches_version_file() {
  local root=$1 version_tag ref_tag
  version_tag=${2:-$(version_for_ref "$root" "${GITHUB_REF:?}")}
  case "${GITHUB_REF:?}" in
    refs/tags/v*) ref_tag=${GITHUB_REF#refs/tags/} ;;
    *)
      echo "llama-runtime: version tag check requires refs/tags/v*" >&2
      return 1
      ;;
  esac
  if [[ "$version_tag" != "$ref_tag" ]]; then
    echo "llama-runtime: tag $ref_tag does not match VERSION ($version_tag)" >&2
    return 1
  fi
}

# Require a main TEST admission record before writing semver tags to GHCR.
require_signed_test_admission() {
  local root=$1 version_tag=$2 record body recorded_version recorded_source assets name
  record=$(test_record_tag)
  assert_version_tag_matches_version_file "$root" "$version_tag"
  if ! gh release view "$record" >/dev/null 2>&1; then
    echo "llama-runtime: missing TEST admission release $record" >&2
    exit 1
  fi
  assets=$(gh release view "$record" --json assets --jq '.assets[].name')
  for name in llama-runtime-image.json llama-runtime-image.json.sig; do
    if ! grep -Fxq "$name" <<<"$assets"; then
      echo "llama-runtime: missing signed admission asset $name on $record" >&2
      exit 1
    fi
  done
  body=$(gh release view "$record" --json body --jq .body)
  recorded_version=$(sed -n 's/^version: \(.*\)$/\1/p' <<<"$body")
  recorded_source=$(sed -n 's/^source_sha: \([0-9a-f]\{40\}\)$/\1/p' <<<"$body")
  if [[ "$recorded_version" != "$version_tag" || "$recorded_source" != "${SOURCE_SHA:?}" ]]; then
    echo "llama-runtime: TEST admission does not match $version_tag at $SOURCE_SHA" >&2
    exit 1
  fi
}

verify_test_attestation() {
  local digest=$1 ref=$2 source_sha=$3 repo=${GITHUB_REPOSITORY:-hyperme-sh/host}
  local -a verify=(gh attestation verify "oci://$GHCR_IMAGE@$digest"
    --repo "$repo" --signer-workflow "$repo/.github/workflows/llama-runtime.yml"
    --source-digest "$source_sha" --deny-self-hosted-runners)
  if "${verify[@]}" --source-ref "$ref"; then
    return 0
  fi
  if [[ "$ref" == refs/tags/v* ]]; then
    "${verify[@]}" --source-ref refs/heads/main
  else
    return 1
  fi
}

runtime_pointer_branch=llama-runtime-channels

check_runtime_pointer() {
  local channel=$1 pointer=$2 repo=${GITHUB_REPOSITORY:-hyperme-sh/host} current published wanted
  if ! current=$(gh api "repos/$repo/contents/runtime-channels/$channel.json?ref=$runtime_pointer_branch" 2>&1); then
    if [[ "$current" == *"(HTTP 404)"* ]]; then
      return 0
    fi
    echo "$current" >&2
    return 1
  fi
  published=$(jq -er '.content' <<<"$current" | base64 -d | jq -er '.payload' | base64 -d) || return 1
  wanted=$(jq -er '.payload' "$pointer" | base64 -d) || return 1
  if ! jq -e --arg channel "$channel" --argjson wanted "$wanted" \
    '.channel == $channel and .run_number <= $wanted.run_number and
      (.asset_id < $wanted.asset_id or
        (.asset_id == $wanted.asset_id and .source_sha == $wanted.source_sha))' <<<"$published" >/dev/null; then
    echo "llama-runtime: current channel pointer would move backwards" >&2
    return 1
  fi
  jq -er '.sha' <<<"$current"
}

publish_runtime_pointer() {
  local channel=$1 pointer=$2 repo=${GITHUB_REPOSITORY:-hyperme-sh/host} location current_sha content
  if ! gh api "repos/$repo/git/ref/heads/$runtime_pointer_branch" >/dev/null 2>&1; then
    gh api --method POST "repos/$repo/git/refs" -f "ref=refs/heads/$runtime_pointer_branch" \
      -f "sha=${GITHUB_SHA:?}" --silent
  fi
  location="repos/$repo/contents/runtime-channels/$channel.json"
  current_sha=$(check_runtime_pointer "$channel" "$pointer")
  content=$(base64 -w0 "$pointer")
  jq -n --arg channel "$channel" --arg branch "$runtime_pointer_branch" \
    --arg content "$content" --arg sha "$current_sha" \
    '{message:("Advance Llama runtime "+$channel+" pointer"),branch:$branch,content:$content}
      + (if $sha == "" then {} else {sha:$sha} end)' |
    gh api --method PUT "$location" --input - --silent
}
