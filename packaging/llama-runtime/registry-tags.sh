# shellcheck shell=bash
# Shared GHCR tag publication helpers. Sourced after layout.sh.

immutable_revision_tag() {
  printf 'sha-%s\n' "${1:?}"
}

manifest_missing() {
  local ref=$1 error
  [[ -n "${REGISTRY_LOOKUP_ERR:-}" && -f "$REGISTRY_LOOKUP_ERR" ]] || return 1
  error=$(<"$REGISTRY_LOOKUP_ERR")
  case "$error" in
    "ERROR: $ref: not found"|"$ref: not found"|"no such manifest: $ref"|"manifest unknown")
      return 0
      ;;
  esac
  [[ "$error" == *"MANIFEST_UNKNOWN"* || "$error" == *"manifest unknown"* ||
     "$error" == *"404"* ]] && return 0
  return 1
}

origin_main_revision() {
  git ls-remote --exit-code origin refs/heads/main 2>/dev/null | awk '{print $1}'
}

# Exit 0 without moving TEST when this build is no longer the live main tip.
retain_test_without_publication_unless_main_tip() {
  local revision=$1 current
  current=$(origin_main_revision) || return 1
  if [[ -z "$current" || "$current" != "$revision" ]]; then
    echo "llama-runtime: $revision is not the current main tip; retained without moving TEST"
    exit 0
  fi
}

# Reuse an existing immutable sha-<revision> tag when present; fail closed on lookup errors.
reuse_existing_immutable_digest() {
  local image=$1 revision=$2
  local immutable observed
  immutable="$image:$(immutable_revision_tag "$revision")"
  if observed=$(remote_manifest_digest "$immutable" 2>"$REGISTRY_LOOKUP_ERR"); then
    printf '%s\n' "$observed"
    return 0
  fi
  if manifest_missing "$immutable"; then
    return 1
  fi
  cat "$REGISTRY_LOOKUP_ERR" >&2
  return 2
}

remote_manifest_digest() {
  docker buildx imagetools inspect "$1" --format '{{printf "%s" .Manifest.Digest}}'
}

remote_config_digest() {
  local ref=$1
  python3 - "$ref" <<'PY'
import json, subprocess, sys
ref = sys.argv[1]
raw = subprocess.check_output(
    ["docker", "buildx", "imagetools", "inspect", "--raw", ref],
    text=True,
)
obj = json.loads(raw)
if isinstance(obj.get("manifests"), list):
    arm = [
        m for m in obj["manifests"]
        if m.get("platform", {}).get("os") == "linux"
        and m.get("platform", {}).get("architecture") == "arm64"
    ]
    if len(arm) != 1:
        raise SystemExit("llama-runtime: expected one linux/arm64 manifest")
    ref = f"{ref.rsplit('@', 1)[0]}@{arm[0]['digest']}"
    raw = subprocess.check_output(
        ["docker", "buildx", "imagetools", "inspect", "--raw", ref],
        text=True,
    )
    obj = json.loads(raw)
digest = obj.get("config", {}).get("digest")
if not isinstance(digest, str) or not digest.startswith("sha256:"):
    raise SystemExit("llama-runtime: remote image config digest is missing")
print(digest)
PY
}

# Bind immutable sha-<revision> after preflight. Requires digest ref @sha256:…
publish_main_immutable() {
  local image=$1 digest=$2 revision=$3
  local immutable
  immutable="$image:$(immutable_revision_tag "$revision")"

  if observed=$(remote_manifest_digest "$immutable" 2>"$REGISTRY_LOOKUP_ERR"); then
    if [[ "$observed" != "$digest" ]]; then
      echo "llama-runtime: $immutable already references different bytes" >&2
      return 1
    fi
  elif manifest_missing "$immutable"; then
    docker buildx imagetools create --prefer-index=false -t "$immutable" "$image@$digest"
    verify_same_digest "$digest" "$immutable"
  else
    cat "$REGISTRY_LOOKUP_ERR" >&2
    return 1
  fi
}

# Advance GHCR :latest only when this revision is still main tip (after admission proof).
advance_main_latest() {
  local image=$1 digest=$2 revision=$3
  local latest
  latest="$image:${4:-latest}"

  current_main=$(git ls-remote --exit-code origin refs/heads/main 2>/dev/null | awk '{print $1}')
  if [[ -z "$current_main" || "$current_main" != "$revision" ]]; then
    return 0
  fi

  if observed=$(remote_manifest_digest "$latest" 2>"$REGISTRY_LOOKUP_ERR"); then
    if [[ "$observed" == "$digest" ]]; then
      return 0
    fi
  elif ! manifest_missing "$latest"; then
    cat "$REGISTRY_LOOKUP_ERR" >&2
    return 1
  fi
  docker buildx imagetools create --prefer-index=false -t "$latest" "$image@$digest"
  verify_same_digest "$digest" "$latest"
}

# Locate a registry tag that matches digest. Fails on explicit drift for required refs.
resolve_registry_ref_for_digest() {
  local digest=$1
  shift
  local ref observed
  for ref in "$@"; do
    if observed=$(remote_manifest_digest "$ref" 2>"$REGISTRY_LOOKUP_ERR"); then
      if [[ "$observed" == "$digest" ]]; then
        printf '%s\n' "$ref"
        return 0
      fi
      case "$ref" in
        *:sha-*|*:v[0-9]*.[0-9]*.[0-9]*)
          echo "llama-runtime: $ref references different bytes" >&2
          return 1
          ;;
      esac
    elif ! manifest_missing "$ref"; then
      cat "$REGISTRY_LOOKUP_ERR" >&2
      return 1
    fi
  done
  echo "llama-runtime: no registry tag matches digest $digest" >&2
  return 1
}