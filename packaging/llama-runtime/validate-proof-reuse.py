#!/usr/bin/env python3
"""Validate that a retained llama-runtime proof may be reused on re-promotion."""
from __future__ import annotations

import json
import sys

REPOSITORY = "ghcr.io/hyperme-sh/llama-runtime"


def allowed_channels(logical: str, version_tag: str) -> set[str]:
    if logical == "prod":
        return {f"{REPOSITORY}:prod", f"{REPOSITORY}:{version_tag}"}
    if logical == "test":
        return {f"{REPOSITORY}:latest", f"{REPOSITORY}:test"}
    raise SystemExit("llama-runtime: invalid signing channel")


def manifest_compatible(manifest: dict, logical: str, version_tag: str, source: str, image_id: str,
                        platform_digest: str | None = None) -> bool:
    if manifest.get("schema") != 1:
        return False
    if manifest.get("version") != version_tag:
        return False
    if manifest.get("source_sha") != source:
        return False
    if "platform_digest" in manifest and manifest["platform_digest"] != platform_digest:
        return False
    if manifest.get("image_id") != image_id:
        return False
    return manifest.get("channel") in allowed_channels(logical, version_tag)


def main() -> None:
    logical, version_tag, source, image_id = sys.argv[1:5]
    manifest = json.load(sys.stdin)
    if manifest.get("variants", {}) != (json.loads(sys.argv[5]) if len(sys.argv) > 5 else {}):
        raise SystemExit("llama-runtime: retained backend configurations differ")
    if manifest_compatible(manifest, logical, version_tag, source, image_id, sys.argv[6] if len(sys.argv) > 6 else None):
        return
    raise SystemExit("llama-runtime: retained proof is incompatible with current publication")


if __name__ == "__main__":
    main()