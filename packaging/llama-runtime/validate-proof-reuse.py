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


def manifest_compatible(path: str, logical: str, version_tag: str, source: str, image_id: str) -> bool:
    with open(path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    if manifest.get("schema") != 1:
        return False
    if manifest.get("version") != version_tag:
        return False
    if manifest.get("source_sha") != source:
        return False
    if manifest.get("image_id") != image_id:
        return False
    return manifest.get("channel") in allowed_channels(logical, version_tag)


def main() -> None:
    path, logical, version_tag, source, image_id = sys.argv[1:6]
    if manifest_compatible(path, logical, version_tag, source, image_id):
        return
    raise SystemExit("llama-runtime: retained proof is incompatible with current publication")


if __name__ == "__main__":
    main()