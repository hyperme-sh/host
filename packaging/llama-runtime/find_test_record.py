#!/usr/bin/env python3
"""Resolve a test-<sha> GitHub release for llama-runtime promotion."""
from __future__ import annotations

import json
import subprocess
import sys


def release_body(tag: str) -> str:
    return subprocess.check_output(
        ["gh", "release", "view", tag, "--json", "body", "--jq", ".body"],
        text=True,
    )


def find_test_record(version: str, source_sha: str = "") -> str:
    tags = json.loads(
        subprocess.check_output(
            ["gh", "release", "list", "--limit", "100", "--json", "tagName"],
            text=True,
        )
    )
    matches: list[str] = []
    for row in tags:
        tag = row["tagName"]
        if not tag.startswith("test-"):
            continue
        if source_sha and tag != f"test-{source_sha}":
            continue
        body = release_body(tag)
        if f"version: {version}" in body:
            matches.append(tag)
    if not matches:
        raise SystemExit(1)
    if len(matches) > 1:
        raise SystemExit(2)
    return matches[0]


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        raise SystemExit(f"usage: {argv[0]} <version> [source_sha]")
    version = argv[1]
    source_sha = argv[2] if len(argv) > 2 else ""
    print(find_test_record(version, source_sha))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))