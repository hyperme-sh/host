#!/usr/bin/env python3
"""Resolve a test-<sha> GitHub release for llama-runtime promotion."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys


def release_body(tag: str) -> str:
    return subprocess.check_output(
        ["gh", "release", "view", tag, "--json", "body", "--jq", ".body"],
        text=True,
    )


def record_version(body: str) -> str | None:
    for line in body.splitlines():
        if line.startswith("version:"):
            return line.split(":", 1)[1].strip()
    return None


def record_digest(body: str) -> str | None:
    for line in body.splitlines():
        if line.startswith("digest:"):
            return line.split(":", 1)[1].strip()
    return None


def record_source_sha(body: str) -> str | None:
    for line in body.splitlines():
        if line.startswith("source_sha:"):
            value = line.split(":", 1)[1].strip()
            if re.fullmatch(r"[0-9a-f]{40}", value):
                return value
    return None


def classify_publish_rerun(
    *,
    release_exists: bool,
    release_body: str,
    immutable_registry_digest: str | None,
) -> str:
    """Return complete (skip publish), proceed, or conflict."""
    if not release_exists:
        return "proceed"
    recorded = record_digest(release_body)
    if immutable_registry_digest is None:
        return "proceed"
    if not recorded:
        return "conflict"
    if immutable_registry_digest == recorded:
        return "complete"
    return "conflict"


def immutable_tag_must_not_change(
    *,
    release_exists: bool,
    release_body: str,
    immutable_registry_digest: str | None,
    build_digest: str,
) -> bool:
    """True when the existing immutable tag must be left unchanged."""
    if immutable_registry_digest is None:
        return False
    if not release_exists:
        if immutable_registry_digest != build_digest:
            print(
                "llama-runtime: refusing to move existing immutable test-<sha> tag",
                file=sys.stderr,
            )
            raise SystemExit(1)
        return True
    recorded = record_digest(release_body)
    if not recorded:
        print("llama-runtime: TEST record missing digest", file=sys.stderr)
        raise SystemExit(1)
    if immutable_registry_digest != recorded:
        print(
            "llama-runtime: immutable test-<sha> digest does not match TEST record",
            file=sys.stderr,
        )
        raise SystemExit(1)
    if build_digest != recorded:
        print(
            "llama-runtime: rebuild digest differs from immutable test-<sha> record",
            file=sys.stderr,
        )
        raise SystemExit(1)
    return True


def repository_slug() -> str:
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if repo:
        return repo
    return subprocess.check_output(
        ["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
        text=True,
    ).strip()


def list_release_tag_names() -> list[str]:
    repo = repository_slug()
    raw = subprocess.check_output(
        [
            "gh",
            "api",
            f"repos/{repo}/releases",
            "--paginate",
            "--jq",
            ".[].tag_name",
        ],
        text=True,
    )
    return [line for line in raw.splitlines() if line]


def find_test_record_by_sha(version: str, source_sha: str) -> str:
    tag = f"test-{source_sha}"
    if not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        raise SystemExit(1)
    try:
        body = release_body(tag)
    except subprocess.CalledProcessError:
        raise SystemExit(1) from None
    if record_version(body) != version:
        raise SystemExit(1)
    return tag


def find_test_record(version: str, source_sha: str = "") -> str:
    if source_sha:
        return find_test_record_by_sha(version, source_sha)
    matches: list[str] = []
    for tag in list_release_tag_names():
        if not tag.startswith("test-"):
            continue
        body = release_body(tag)
        if record_version(body) == version:
            matches.append(tag)
    if not matches:
        raise SystemExit(1)
    if len(matches) > 1:
        raise SystemExit(2)
    return matches[0]


def production_release_create_argv(tag: str, source_sha: str) -> list[str]:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError(f"invalid production release tag {tag!r}")
    if not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        raise ValueError(f"invalid source sha {source_sha!r}")
    return ["gh", "release", "create", tag, "--target", source_sha]


def immutable_skip_check(
    *,
    release_exists: bool,
    release_body: str,
    immutable_registry_digest: str,
    build_digest: str,
) -> bool:
    if not immutable_registry_digest:
        return False
    return immutable_tag_must_not_change(
        release_exists=release_exists,
        release_body=release_body,
        immutable_registry_digest=immutable_registry_digest,
        build_digest=build_digest,
    )


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "classify-publish-rerun":
        release_exists = argv[2].lower() in {"1", "true", "yes"}
        immutable = argv[3] if len(argv) > 3 and argv[3] != "-" else None
        body = sys.stdin.read()
        print(
            classify_publish_rerun(
                release_exists=release_exists,
                release_body=body,
                immutable_registry_digest=immutable,
            )
        )
        return 0
    if cmd == "immutable-skip-check":
        body = sys.stdin.read()
        release_exists = os.environ.get("RELEASE_EXISTS", "").lower() in {
            "1",
            "true",
            "yes",
        }
        immutable = os.environ.get("IMMUTABLE_DIGEST", "")
        build = os.environ.get("BUILD_DIGEST", "").strip()
        if not build:
            print(
                "llama-runtime: BUILD_DIGEST required for immutable-skip-check",
                file=sys.stderr,
            )
            raise SystemExit(1)
        if immutable_skip_check(
            release_exists=release_exists,
            release_body=body,
            immutable_registry_digest=immutable,
            build_digest=build,
        ):
            print("skip")
        return 0
    if len(argv) < 2 or cmd in {"-h", "--help"}:
        raise SystemExit(
            f"usage: {argv[0]} <version> [source_sha] | "
            f"{argv[0]} classify-publish-rerun <true|false> [immutable_digest] | "
            f"{argv[0]} immutable-skip-check"
        )
    version = argv[1]
    source_sha = argv[2] if len(argv) > 2 else ""
    print(find_test_record(version, source_sha))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))