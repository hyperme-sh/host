#!/usr/bin/env python3
"""Promotion helpers for llama-runtime (minor-line gate and release note blocks)."""
from __future__ import annotations

import re
import sys

SEMVER = re.compile(r"^v(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)$")


def parse_version(value: str) -> tuple[int, int, int]:
    match = SEMVER.fullmatch(value.strip())
    if not match:
        raise ValueError(f"invalid version tag {value!r}")
    return tuple(int(match.group(part)) for part in ("major", "minor", "patch"))


def minor_line_allows(current_prod: str, promote_to: str) -> bool:
    cur = parse_version(current_prod)
    new = parse_version(promote_to)
    if new[:2] != cur[:2]:
        return False
    return new >= cur


def hypermesh_promotion_block(
    *,
    pointer: str,
    from_version: str,
    to_version: str,
    source_sha: str,
    test_record: str,
    trigger: str,
    run_url: str,
    time_utc: str,
    digest: str | None = None,
) -> str:
    lines = [
        "```hypermesh-promotion",
        f"pointer: {pointer}",
        f"from: {from_version.lstrip('v')}",
        f"to: {to_version.lstrip('v')}",
        f"source_sha: {source_sha}",
        f"test_record: {test_record}",
        f"trigger: {trigger}",
        f"run_url: {run_url}",
        f"time: {time_utc}",
    ]
    if digest:
        lines.append(f"digest: {digest}")
    lines.append("```")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "minor-line":
        if not minor_line_allows(argv[2], argv[3]):
            raise SystemExit("promotion outside current prod minor line")
        return 0
    if cmd == "format-note":
        print(
            hypermesh_promotion_block(
                pointer=argv[2],
                from_version=argv[3],
                to_version=argv[4],
                source_sha=argv[5],
                test_record=argv[6],
                trigger=argv[7],
                run_url=argv[8],
                time_utc=argv[9],
                digest=argv[10] if len(argv) > 10 and argv[10] else None,
            ),
            end="",
        )
        return 0
    raise SystemExit(f"usage: {argv[0]} minor-line <current-prod> <to> | format-note ...")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))