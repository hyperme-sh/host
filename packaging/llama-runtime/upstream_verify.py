#!/usr/bin/env python3
"""Verify llama.cpp source and record CUDA base provenance for llama-runtime publish."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
LLAMA_REF_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
CUDA_IMAGE_RE = re.compile(
    r"^nvcr\.io/nvidia/cuda:[0-9]+(?:\.[0-9]+)*-[a-z0-9]+-ubuntu[0-9]+(?:\.[0-9]+)*$"
)
PLATFORM_RE = re.compile(r"^linux/[a-z0-9]+$")
LLAMA_REMOTE = "https://github.com/ggml-org/llama.cpp.git"


def read_pin(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def validate_llama_ref(ref: str) -> str:
    value = ref.strip()
    if not LLAMA_REF_RE.fullmatch(value):
        print(f"llama-runtime: invalid LLAMA_CPP_REF {value!r}", file=sys.stderr)
        raise SystemExit(1)
    return value


def validate_cuda_image(image_ref: str) -> str:
    value = image_ref.strip()
    if not CUDA_IMAGE_RE.fullmatch(value):
        print(f"llama-runtime: invalid CUDA base image {value!r}", file=sys.stderr)
        raise SystemExit(1)
    return value


def validate_platform(platform: str) -> str:
    value = platform.strip()
    if not PLATFORM_RE.fullmatch(value):
        print(f"llama-runtime: invalid platform {value!r}", file=sys.stderr)
        raise SystemExit(1)
    return value


def normalize_commit(sha: str) -> str:
    value = sha.strip().lower()
    if not COMMIT_RE.fullmatch(value):
        raise ValueError(f"invalid git commit {sha!r}")
    return value


def assert_llama_commit_matches(actual: str, documented: str) -> None:
    if normalize_commit(actual) != normalize_commit(documented):
        print(
            f"llama-runtime: llama.cpp checkout {actual} does not match "
            f"documented commit {documented}",
            file=sys.stderr,
        )
        raise SystemExit(1)


def parse_dockerfile_base_image(dockerfile_text: str) -> str:
    for raw in dockerfile_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.upper().startswith("FROM "):
            parts = line.split(maxsplit=1)
            if len(parts) < 2:
                continue
            image = parts[1].split("#", 1)[0].strip()
            if "@" in image:
                print(
                    "llama-runtime: Dockerfile CUDA base must stay tag-based (no @sha256)",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            registry, separator, _ = image.partition("/")
            if separator and registry == "nvcr.io":
                return validate_cuda_image(image)
    raise SystemExit("llama-runtime: could not parse CUDA base FROM in Dockerfile")


def resolve_registry_digest(image_ref: str, platform: str) -> str:
    image_ref = validate_cuda_image(image_ref)
    platform = validate_platform(platform)
    try:
        out = subprocess.check_output(
            [
                "docker",
                "buildx",
                "imagetools",
                "inspect",
                "--format",
                "{{json .}}",
                image_ref,
            ],
            text=True,
            stderr=subprocess.STDOUT,
        )
    except subprocess.CalledProcessError as exc:
        print(
            f"llama-runtime: could not inspect CUDA base {image_ref}: {exc.output}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    data = json.loads(out)
    if "manifests" in data:
        os_name, arch = platform.split("/", 1)
        for entry in data["manifests"]:
            plat = entry.get("platform") or {}
            if plat.get("os") == os_name and plat.get("architecture") == arch:
                return entry["digest"]
        print(
            f"llama-runtime: CUDA base {image_ref} has no manifest for {platform}",
            file=sys.stderr,
        )
        raise SystemExit(1)
    manifest = data.get("manifest") or {}
    digest = manifest.get("digest")
    if not digest:
        raise SystemExit(f"llama-runtime: no digest in inspect output for {image_ref}")
    return digest


def verify_llama_cpp_clone(ref: str, documented_commit: str) -> str:
    ref = validate_llama_ref(ref)
    documented_commit = normalize_commit(documented_commit)
    with tempfile.TemporaryDirectory(prefix="llama-cpp-verify-") as tmp:
        dest = Path(tmp) / "llama.cpp"
        try:
            subprocess.run(
                [
                    "git",
                    "clone",
                    "--depth",
                    "1",
                    "--branch",
                    ref,
                    LLAMA_REMOTE,
                    str(dest),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
        except subprocess.CalledProcessError as exc:
            print(
                "llama-runtime: could not clone llama.cpp for verification:"
                f" {exc.stderr or exc.stdout}",
                file=sys.stderr,
            )
            raise SystemExit(1) from exc
        actual = subprocess.check_output(
            ["git", "-C", str(dest), "rev-parse", "HEAD"],
            text=True,
        ).strip()
    assert_llama_commit_matches(actual, documented_commit)
    return actual


def publish_preamble(root: Path, platform: str) -> dict[str, str]:
    pin_dir = root / "packaging" / "llama-runtime"
    llama_ref = validate_llama_ref(read_pin(pin_dir / "LLAMA_CPP_REF"))
    llama_commit = normalize_commit(read_pin(pin_dir / "LLAMA_CPP_COMMIT"))
    dockerfile = (root / "deploy" / "agx" / "workload" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    cuda_base = parse_dockerfile_base_image(dockerfile)
    checked_out = verify_llama_cpp_clone(llama_ref, llama_commit)
    cuda_digest = resolve_registry_digest(cuda_base, platform)
    return {
        "llama_cpp_ref": llama_ref,
        "llama_cpp_commit": checked_out,
        "cuda_base_image": cuda_base,
        "cuda_base_digest": cuda_digest,
    }


def format_preamble_env(fields: dict[str, str]) -> str:
    lines = [f"{key}={value}" for key, value in fields.items()]
    return "\n".join(lines) + "\n"


PREAMBLE_REQUIRED = ("llama_cpp_commit", "cuda_base_image", "cuda_base_digest")


def parse_preamble_env(output: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        fields[key] = value
    missing = [key for key in PREAMBLE_REQUIRED if not fields.get(key)]
    if missing:
        print(
            f"llama-runtime: upstream preamble missing {', '.join(missing)}",
            file=sys.stderr,
        )
        raise SystemExit(1)
    return fields


def require_upstream_verify_success(exit_code: int, output: str) -> dict[str, str]:
    if exit_code != 0:
        print("llama-runtime: upstream verification failed", file=sys.stderr)
        raise SystemExit(exit_code)
    return parse_preamble_env(output)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        raise SystemExit(
            f"usage: {argv[0]} publish-preamble <repo-root> [platform] | "
            f"{argv[0]} parse-preamble"
        )
    cmd = argv[1]
    if cmd == "parse-preamble":
        parse_preamble_env(sys.stdin.read())
        return 0
    if cmd == "print-preamble-fields":
        fields = parse_preamble_env(sys.stdin.read())
        for key in PREAMBLE_REQUIRED:
            print(fields[key])
        return 0
    if cmd != "publish-preamble":
        raise SystemExit(f"unknown command {cmd!r}")
    root = Path(argv[2]).resolve()
    platform = validate_platform(argv[3] if len(argv) > 3 else "linux/arm64")
    fields = publish_preamble(root, platform)
    sys.stdout.write(format_preamble_env(fields))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))