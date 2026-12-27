"""Collect immutable Linux backend configurations before signing the release."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

IMAGE = "ghcr.io/hyperme-sh/llama-runtime"
TARGETS = {"llama-cpp-cpu": "arm64", "llama-cpp-vulkan": "amd64", "hip-rocm": "amd64"}


def read_json(*args):
    return json.loads(subprocess.check_output(args))


def checked_digest(value):
    if not isinstance(value, str) or not re.fullmatch("sha256:[a-f0-9]{64}", value):
        raise ValueError("missing Linux backend digest")
    return "sha256:" + bytes.fromhex(value[7:]).hex()


def collect(channel, source):
    if not re.fullmatch("[0-9a-f]{40}", source) or channel not in ("test", "prod"):
        raise ValueError("invalid source or channel")
    source = bytes.fromhex(source).hex()
    if channel == "prod":
        previous = read_json("gh", "release", "download", "test-" + source,
                             "--pattern", "llama-runtime-image.json", "--output", "-")
        if previous["source_sha"] != source:
            raise ValueError("runtime source mismatch")
        if "variants" not in previous:
            return {}
        digests = {k: v["digest"] for k, v in previous["variants"].items()}
    else:
        digests = dict(zip(TARGETS, (os.environ[k] for k in ("CPU_DIGEST", "VULKAN_DIGEST", "ROCM_DIGEST"))))
    result = {}
    for backend, arch in TARGETS.items():
        digest = checked_digest(digests[backend])
        ref = IMAGE + "@" + digest
        if channel == "prod":
            subprocess.run(["gh", "attestation", "verify", "oci://" + ref,
                            "--repo", "hyperme-sh/host", "--source-ref", "refs/heads/main",
                            "--source-digest", source, "--deny-self-hosted-runners",
                            "--signer-workflow", "hyperme-sh/host/.github/workflows/llama-runtime.yml"],
                           check=True, stdout=sys.stderr)
        cmd = ("docker", "buildx", "imagetools", "inspect")
        image = read_json(*cmd, "--format", "{{json .Image}}", ref)
        labels = image["config"]["Labels"]
        if (image["os"] != "linux" or image["architecture"] != arch
                or labels.get("sh.hyperme.runtime.backend") != backend
                or labels.get("org.opencontainers.image.revision") != source):
            raise ValueError(f"wrong platform, backend or revision for {backend}")
        image_id = checked_digest(read_json(*cmd, "--raw", ref)["config"]["digest"])
        result[backend] = dict(digest=digest, image_id=image_id, architecture=arch)
    return result


if __name__ == "__main__":
    print(json.dumps(collect(os.environ["SIGNING_CHANNEL"], os.environ["SIGNING_SOURCE"])))
