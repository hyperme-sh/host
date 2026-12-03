#!/usr/bin/env python3
"""Build a deterministic measured initrd; never start a guest or activate it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct

POLICY = "processed-input-accepted-output-v1"
MAX_ELF_BYTES = 128 << 20
MAX_TEMPLATE_BYTES = 16384


def read_regular_file(path, max_bytes):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_bytes:
            raise ValueError("expected a regular input file within its size limit")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError("input file exceeds its size limit")
    return raw


def static_elf(path):
    raw = read_regular_file(path, MAX_ELF_BYTES)
    if len(raw) < 64 or raw[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", raw, 18)[0] != 62:
        raise ValueError("expected an x86-64 ELF")
    offset = struct.unpack_from("<Q", raw, 32)[0]
    size, count = struct.unpack_from("<HH", raw, 54)
    if size < 56 or count < 1 or count > 2048 or offset + size * count > len(raw):
        raise ValueError("invalid ELF program headers")
    kinds = [struct.unpack_from("<I", raw, offset + size * i)[0] for i in range(count)]
    if 3 in kinds or 1 not in kinds:
        raise ValueError("measured guest binaries must be static")
    return raw


def cpio(entries):
    output = bytearray()
    for inode, (name, mode, data) in enumerate(entries + [("TRAILER!!!", 0, b"")], 1):
        encoded = name.encode() + b"\0"
        fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0]
        output += b"070701" + b"".join(f"{value:08x}".encode() for value in fields)
        output += encoded
        output += b"\0" * (-len(output) % 4)
        output += data
        output += b"\0" * (-len(output) % 4)
    return bytes(output)


def build(guest, engine, template, owner_key, model_sha256, drift_ppm):
    for value in (owner_key, model_sha256):
        if not re.fullmatch("[0-9a-f]{64}", value) or value == "0" * 64:
            raise ValueError("a configured public key and model digest are required")
    if not 1 <= drift_ppm <= 10000:
        raise ValueError("qualified drift allowance required")
    init = static_elf(guest)
    counted = static_elf(engine)
    text = read_regular_file(template, MAX_TEMPLATE_BYTES)
    text.decode("utf-8")
    if not text or b"\0" in text:
        raise ValueError("invalid fixed template")
    profile = dict(owner_key=owner_key, model_sha256=model_sha256,
                   tokenizer_sha256=model_sha256,
                   template_sha256=hashlib.sha256(text).hexdigest(),
                   runtime_sha256=hashlib.sha256(counted).hexdigest(),
                   policy_sha256=hashlib.sha256(POLICY.encode()).hexdigest(),
                   drift_ppm=drift_ppm)
    directories = ["dev", "etc", "etc/hypermesh-meter", "input", "journal", "proc", "run", "sys", "usr", "usr/bin"]
    entries = [(name, 0o040755, b"") for name in directories]
    entries += [("etc/resolv.conf", 0o100444, b"nameserver 10.0.2.3\n"),
                ("init", 0o100500, init),
                ("usr/bin/hypermesh-counted-cpu", 0o100500, counted),
                ("etc/hypermesh-meter/profile.json", 0o100400,
                 json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()),
                ("etc/hypermesh-meter/template.txt", 0o100400, text)]
    return cpio(sorted(entries)), profile


def write_artifacts(target, raw, profile):
    manifest = {
        "initrd_sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
        "profile": profile,
        "approved_measurement": None,
    }
    artifacts = (
        ("initrd.cpio", raw),
        ("guest-profile.json", (json.dumps(profile, indent=2) + "\n").encode()),
        ("artifact.json", (json.dumps(manifest, indent=2) + "\n").encode()),
    )
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    created = []
    try:
        metadata = os.fstat(directory)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022 or os.listdir(directory):
            raise ValueError("output directory must be empty and writable only by its owner")
        for name, data in artifacts:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
            created.append(name)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
    except BaseException:
        for name in reversed(created):
            os.unlink(name, dir_fd=directory)
        raise
    finally:
        os.close(directory)


def configured_path(parser, supplied, setting):
    value = os.environ.get(setting)
    if not value:
        parser.error(f"Set {setting} to the build path")
    path = Path(value).absolute()
    if supplied is not None and supplied.absolute() != path:
        parser.error(f"Path must match {setting}")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("guest", "engine", "template", "output"):
        parser.add_argument("--" + name, type=Path, help=f"Confirm TRUSTED_INITRD_{name.upper()}")
    parser.add_argument("--owner-key", required=True)
    parser.add_argument("--model-sha256", required=True)
    parser.add_argument("--drift-ppm", type=int, required=True)
    args = parser.parse_args(argv)
    guest = configured_path(parser, args.guest, "TRUSTED_INITRD_GUEST")
    engine = configured_path(parser, args.engine, "TRUSTED_INITRD_ENGINE")
    template = configured_path(parser, args.template, "TRUSTED_INITRD_TEMPLATE")
    output = configured_path(parser, args.output, "TRUSTED_INITRD_OUTPUT")
    raw, profile = build(guest, engine, template, args.owner_key, args.model_sha256, args.drift_ppm)
    write_artifacts(output, raw, profile)


if __name__ == "__main__":
    main()
