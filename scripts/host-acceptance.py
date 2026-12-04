#!/usr/bin/env python3
"""Collect live Linux acceptance evidence; never installs, enrolls, reboots or sells."""
import argparse
from contextlib import contextmanager
import datetime
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time

LIMIT = 2 << 20


@contextmanager
def verified_installer(path):
    """Open the absolute installer and retain the verified file for execution."""
    message = "use the absolute root-owned verified installer without writable permissions"
    if not path.is_absolute():
        raise ValueError(message)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError(message)
        yield fd
    finally:
        os.close(fd)


def run_json(argv, timeout=120, *, executable_fd=None):
    """Bound both output and the whole command; never print child diagnostics."""
    executable = f"/proc/self/fd/{executable_fd}" if executable_fd is not None else None
    pass_fds = (executable_fd,) if executable_fd is not None else ()
    process = subprocess.Popen(argv, executable=executable, pass_fds=pass_fds,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               start_new_session=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
    deadline = time.monotonic() + timeout
    result = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError("status command timed out")
                for key, _ in selector.select(min(remaining, 1)):
                    part = os.read(key.fileobj.fileno(), 65536)
                    if not part:
                        selector.unregister(key.fileobj)
                        continue
                    result.extend(part)
                    if len(result) > LIMIT:
                        raise ValueError("status output too large")
        status = process.wait(timeout=max(0.01, deadline - time.monotonic()))
        if status:
            raise ValueError("status command failed; inspect its normal status output locally")
        return json.loads(result)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        process.stdout.close()


def read_private_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("plan/evidence must be a private regular file owned by the caller")
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("plan/evidence too large")
    return json.loads(raw)


def assess(status, expected):
    if (not isinstance(status, dict) or status.get("schema") != 1 or
        status.get("plan_sha256") != expected or status.get("attention_required") is not False or
        status.get("activation_allowed") is not False or status.get("selling_allowed") is not False or
        status.get("plane_sell_state") != "paused"):
        raise ValueError("live readiness must pass and the host must remain paused")
    gates = status.get("gates")
    required = {"installed_files", "identity", "certification_history", "activation_marker",
                "reboot", "control_plane", "class", "intake", "certification",
                "schedule", "heartbeat", "selling_state", "agent_service", "aiuditor"}
    if not isinstance(gates, list) or not gates or any(not isinstance(g, dict) or g.get("state") != "passed" for g in gates):
        raise ValueError("live readiness has blocked or malformed gates")
    if not required.issubset({g.get("id") for g in gates}):
        raise ValueError("live readiness gates are incomplete")
    age = status.get("heartbeat_age_seconds")
    if type(age) is not int or not 0 <= age < 120:
        raise ValueError("a fresh heartbeat is required")
    history = status.get("certification_history", {})
    if history.get("collection") != "collected" or history.get("state") != "active":
        raise ValueError("active certification evidence is required")
    return {"gates": sorted(g["id"] for g in gates), "heartbeat_age_seconds": age,
            "plane_sell_state": "paused", "selling_enabled_by_acceptance": False}


def publish(path, report):
    path = Path(path)
    with tempfile.NamedTemporaryFile(prefix=".host-acceptance-", dir=path.parent) as stage:
        os.fchmod(stage.fileno(), 0o600)
        stage.write((json.dumps(report, indent=2) + "\n").encode())
        stage.flush()
        os.fsync(stage.fileno())
        os.link(stage.name, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def configured_path(parser, supplied, setting, *, default=None, required=True):
    value = os.environ.get(setting, default)
    if not value:
        if required or supplied is not None:
            parser.error(f"Set {setting} to the operator-selected path")
        return None
    path = Path(value)
    if not path.is_absolute():
        parser.error(f"Set {setting} to an absolute path")
    if supplied is not None and supplied.absolute() != path:
        parser.error(f"Path must match {setting}")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installer", type=Path, help="Confirm HOST_ACCEPTANCE_INSTALLER")
    parser.add_argument("--certification-plan", type=Path, help="Confirm HOST_ACCEPTANCE_CERTIFICATION_PLAN")
    parser.add_argument("--phase", choices=("initial-ready", "after-maintenance", "after-repair"), required=True)
    parser.add_argument("--maintenance-plan", type=Path, help="Confirm HOST_ACCEPTANCE_MAINTENANCE_PLAN")
    parser.add_argument("--recovery-plan", type=Path, help="Confirm HOST_ACCEPTANCE_RECOVERY_PLAN")
    parser.add_argument("--output", type=Path, help="Confirm HOST_ACCEPTANCE_OUTPUT")
    args = parser.parse_args(argv)
    installer = configured_path(parser, args.installer, "HOST_ACCEPTANCE_INSTALLER",
                                default="/usr/local/bin/hypermesh-host")
    certification = configured_path(parser, args.certification_plan, "HOST_ACCEPTANCE_CERTIFICATION_PLAN")
    maintenance_path = configured_path(parser, args.maintenance_plan, "HOST_ACCEPTANCE_MAINTENANCE_PLAN",
                                       required=args.phase != "initial-ready")
    recovery_path = configured_path(parser, args.recovery_plan, "HOST_ACCEPTANCE_RECOVERY_PLAN",
                                    required=args.phase == "after-repair")
    output = configured_path(parser, args.output, "HOST_ACCEPTANCE_OUTPUT")
    try:
        if os.geteuid() != 0:
            raise ValueError("run as root to read existing private host state")
        plan = read_private_json(certification)
        digest = plan.get("plan_sha256", "")
        if not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None:
            raise ValueError("invalid certification plan digest")
        if args.phase != "initial-ready":
            maintenance = read_private_json(maintenance_path)
            sha = maintenance.get("plan_sha256", "")
            if not isinstance(sha, str) or re.fullmatch("[0-9a-f]{64}", sha) is None:
                raise ValueError("invalid maintenance digest")
            if maintenance.get("certification", {}).get("plan_sha256") != digest:
                raise ValueError("maintenance belongs to another certification")
            journal = read_private_json(Path("/var/lib/hypermesh/installer") / ("maintenance-" + sha + ".json"))
            if journal.get("plan_sha256") != sha or journal.get("state") != "complete":
                raise ValueError("maintenance resume has not completed")
        if args.phase == "after-repair":
            recovery = read_private_json(recovery_path)
            sha = recovery.get("plan_sha256", "")
            if not isinstance(sha, str) or re.fullmatch("[0-9a-f]{64}", sha) is None or recovery.get("operation") != "repair":
                raise ValueError("invalid repair plan")
            if recovery.get("agent", {}).get("plan_sha256") != plan.get("agent", {}).get("plan_sha256"):
                raise ValueError("repair belongs to another installation")
            journal = read_private_json(Path("/var/lib/hypermesh/installer") / ("recovery-" + sha) / "journal.json")
            if journal.get("plan_sha256") != sha or journal.get("state") != "complete":
                raise ValueError("repair has not completed")
        with verified_installer(installer) as fd:
            status = run_json(
                ["hypermesh-host", "host-status", f"--plan={certification}"],
                executable_fd=fd,
            )
        summary = assess(status, digest)
        report = {"schema": 1, "phase": args.phase, "observed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  "readiness_passed": True, "physical_soak_completed": False, **summary}
        publish(output, report)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        parser.exit(1, "acceptance: evidence incomplete or unsafe; inspect host-status and the selected private plans locally. No host changes made.\n")
    print("Readiness evidence saved. Host remains paused. Physical soak and operator observations are separate.")


if __name__ == "__main__":
    main()
