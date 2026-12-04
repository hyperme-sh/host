#!/usr/bin/env python3
import importlib.util
import io
from contextlib import nullcontext
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("acceptance", Path(__file__).with_name("host-acceptance.py"))
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)


class AcceptanceTests(unittest.TestCase):
    def good(self):
        return {"schema": 1, "plan_sha256": "a"*64, "attention_required": False,
                "activation_allowed": False, "selling_allowed": False, "plane_sell_state": "paused",
                "heartbeat_age_seconds": 20, "certification_history": {"collection": "collected", "state": "active"},
                "gates": [{"id": name, "state": "passed"} for name in (
                    "installed_files", "identity", "certification_history", "activation_marker", "reboot",
                    "control_plane", "class", "intake", "certification", "schedule", "heartbeat",
                    "selling_state", "agent_service", "aiuditor")]}

    def test_fail_closed_and_redacted(self):
        good = self.good()
        self.assertFalse(acceptance.assess(good, "a"*64)["selling_enabled_by_acceptance"])
        for change in ({"attention_required": True}, {"plane_sell_state": "selling"}, {"gates": []},
                       {"heartbeat_age_seconds": 120}, {"heartbeat_age_seconds": True},
                       {"selling_allowed": True}, {"plan_sha256": "b"*64}):
            with self.assertRaises(ValueError):
                acceptance.assess({**good, **change}, "a"*64)

    def test_bounded_command_deadline_and_output(self):
        self.assertEqual(acceptance.run_json([sys.executable, "-c", "print('{}')"]), {})
        with self.assertRaises(ValueError):
            acceptance.run_json([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.1)
        with self.assertRaises(ValueError):
            acceptance.run_json([sys.executable, "-c", "print('x' * 3000000)"])
        with self.assertRaises(ValueError):
            acceptance.run_json([sys.executable, "-c", "raise SystemExit(1)"])

    def test_command_can_use_an_open_executable(self):
        fd = os.open(sys.executable, os.O_RDONLY)
        try:
            result = acceptance.run_json(["status", "-c", "print('{}')"], executable_fd=fd)
            self.assertEqual(result, {})
        finally:
            os.close(fd)

    def test_installer_verification_checks_the_open_file_and_closes_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "installer"
            path.touch(mode=0o700)
            root_owned = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o700)
            with patch.object(acceptance.os, "fstat", return_value=root_owned) as inspect:
                with acceptance.verified_installer(path) as fd:
                    inspect.assert_called_once_with(fd)
            with self.assertRaises(OSError):
                os.fstat(fd)
            alias = path.with_suffix(".link")
            alias.symlink_to(path)
            with self.assertRaises(OSError), acceptance.verified_installer(alias):
                self.fail("accepted a symlink")

    def test_installer_verification_refuses_untrusted_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "installer"
            path.touch()
            for uid, mode in ((1000, 0o700), (0, 0o770)):
                with self.subTest(uid=uid, mode=mode):
                    metadata = SimpleNamespace(st_uid=uid, st_mode=stat.S_IFREG | mode)
                    with patch.object(acceptance.os, "fstat", return_value=metadata):
                        with self.assertRaises(ValueError), acceptance.verified_installer(path):
                            self.fail("accepted an installer with untrusted permissions")

    def test_cli_paths_only_confirm_operator_configuration(self):
        environment = {
            "HOST_ACCEPTANCE_INSTALLER": "/opt/host/hypermesh-host",
            "HOST_ACCEPTANCE_CERTIFICATION_PLAN": "/root/plans/certification.json",
            "HOST_ACCEPTANCE_OUTPUT": "/root/plans/initial.json",
        }
        args = ["--phase", "initial-ready"]
        with (patch.dict(os.environ, environment, clear=True),
              patch.object(acceptance, "read_private_json") as read_plan,
              patch.object(acceptance, "verified_installer") as verify,
              patch.object(acceptance, "run_json") as run,
              patch.object(acceptance, "publish") as publish,
              patch.object(acceptance.os, "geteuid", return_value=0),
              patch("sys.stdout", io.StringIO()), patch("sys.stderr", io.StringIO())):
            for flag in ("--installer", "--certification-plan", "--output", "--maintenance-plan", "--recovery-plan"):
                with self.subTest(flag=flag), self.assertRaises(SystemExit):
                    acceptance.main([*args, flag, "/root/unconfigured"])
            read_plan.assert_not_called()
            verify.assert_not_called()
            verify.return_value = nullcontext(73)
            read_plan.return_value = {"plan_sha256": "a" * 64}
            run.return_value = self.good()
            acceptance.main([*args, "--installer", environment["HOST_ACCEPTANCE_INSTALLER"]])
            verify.assert_called_once_with(Path(environment["HOST_ACCEPTANCE_INSTALLER"]))
            read_plan.assert_called_once_with(Path(environment["HOST_ACCEPTANCE_CERTIFICATION_PLAN"]))
            run.assert_called_once_with(
                ["hypermesh-host", "host-status", "--plan=/root/plans/certification.json"], executable_fd=73)
            self.assertEqual(publish.call_args.args[0], Path(environment["HOST_ACCEPTANCE_OUTPUT"]))

    def test_private_publication_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            acceptance.publish(path, {"ok": True})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(acceptance.read_private_json(path), {"ok": True})
            with self.assertRaises(FileExistsError):
                acceptance.publish(path, {"ok": False})
            link = Path(directory) / "link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                acceptance.read_private_json(link)


if __name__ == "__main__":
    unittest.main()
