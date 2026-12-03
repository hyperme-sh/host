import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("builder", Path(__file__).with_name("build-initrd.py"))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class InitrdContract(unittest.TestCase):
    def test_static_elf_validation_and_deterministic_archive(self):
        raw = bytearray(120)
        raw[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", raw, 18, 62)
        struct.pack_into("<Q", raw, 32, 64)
        struct.pack_into("<HH", raw, 54, 56, 1)
        struct.pack_into("<I", raw, 64, 1)
        with tempfile.TemporaryDirectory() as directory:
            elf = Path(directory) / "fixture.elf"
            template = Path(directory) / "template"
            elf.write_bytes(raw)
            template.write_text("chatml")
            first, profile = builder.build(elf, elf, template, "a" * 64, "b" * 64, 1000)
            self.assertEqual(first, builder.build(elf, elf, template, "a" * 64, "b" * 64, 1000)[0])
            self.assertIn(b"etc/hypermesh-meter/profile.json\0", first)
            self.assertIn(b"etc/resolv.conf\0", first)
            self.assertIn(b"nameserver 10.0.2.3\n", first)
            self.assertEqual(profile["model_sha256"], profile["tokenizer_sha256"])
            self.assertNotIn(b"private_key", first)
            struct.pack_into("<I", raw, 64, 3)
            elf.write_bytes(raw)
            with self.assertRaises(ValueError):
                builder.static_elf(elf)

    def test_input_limit_and_file_type(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            source.write_bytes(b"model")
            self.assertEqual(builder.read_regular_file(source, 5), b"model")
            with self.assertRaises(ValueError):
                builder.read_regular_file(source, 4)
            with self.assertRaises(ValueError):
                builder.read_regular_file(source.parent, 8)
            alias = source.with_suffix(".link")
            alias.symlink_to(source)
            with self.assertRaises(OSError):
                builder.read_regular_file(alias, 5)

    def test_cli_uses_only_configured_build_paths(self):
        args = ["--owner-key", "a" * 64, "--model-sha256", "b" * 64, "--drift-ppm", "100"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = {name: root / name for name in ("guest", "engine", "template", "output")}
            environment = {f"TRUSTED_INITRD_{name.upper()}": str(path) for name, path in paths.items()}
            with (patch.dict(os.environ, environment, clear=True),
                  patch.object(builder, "build", return_value=(b"archive", {"drift_ppm": 100})),
                  patch("sys.stderr", io.StringIO())):
                for name in paths:
                    with self.subTest(name=name), self.assertRaises(SystemExit):
                        builder.main([*args, f"--{name}", str(root / "other")])
                builder.build.assert_not_called()
                self.assertFalse(paths["output"].exists())
                builder.main([*args, "--template", str(paths["template"])])
                builder.build.assert_called_once_with(paths["guest"], paths["engine"], paths["template"],
                                                      "a" * 64, "b" * 64, 100)
            self.assertEqual((paths["output"] / "initrd.cpio").read_bytes(), b"archive")

    def test_artifacts_require_an_empty_real_output_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "build"
            old_umask = os.umask(0)
            try:
                builder.write_artifacts(target, b"archive", {"drift_ppm": 1000})
            finally:
                os.umask(old_umask)
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)
            self.assertEqual({file.stat().st_mode & 0o777 for file in target.iterdir()}, {0o600})
            self.assertEqual((target / "initrd.cpio").read_bytes(), b"archive")
            manifest = json.loads((target / "artifact.json").read_text())
            self.assertEqual(manifest["size_bytes"], 7)
            with self.assertRaises(ValueError):
                builder.write_artifacts(target, b"other", {})
            self.assertEqual((target / "initrd.cpio").read_bytes(), b"archive")

            empty = target.with_name("empty")
            empty.mkdir()
            alias = empty.with_suffix(".link")
            alias.symlink_to(empty, target_is_directory=True)
            with self.assertRaises(OSError):
                builder.write_artifacts(alias, b"other", {})
            self.assertEqual(list(empty.iterdir()), [])

    def test_failed_artifact_write_cleans_up_earlier_outputs(self):
        real_open = os.open

        def open_file(path, *args, **kwargs):
            if path == "guest-profile.json":
                raise OSError("simulated write failure")
            return real_open(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            with patch.object(builder.os, "open", side_effect=open_file):
                with self.assertRaisesRegex(OSError, "simulated write failure"):
                    builder.write_artifacts(target, b"archive", {})
            self.assertEqual(list(target.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
