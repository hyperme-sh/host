"""Check wrapper arguments with a recorder instead of a benchmark runtime."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class NativeArguments(unittest.TestCase):
    def test_sustained_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            collector = root / "fake collector"
            collector.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            collector.chmod(0o700)
            script = Path(__file__).with_name("run-native-benchmark.sh")
            inputs = [collector, root / "native bench", "a" * 64,
                      root / "model file", "b" * 64, root, root / "reports"]
            for backend, context in [("metal", "4096"), ("vulkan", "32768"),
                                     ("hip", "4096"), ("cpu", "4096"), ("cuda", "4096")]:
                args = [script, "--sustained", backend, context, *inputs]
                recorded = subprocess.check_output(args, text=True).splitlines()
                self.assertEqual(recorded[:2], ["measure-certification", "--sustained"])
                self.assertEqual(dict(zip(recorded[2::2], recorded[3::2])), {
                    "--backend": backend, "--context-tokens": context,
                    "--runtime-file": str(inputs[1]), "--runtime-sha256": inputs[2],
                    "--model-file": str(inputs[3]), "--model-sha256": inputs[4],
                    "--generated-tokens": "32", "--samples": "3",
                    "--state-dir": tmp, "--artifact-dir": str(inputs[6]),
                })
            (root / "lease.json").touch()
            self.assertNotEqual(subprocess.run(args, capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
