#!/usr/bin/env python3
"""Static contract tests for deploy/native-crash/publish-ghcr.sh."""
import unittest
from pathlib import Path


class PublishGhcrContract(unittest.TestCase):
    def test_immutable_preflight_aborts_on_unclassified_lookup_errors(self):
        script = (Path(__file__).with_name("publish-ghcr.sh")).read_text()
        for marker in ('manifest_digest "$immutable"', 'manifest_digest "$contract_immutable"'):
            block = script.split(marker, 1)[1].split("current_main=", 1)[0]
            self.assertIn('elif ! manifest_missing', block)
            self.assertIn('cat "$lookup_err" >&2', block)
            self.assertIn("exit 1", block)
        self.assertIn("MANIFEST_UNKNOWN", script)
        self.assertIn("*\"404\"*", script)


if __name__ == "__main__":
    unittest.main()