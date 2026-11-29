#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "promotion", Path(__file__).with_name("promotion.py")
)
promotion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(promotion)


class PromotionContract(unittest.TestCase):
    def test_minor_line_blocks_new_minor(self):
        self.assertFalse(promotion.minor_line_allows("v0.1.9", "v0.2.0"))

    def test_minor_line_allows_forward_patch(self):
        self.assertTrue(promotion.minor_line_allows("v0.1.2", "v0.1.5"))

    def test_hypermesh_promotion_block(self):
        block = promotion.hypermesh_promotion_block(
            pointer="prod",
            from_version="v0.1.0",
            to_version="v0.1.1",
            source_sha="a" * 40,
            test_record="test-" + "b" * 40,
            trigger="weekly",
            run_url="https://example.test/runs/1",
            time_utc="2026-11-29T12:00:00Z",
            digest="sha256:" + "c" * 64,
        )
        self.assertIn("```hypermesh-promotion", block)
        self.assertIn("test_record: test-" + "b" * 40, block)
        self.assertIn("digest: sha256:", block)


if __name__ == "__main__":
    unittest.main()