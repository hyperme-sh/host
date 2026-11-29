#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "promotion", Path(__file__).with_name("promotion.py")
)
promotion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(promotion)

find_spec = importlib.util.spec_from_file_location(
    "find_test_record", Path(__file__).with_name("find_test_record.py")
)
find_test_record = importlib.util.module_from_spec(find_spec)
find_spec.loader.exec_module(find_test_record)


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


class FindTestRecord(unittest.TestCase):
    @mock.patch.object(find_test_record, "release_body")
    @mock.patch("find_test_record.subprocess.check_output")
    def test_find_single_match(self, check_output: mock.MagicMock, release_body: mock.MagicMock):
        check_output.return_value = '[{"tagName": "test-abc"}, {"tagName": "v0.1.0"}]'
        release_body.return_value = "version: v0.1.0\n"
        tag = find_test_record.find_test_record("v0.1.0")
        self.assertEqual(tag, "test-abc")

    @mock.patch.object(find_test_record, "release_body")
    @mock.patch("find_test_record.subprocess.check_output")
    def test_ambiguous_requires_source_sha(self, check_output: mock.MagicMock, release_body: mock.MagicMock):
        check_output.return_value = '[{"tagName": "test-aaa"}, {"tagName": "test-bbb"}]'
        release_body.side_effect = lambda tag: "version: v0.1.0\n"
        with self.assertRaises(SystemExit) as ctx:
            find_test_record.find_test_record("v0.1.0")
        self.assertEqual(ctx.exception.code, 2)

    @mock.patch.object(find_test_record, "release_body")
    @mock.patch("find_test_record.subprocess.check_output")
    def test_filter_by_source_sha(self, check_output: mock.MagicMock, release_body: mock.MagicMock):
        check_output.return_value = '[{"tagName": "test-aaa"}, {"tagName": "test-bbb"}]'
        release_body.return_value = "version: v0.1.0\n"
        tag = find_test_record.find_test_record("v0.1.0", "bbb")
        self.assertEqual(tag, "test-bbb")


if __name__ == "__main__":
    unittest.main()