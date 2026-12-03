import tempfile
import unittest
from pathlib import Path
from check_open_boundary import checkout_paths, violations


class ShippedAssets(unittest.TestCase):
    def test_provider_in_embedded_console_and_installed_executable_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "console.html").write_text('<script src="https://js.stripe.com/v3/"></script>')
            (root / "update-rollback").write_text('#!/bin/sh\ncurl https://api.stripe.com/v1/charges\n')
            found = violations([root])
            self.assertEqual(len(found), 2)
            self.assertTrue(any('console.html:1:' in x for x in found))
            self.assertTrue(any('update-rollback:2:' in x for x in found))

    def test_clean_assets_and_binary_files_are_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "console.html").write_text('<p>Local owner console</p>')
            (root / "update-rollback").write_text('#!/bin/sh\necho rollback\n')
            (root / "binary").write_bytes(b'\x00\xff')
            self.assertEqual(violations([root]), [])


    def test_checkout_paths_and_walk_refuse_links_and_outside_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = Path(tmp) / "checkout"
            checkout.mkdir()
            surface = checkout / "surface"
            surface.mkdir()
            outside = Path(tmp) / "elsewhere.py"
            outside.write_text("clean")
            alias = surface / "alias.py"
            alias.symlink_to(outside)
            self.assertEqual(checkout_paths(checkout, [surface]), [surface])
            for path in (outside, alias):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    checkout_paths(checkout, [path])
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                violations([surface])


if __name__ == '__main__':
    unittest.main()
