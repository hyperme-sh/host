"""Check the shipped witness unit and operator documentation."""

from pathlib import Path
import shlex
import unittest

AGX = Path(__file__).resolve().parent
ROOT = AGX.parents[1]
UNIT = AGX / 'aiuditor-witness.service'
ENV_EXAMPLE = AGX / 'aiuditor-witness.env.example'


class WitnessContractTests(unittest.TestCase):
    def test_unit_and_operator_docs_use_the_published_test_channel(self):
        unit = UNIT.read_text(encoding='utf-8').splitlines()
        commands = [line.removeprefix('ExecStart=') for line in unit if line.startswith('ExecStart=')]
        self.assertEqual(len(commands), 1)
        args = shlex.split(commands[0])
        self.assertEqual(args[-1], 'ghcr.io/hyperme-sh/aiuditor/runtime:${AIUDITOR_IMAGE_TAG}')
        self.assertIn('--pull=always', args)
        self.assertIn('Environment=AIUDITOR_IMAGE_TAG=test', unit)
        env_example = ENV_EXAMPLE.read_text(encoding='utf-8').splitlines()
        self.assertIn('# AIUDITOR_IMAGE_TAG=test', env_example)
        first_boot = (AGX / 'first-boot.md').read_text(encoding='utf-8')
        self.assertIn('`ghcr.io/hyperme-sh/aiuditor/runtime:test`', first_boot)

    def test_unit_and_operator_docs_drop_retired_references(self):
        for path in (UNIT, ENV_EXAMPLE, AGX / 'first-boot.md',
                     ROOT / 'deploy/mac/README.md', ROOT / 'docs/memory-protection-qualification.md'):
            with self.subTest(path=path.relative_to(ROOT)):
                text = path.read_text(encoding='utf-8').casefold()
                self.assertNotIn('panopticon_image_tag', text)
                self.assertNotIn('ghcr.io/fyberlabs/aiuditor-service', text)
                self.assertNotIn('github.com/fyberlabs/panopticon', text)


if __name__ == '__main__':
    unittest.main()
